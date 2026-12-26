// Tesen：独立轻量 Docker 管理器（单二进制 + 内嵌网页，
// 通过 /var/run/docker.sock 调用 Docker API）。
// 独立管理员密码（首次打开设置）、独立登录会话，仅管理员可用。
// 本文件：入口、认证、容器/日志/镜像/更新/清理接口。
package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// version：当前版本号
const version = "0.7.53"

// 更新进度（容器更新/镜像拉取）：前端轮询显示进度条
type updProgress struct {
	Key     string `json:"key"`
	Name    string `json:"name"`
	Stage   string `json:"stage"`
	Detail  string `json:"detail"`
	Percent int    `json:"percent"`
	Done    bool   `json:"done"`
	Error   string `json:"error,omitempty"`
	Updated int64  `json:"updated"`
}

var updMu sync.Mutex
var updMap = map[string]*updProgress{}

func setProgress(key, name, stage, detail string, pct int, done bool, errStr string) {
	updMu.Lock()
	defer updMu.Unlock()
	// 界限 map 大小（C组）：完成超 1 小时的进度条目扫除；
	// 仍超上限时删最旧的已完成条目（进行中的不删）。
	if len(updMap) >= 128 {
		cutoff := time.Now().Add(-time.Hour).Unix()
		for k, pr := range updMap {
			if pr.Done && pr.Updated < cutoff {
				delete(updMap, k)
			}
		}
		for len(updMap) >= 512 {
			oldestKey, oldestAt := "", int64(0)
			for k, pr := range updMap {
				if pr.Done && (oldestKey == "" || pr.Updated < oldestAt) {
					oldestKey, oldestAt = k, pr.Updated
				}
			}
			if oldestKey == "" {
				break
			}
			delete(updMap, oldestKey)
		}
	}
	if pct < 0 {
		pct = 0
	}
	if pct > 100 {
		pct = 100
	}
	updMap[key] = &updProgress{Key: key, Name: name, Stage: stage, Detail: detail, Percent: pct, Done: done, Error: errStr, Updated: time.Now().Unix()}
}
func apiUpdateProgress(w http.ResponseWriter, r *http.Request) {
	key := r.URL.Query().Get("key")
	updMu.Lock()
	pr := updMap[key]
	updMu.Unlock()
	if pr == nil {
		writeJSON(w, 200, map[string]any{"found": false})
		return
	}
	writeJSON(w, 200, map[string]any{"found": true, "progress": pr})
}

// indexHTML：内嵌的前端页面（单文件网页界面）
//
//go:embed index.html
var indexHTML string

var (
	dataDir  = env("DATA_DIR", "/data")
	sockPath = env("DOCKER_SOCK", "/var/run/docker.sock")
	selfName = env("SELF_NAME", "tesen")
)

// env：读取环境变量，未设置时返回默认值
func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

// ---------- auth ----------
// authState：管理员认证状态（密码哈希、会话密钥等）
type authState struct {
	Username string `json:"username,omitempty"`
	Salt     string `json:"salt"`
	Hash     string `json:"hash"`
	Secret   string `json:"secret"`
	// Epoch revokes sessions: logout / password change bump it,
	// so previously issued cookies stop validating (P1-4).
	Epoch int64 `json:"epoch,omitempty"`
}

// sessionEpoch mirrors auth.Epoch for lock-free reads in sessionToken.
var sessionEpoch atomic.Int64

// authSecret mirrors auth.Secret so sessionToken never needs authMu
// (setup calls setSession while holding it — locking there deadlocks).
var authSecret atomic.Value // string

var (
	authMu sync.Mutex
	auth   *authState
	// simple login throttle
	loginMu    sync.Mutex
	loginFails = map[string][]time.Time{}
)

// loginLocked：IP 与用户名双维度限流（各 10 次/10 分钟）。
// 只限 IP 时分布式换 IP 可绕；只限用户名时攻击者可把管理员
// 锁在门外——双维度任一触发即锁，但成功登录清两维。
func loginKeys(ip, username string) []string {
	return []string{"ip|" + ip, "user|" + strings.ToLower(strings.TrimSpace(username))}
}

func loginLocked(ip, username string) bool {
	loginMu.Lock()
	defer loginMu.Unlock()
	now := time.Now()
	locked := false
	for _, k := range loginKeys(ip, username) {
		fails := loginFails[k][:0]
		for _, t := range loginFails[k] {
			if now.Sub(t) < 10*time.Minute {
				fails = append(fails, t)
			}
		}
		if len(fails) == 0 {
			delete(loginFails, k)
		} else {
			loginFails[k] = fails
		}
		if len(fails) >= 10 {
			locked = true
		}
	}
	return locked
}

func loginRecordFailure(ip, username string) {
	loginMu.Lock()
	defer loginMu.Unlock()
	// 界限 map 大小：用户名/IP 均攻击者可控，清过期后仍满则
	// 不再记新 key（已锁的 key 保持锁定）。
	if len(loginFails) >= 1024 {
		cutoff := time.Now().Add(-10 * time.Minute)
		for k, ts := range loginFails {
			live := false
			for _, t := range ts {
				if t.After(cutoff) {
					live = true
					break
				}
			}
			if !live {
				delete(loginFails, k)
			}
		}
	}
	now := time.Now()
	for _, k := range loginKeys(ip, username) {
		if _, ok := loginFails[k]; !ok && len(loginFails) >= 4096 {
			continue
		}
		loginFails[k] = append(loginFails[k], now)
		if len(loginFails[k]) > 10 {
			loginFails[k] = loginFails[k][len(loginFails[k])-10:]
		}
	}
}

func loginClear(ip, username string) {
	loginMu.Lock()
	defer loginMu.Unlock()
	for _, k := range loginKeys(ip, username) {
		delete(loginFails, k)
	}
}

// authFile：认证数据文件路径
func authFile() string { return filepath.Join(dataDir, "auth.json") }

// loadAuth：启动时加载认证数据
func loadAuth() {
	raw, recovered, err := readStateFile(authFile())
	if err != nil {
		if _, serr := os.Stat(authFile()); serr == nil {
			// 文件在但主/.bak 都坏：拒绝 setup，防接管（A1）
			authCorrupt = true
			log.Printf("⚠ auth.json 损坏且无有效备份，已锁定 setup，请人工修复 %s 后重启", authFile())
		}
		return
	}
	var a authState
	if json.Unmarshal(raw, &a) == nil && a.Hash != "" {
		auth = &a
		sessionEpoch.Store(a.Epoch)
		authSecret.Store(a.Secret)
		if recovered {
			_ = saveAuth(&a) // 把恢复的内容写回主文件
		}
		return
	}
	authCorrupt = true
	log.Printf("⚠ auth.json 内容无效，已锁定 setup，请人工修复 %s 后重启", authFile())
}

// saveAuth：保存认证数据到磁盘
func saveAuth(a *authState) error {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return err
	}
	raw, _ := json.Marshal(a)
	return atomicWriteFile(authFile(), raw, 0o600)
}

// hashPw：旧版盐值 SHA256x10万（仅兼容存量/旧备份校验，
// 登录成功后透明重哈希为 bcrypt，不再新写）。
func hashPw(salt, pw string) string {
	h := sha256.Sum256([]byte(salt + "\x00" + pw))
	// cheap stretching
	for i := 0; i < 100000; i++ {
		h = sha256.Sum256(h[:])
	}
	return hex.EncodeToString(h[:])
}

// bcryptCost：与 Tesea 一致取 10。Tesen 容器 CPU 帽仅 0.04 核，
// cost 12 登录要数秒；10 已远强于旧 SHA256 拉伸。
const bcryptCost = 10

// dummyBcryptHash：用户名不对/未初始化时也跑一次 bcrypt，
// 防时序枚举账号。
const dummyBcryptHash = "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"

func isBcryptHash(h string) bool {
	return strings.HasPrefix(h, "$2a$") || strings.HasPrefix(h, "$2b$") ||
		strings.HasPrefix(h, "$2y$")
}

// hashPwBcrypt：新密码一律 bcrypt 落盘。
func hashPwBcrypt(pw string) (string, error) {
	b, err := bcrypt.GenerateFromPassword([]byte(pw), bcryptCost)
	return string(b), err
}

// verifyPw 校验密码（bcrypt 或旧 SHA256 格式）。无论哪种
// 格式都恰好跑一次 bcrypt 比较（旧格式跑 dummy），使
// 「用户名错/密码错/旧格式账号」时序不可区分。
func verifyPw(a *authState, pw string) bool {
	if a == nil {
		_ = bcrypt.CompareHashAndPassword([]byte(dummyBcryptHash), []byte(pw))
		return false
	}
	if isBcryptHash(a.Hash) {
		return bcrypt.CompareHashAndPassword([]byte(a.Hash), []byte(pw)) == nil
	}
	_ = bcrypt.CompareHashAndPassword([]byte(dummyBcryptHash), []byte(pw))
	return subtle.ConstantTimeCompare(
		[]byte(hashPw(a.Salt, pw)), []byte(a.Hash)) == 1
}

// validStoredHash：备份导入校验——bcrypt 或旧版 32 字节 hex。
func validStoredHash(a *authState) bool {
	if isBcryptHash(a.Hash) {
		_, err := bcrypt.Cost([]byte(a.Hash))
		return err == nil
	}
	if a.Salt == "" {
		return false
	}
	hb, err := hex.DecodeString(a.Hash)
	return err == nil && len(hb) == 32
}

// randHex：生成随机十六进制字符串（令牌/验证码用）
func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// sessionTTL：登录会话有效期（服务端强制过期，B10）。
// 旧版令牌无过期时间、复制走的 Cookie 永久有效；新版令牌
// v2.<expUnix>.<hmac>，过期即失效，临近过期自动续期（滑动）。
const sessionTTL = 30 * 24 * time.Hour

// sessionToken：生成带过期时间的登录会话令牌
func sessionToken() string {
	return sessionTokenAt(time.Now().Add(sessionTTL))
}

func sessionTokenAt(exp time.Time) string {
	secret, _ := authSecret.Load().(string)
	mac := hmac.New(sha256.New, []byte(secret))
	fmt.Fprintf(mac, "session:%d:%d", sessionEpoch.Load(), exp.Unix())
	return fmt.Sprintf("v2.%d.%s", exp.Unix(), hex.EncodeToString(mac.Sum(nil)))
}

// sessionExpiry：校验会话令牌并返回过期时间（无效/过期返回 ok=false）
func sessionExpiry(r *http.Request) (time.Time, bool) {
	c, err := r.Cookie("td_session")
	if err != nil || c.Value == "" {
		return time.Time{}, false
	}
	parts := strings.Split(c.Value, ".")
	if len(parts) != 3 || parts[0] != "v2" {
		return time.Time{}, false // 旧版无过期令牌一律失效，需重新登录
	}
	expUnix, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil {
		return time.Time{}, false
	}
	exp := time.Unix(expUnix, 0)
	now := time.Now()
	if !exp.After(now) || exp.After(now.Add(sessionTTL+time.Hour)) {
		return time.Time{}, false
	}
	want := sessionTokenAt(exp)
	if subtle.ConstantTimeCompare([]byte(c.Value), []byte(want)) != 1 {
		return time.Time{}, false
	}
	return exp, true
}

// authed：判断请求是否已登录
func authed(r *http.Request) bool {
	authMu.Lock()
	ready := auth != nil
	authMu.Unlock()
	if !ready {
		return false
	}
	_, ok := sessionExpiry(r)
	return ok
}

// refreshSessionIfNeeded：会话剩余不足 7 天时滑动续期
func refreshSessionIfNeeded(w http.ResponseWriter, r *http.Request) {
	if exp, ok := sessionExpiry(r); ok && time.Until(exp) < 7*24*time.Hour {
		setSession(w, r)
	}
}

// revokeSessions bumps the epoch and persists it; old cookies die.
// revokeSessions：吊销全部登录会话（改密/退出后失效）
func revokeSessions() error {
	authMu.Lock()
	defer authMu.Unlock()
	if auth == nil {
		return nil
	}
	auth.Epoch++
	sessionEpoch.Store(auth.Epoch)
	return saveAuth(auth)
}

// clientIP strips the source port (login throttle key, P1-4).
// clientIP：取客户端 IP（登录限速用）
func clientIP(r *http.Request) string {
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}

// shortID：容器 ID 缩写显示
func shortID(id string) string {
	id = strings.TrimPrefix(id, "sha256:")
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

// containerName：取容器显示名
func containerName(c containerListItem) string {
	if len(c.Names) > 0 {
		return strings.TrimPrefix(c.Names[0], "/")
	}
	return ""
}

// requireAuth：登录鉴权中间件：未登录返回 401
func requireAuth(fn http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !authed(r) {
			writeJSON(w, 401, map[string]any{"error": "未登录"})
			return
		}
		refreshSessionIfNeeded(w, r)
		fn(w, r)
	}
}

// writeJSON：以 JSON 形式写响应
func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// readJSON decodes the request body; on failure it writes 400/413
// and returns false — callers must not persist anything then (P1-2).
// readJSON：读取 JSON 请求体（默认大小上限）
func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	return readJSONLimit(w, r, v, 1<<20)
}

// readJSONLimit：读取 JSON 请求体并限制大小，超限/非法直接报错不落盘
func readJSONLimit(w http.ResponseWriter, r *http.Request, v any, limit int64) bool {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(v); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			writeJSON(w, 413, map[string]any{"error": fmt.Sprintf("请求过大（上限 %d MB）", limit>>20)})
		} else {
			writeJSON(w, 400, map[string]any{"error": "请求 JSON 不合法: " + err.Error()})
		}
		return false
	}
	return true
}

// ---------- docker API ----------
var dockerClient = &http.Client{
	Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: 10 * time.Second}
			return d.DialContext(ctx, "unix", sockPath)
		},
		IdleConnTimeout:     90 * time.Second,
		MaxIdleConnsPerHost: 8,
	},
}

// registryClient bounds registry manifest/token calls (P3).
var registryClient = &http.Client{Timeout: 30 * time.Second}

// dockerDo：通过 Unix 套接字调用 Docker API
func dockerDo(ctx context.Context, method, path string, body io.Reader) (int, []byte, error) {
	dockerCallCount.Add(1)
	if _, ok := ctx.Deadline(); !ok {
		// Bound every Docker call; image pulls get the long leash.
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 10*time.Minute)
		defer cancel()
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://docker"+path, body)
	if err != nil {
		return 0, nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := dockerClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	return resp.StatusCode, raw, err
}

// dockerJSON：调用 Docker API 并解析 JSON 响应
func dockerJSON(ctx context.Context, method, path string, body any, out any) error {
	var rd io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		rd = bytes.NewReader(raw)
	}
	code, raw, err := dockerDo(ctx, method, path, rd)
	if err != nil {
		return err
	}
	if code >= 300 {
		return fmt.Errorf("docker %s %s: %s", method, path, strings.TrimSpace(string(raw)))
	}
	if out != nil && len(raw) > 0 {
		return json.Unmarshal(raw, out)
	}
	return nil
}

// containerListItem：Docker 容器列表项结构
type containerListItem struct {
	ID      string   `json:"Id"`
	Names   []string `json:"Names"`
	Image   string   `json:"Image"`
	ImageID string   `json:"ImageID"`
	State   string   `json:"State"`
	Status  string   `json:"Status"`
	Created int64    `json:"Created"`
	Ports   []struct {
		PrivatePort int    `json:"PrivatePort"`
		PublicPort  int    `json:"PublicPort"`
		Type        string `json:"Type"`
		IP          string `json:"IP"`
	} `json:"Ports"`
}

// containerInspect：Docker 容器详情结构
type containerInspect struct {
	ID      string `json:"Id"`
	Name    string `json:"Name"`
	Image   string `json:"Image"`
	LogPath string `json:"LogPath"`
	State   struct {
		Status    string `json:"Status"`
		Running   bool   `json:"Running"`
		StartedAt string `json:"StartedAt"`
		Health    *struct {
			Status string `json:"Status"`
		} `json:"Health"`
	} `json:"State"`
	Config     json.RawMessage `json:"Config"`
	HostConfig struct {
		NanoCpus   int64           `json:"NanoCpus"`
		Memory     int64           `json:"Memory"`
		RestartPol json.RawMessage `json:"RestartPolicy"`
		Raw        json.RawMessage `json:"-"`
	} `json:"HostConfig"`
	NetworkSettings struct {
		Networks map[string]json.RawMessage `json:"Networks"`
	} `json:"NetworkSettings"`
	rawHostConfig json.RawMessage
}

// errContainerNotFound：容器不存在（多半是重建后旧 ID 失效）
var errContainerNotFound = errors.New("container not found")

// inspect：查单个容器详情（id 可为容器 ID 或容器名）
func inspect(ctx context.Context, id string) (*containerInspect, map[string]any, error) {
	code, raw, err := dockerDo(ctx, "GET", "/containers/"+url.PathEscape(id)+"/json", nil)
	if err != nil {
		return nil, nil, err
	}
	if code == 404 {
		return nil, nil, fmt.Errorf("%w: %s", errContainerNotFound, id)
	}
	if code >= 300 {
		return nil, nil, fmt.Errorf("inspect %s: %d %s", id, code, strings.TrimSpace(string(raw)))
	}
	var ci containerInspect
	if err := json.Unmarshal(raw, &ci); err != nil {
		return nil, nil, err
	}
	var full map[string]any
	_ = json.Unmarshal(raw, &full)
	if hc, ok := full["HostConfig"]; ok {
		ci.rawHostConfig, _ = json.Marshal(hc)
	}
	return &ci, full, nil
}

// resolveContainerByName：按容器名解析当前容器，不信前端缓存的旧 ID。
// 容器重建（更新/部署）后 ID 会变、名字不变，页面未刷新时前端
// 拿旧 ID 请求必 404；有名字时先按名查当前 ID，名字查不到再
// 回退旧 ID（容器可能已改名），都查不到返回 errContainerNotFound。
func resolveContainerByName(ctx context.Context, id, name string) (*containerInspect, map[string]any, error) {
	name = strings.TrimPrefix(strings.TrimSpace(name), "/")
	if name != "" && name != id {
		ci, full, err := inspect(ctx, name)
		if err == nil {
			return ci, full, nil
		}
		if !errors.Is(err, errContainerNotFound) {
			return nil, nil, err
		}
	}
	return inspect(ctx, id)
}

// writeContainerErr：容器解析失败的统一响应（404 给友好提示）
func writeContainerErr(w http.ResponseWriter, err error) {
	if errors.Is(err, errContainerNotFound) {
		writeJSON(w, 404, map[string]any{
			"error": "容器已重建或不存在，请刷新页面后重试",
			"code":  "container_not_found",
		})
		return
	}
	writeJSON(w, 502, map[string]any{"error": err.Error()})
}

// statsResp：容器资源统计响应结构
type statsResp struct {
	CPUStats struct {
		CPUUsage struct {
			TotalUsage uint64 `json:"total_usage"`
		} `json:"cpu_usage"`
		SystemCPUUsage uint64 `json:"system_cpu_usage"`
		OnlineCPUs     int    `json:"online_cpus"`
	} `json:"cpu_stats"`
	PreCPUStats struct {
		CPUUsage struct {
			TotalUsage uint64 `json:"total_usage"`
		} `json:"cpu_usage"`
		SystemCPUUsage uint64 `json:"system_cpu_usage"`
	} `json:"precpu_stats"`
	Networks map[string]struct {
		RxBytes uint64 `json:"rx_bytes"`
		TxBytes uint64 `json:"tx_bytes"`
	} `json:"networks"`
	BlkioStats struct {
		IoServiceBytesRecursive []struct {
			Op    string `json:"op"`
			Value uint64 `json:"value"`
		} `json:"io_service_bytes_recursive"`
	} `json:"blkio_stats"`
	MemoryStats struct {
		Usage uint64 `json:"usage"`
		Limit uint64 `json:"limit"`
		Stats struct {
			InactiveFile uint64 `json:"inactive_file"`
		} `json:"stats"`
	} `json:"memory_stats"`
}

// containerStats：查容器 CPU/内存/流量/磁盘 IO 实时占用
func containerStats(ctx context.Context, id string) (cpuPct float64, memUsed, memLimit, netRx, netTx, blkRead, blkWrite uint64) {
	cpuPct, memUsed, memLimit, netRx, netTx, blkRead, blkWrite, _ =
		containerStatsErr(ctx, id)
	return
}

// containerStatsErr is containerStats with the error surfaced:
// the alert patrol must distinguish "stats failed" from
// "usage is zero", or a Docker hiccup clears the sustained
// over-threshold timers and the alert never fires (B8,
// 2026-12-25).
func containerStatsErr(ctx context.Context, id string) (cpuPct float64, memUsed, memLimit, netRx, netTx, blkRead, blkWrite uint64, err error) {
	var st statsResp
	if err := dockerJSON(ctx, "GET", "/containers/"+id+"/stats?stream=false", nil, &st); err != nil {
		return 0, 0, 0, 0, 0, 0, 0, err
	}
	cpuDelta := float64(st.CPUStats.CPUUsage.TotalUsage) - float64(st.PreCPUStats.CPUUsage.TotalUsage)
	sysDelta := float64(st.CPUStats.SystemCPUUsage) - float64(st.PreCPUStats.SystemCPUUsage)
	if sysDelta > 0 && cpuDelta > 0 {
		n := st.CPUStats.OnlineCPUs
		if n == 0 {
			n = 1
		}
		cpuPct = cpuDelta / sysDelta * float64(n) * 100
	}
	memUsed = st.MemoryStats.Usage
	if st.MemoryStats.Stats.InactiveFile < memUsed {
		memUsed -= st.MemoryStats.Stats.InactiveFile
	}
	for _, n := range st.Networks {
		netRx += n.RxBytes
		netTx += n.TxBytes
	}
	for _, b := range st.BlkioStats.IoServiceBytesRecursive {
		switch strings.ToLower(b.Op) {
		case "read":
			blkRead += b.Value
		case "write":
			blkWrite += b.Value
		}
	}
	return cpuPct, memUsed, st.MemoryStats.Limit, netRx, netTx, blkRead, blkWrite, nil
}

// apiContainers：接口：容器列表（含占用与 CPU 上限合计）
// B9：原来每容器 inspect+image inspect+stats 共 3N 次 Docker 调用；
// 现 inspect 缓存 30 秒、stats 缓存 5 秒、镜像本地判定一次查全
// （缓存 30 秒）、NCPU 缓存 5 分钟。响应带 docker_calls/cache_hits
// 便于核对。容器变更操作会 clearPerfCaches 立即失效。
func apiContainers(w http.ResponseWriter, r *http.Request) {
	callsBefore := dockerCallCount.Load()
	ctx := r.Context()
	var list []containerListItem
	if err := dockerJSON(ctx, "GET", "/containers/json?all=1", nil, &list); err != nil {
		writeJSON(w, 502, map[string]any{"error": err.Error()})
		return
	}
	ncpu := cachedNCPU(ctx)
	localImgs := localImageMap(ctx)
	type out struct {
		ID          string   `json:"id"`
		Name        string   `json:"name"`
		Image       string   `json:"image"`
		State       string   `json:"state"`
		Status      string   `json:"status"`
		Health      string   `json:"health,omitempty"`
		StartedAt   string   `json:"started_at,omitempty"`
		Ports       []string `json:"ports"`
		CPUPct      float64  `json:"cpu_pct"`
		MemUsed     uint64   `json:"mem_used"`
		MemLimit    uint64   `json:"mem_limit"`
		MemLimitEff uint64   `json:"mem_limit_eff"`
		CPULimit    float64  `json:"cpu_limit"`
		NetRx       uint64   `json:"net_rx"`
		NetTx       uint64   `json:"net_tx"`
		BlkRead     uint64   `json:"blk_read"`
		BlkWrite    uint64   `json:"blk_write"`
		Self        bool     `json:"self"`
		LocalImage  bool     `json:"local_image"` // 本地构建镜像（无远程 digest，不拉取）
	}
	results := make([]out, len(list))
	var wg sync.WaitGroup
	var totalNano int64
	var cacheHits int64
	var mu sync.Mutex
	sem := make(chan struct{}, 6) // bound Docker fan-out (0.04 CPU cap)
	for i, c := range list {
		wg.Add(1)
		go func(i int, c containerListItem) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			name := containerName(c)
			o := out{ID: shortID(c.ID), Name: name, Image: c.Image, State: c.State,
				Status: c.Status, Ports: []string{}, Self: name == selfName}
			seen := map[string]bool{}
			for _, p := range c.Ports {
				if p.PublicPort > 0 {
					s := fmt.Sprintf("%d→%d/%s", p.PublicPort, p.PrivatePort, p.Type)
					if p.IP != "" && p.IP != "0.0.0.0" && p.IP != "::" {
						s = p.IP + ":" + s
					}
					if seen[s] {
						continue
					}
					seen[s] = true
					o.Ports = append(o.Ports, s)
				}
			}
			sort.Strings(o.Ports)
			ie, hit := cachedInspectInfo(ctx, c.ID, c.State)
			if hit {
				mu.Lock()
				cacheHits++
				mu.Unlock()
			}
			o.StartedAt = ie.startedAt
			o.Health = ie.health
			o.CPULimit = float64(ie.nanoCpus) / 1e9
			o.MemLimit = uint64(ie.memLimit)
			mu.Lock()
			totalNano += ie.nanoCpus
			mu.Unlock()
			if localImgs != nil {
				o.LocalImage = localImgs[c.ImageID]
			}
			if c.State == "running" {
				se, hit := cachedContainerStats(ctx, c.ID)
				if hit {
					mu.Lock()
					cacheHits++
					mu.Unlock()
				}
				o.CPUPct, o.MemUsed, o.MemLimitEff = se.cpu, se.memUsed, se.memLimit
				o.NetRx, o.NetTx, o.BlkRead, o.BlkWrite = se.netRx, se.netTx, se.blkRead, se.blkWrite
			}
			results[i] = o
		}(i, c)
	}
	wg.Wait()
	sort.Slice(results, func(i, j int) bool { return results[i].Name < results[j].Name })
	totalCores := float64(totalNano) / 1e9
	pct := 0.0
	if ncpu > 0 {
		pct = totalCores / float64(ncpu) * 100
	}
	writeJSON(w, 200, map[string]any{
		"containers": results, "ncpu": ncpu,
		"cpu_limit_total": totalCores, "cpu_limit_pct": pct,
		"cpu_limit_guard_pct": cpuGuardPct(),
		"over_limit":          pct > cpuGuardPct(),
		"docker_calls":        dockerCallCount.Load() - callsBefore,
		"cache_hits":          cacheHits,
	})
}

// apiContainerAction：接口：容器启动/停止/重启
func apiContainerAction(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	action := r.PathValue("action")
	if action != "start" && action != "stop" && action != "restart" {
		writeJSON(w, 400, map[string]any{"error": "未知操作"})
		return
	}
	ctx := r.Context()
	ci, _, err := inspect(ctx, id)
	if err != nil {
		writeJSON(w, 502, map[string]any{"error": err.Error()})
		return
	}
	name := strings.TrimPrefix(ci.Name, "/")
	path := "/containers/" + url.PathEscape(id) + "/" + action
	if action != "start" {
		path += "?t=10"
	}
	code, raw, err := dockerDo(ctx, "POST", path, nil)
	if err != nil {
		auditFail("container."+action, name, err)
		writeJSON(w, 502, map[string]any{"error": err.Error()})
		return
	}
	if code >= 300 && code != 304 {
		auditFail("container."+action, name, fmt.Errorf("%s", strings.TrimSpace(string(raw))))
		writeJSON(w, 502, map[string]any{"error": strings.TrimSpace(string(raw))})
		return
	}
	auditOK("container."+action, name)
	clearPerfCaches()
	writeJSON(w, 200, map[string]any{"ok": true, "name": name, "action": action})
}

// logLine：结构化日志行（时间/级别/来源/内容）
type logLine struct {
	TS     string `json:"ts,omitempty"`
	Stream string `json:"stream,omitempty"` // stdout | stderr | ""
	Text   string `json:"text"`
}

var logTSRe = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s?(.*)$`)

// App-level timestamp at the start of the message (duplicates the Docker
// timestamp column) — stripped so only the local-time column remains.
var logDupTSRe = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\s+`)

// parseLogLines turns demuxed segments into structured lines, splitting the
// Docker RFC3339 timestamp prefix off each line.
// parseLogLines：解析日志级别并去掉重复的时间戳
func parseLogLines(segs []logLine) []logLine {
	out := []logLine{}
	var buf strings.Builder
	bufStream := ""
	flush := func() {
		line := strings.TrimSuffix(buf.String(), "\r")
		buf.Reset()
		ts, text := "", line
		if m := logTSRe.FindStringSubmatch(line); m != nil {
			ts, text = m[1], logDupTSRe.ReplaceAllString(m[2], "")
		}
		out = append(out, logLine{TS: ts, Stream: bufStream, Text: text})
	}
	for _, seg := range segs {
		rest := seg.Text
		for {
			i := strings.IndexByte(rest, '\n')
			if i < 0 {
				if buf.Len() == 0 {
					bufStream = seg.Stream
				}
				buf.WriteString(rest)
				break
			}
			if buf.Len() == 0 {
				bufStream = seg.Stream
			}
			buf.WriteString(rest[:i])
			flush()
			rest = rest[i+1:]
		}
	}
	if buf.Len() > 0 {
		flush()
	}
	// Drop a single trailing empty line (final newline artefact).
	if n := len(out); n > 0 && out[n-1].Text == "" && out[n-1].TS == "" {
		out = out[:n-1]
	}
	return out
}

// apiContainerLogs：接口：容器日志（结构化分列返回）
func apiContainerLogs(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	tailN, err := strconv.Atoi(r.URL.Query().Get("tail"))
	if err != nil || tailN <= 0 {
		tailN = 500
	}
	if tailN > 2000 { // clamp 1-2000 (P3)
		tailN = 2000
	}
	tail := strconv.Itoa(tailN)
	ctx := r.Context()
	// 按容器名解析当前 ID，前端缓存的旧 ID（重建后失效）不可信
	ci, full, err := resolveContainerByName(ctx, id, r.URL.Query().Get("name"))
	if err != nil {
		writeContainerErr(w, err)
		return
	}
	tty := false
	if cfg, ok := full["Config"].(map[string]any); ok {
		tty, _ = cfg["Tty"].(bool)
	}
	// 优先直读宿主机 json-file 日志尾部：Docker 的 tail 读取在日志文件
	// 被外部截断（清空日志）后会卡死（fbz 实测 tail 任意行数无响应，
	// 全量/since 正常），直读文件绕开该路径且更快。
	segs, fileOK := readLogFileTail(ci, tailN)
	if !fileOK {
		// 兜底走 Docker API，但限时 10 秒，绝不让前端无限加载中
		dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		code, raw, err := dockerDo(dctx, "GET",
			"/containers/"+url.PathEscape(ci.ID)+"/logs?stdout=1&stderr=1&timestamps=1&tail="+tail, nil)
		cancel()
		if err != nil || code >= 300 {
			msg := strings.TrimSpace(string(raw))
			if err != nil {
				msg = "Docker 日志接口超时/无响应，可点重试；若持续，重启该容器可恢复"
			}
			writeJSON(w, 502, map[string]any{"error": fmt.Sprintf("日志读取失败 %d %s", code, msg)})
			return
		}
		if tty {
			segs = []logLine{{Text: string(raw)}}
		} else {
			segs = demuxLogSegments(raw)
		}
	}
	for i := range segs {
		segs[i].Text = ansiRe.ReplaceAllString(segs[i].Text, "")
	}
	lines := parseLogLines(segs)
	var b strings.Builder
	for _, l := range lines {
		if l.TS != "" {
			b.WriteString(l.TS)
			b.WriteByte(' ')
		}
		b.WriteString(l.Text)
		b.WriteByte('\n')
	}
	writeJSON(w, 200, map[string]any{"logs": b.String(), "lines": lines,
		"id": shortID(ci.ID), "name": strings.TrimPrefix(ci.Name, "/")})
}

// readLogFileTail 直读宿主机 json-file 日志（挂载于 dockerLogRoot），
// 取最后 tailN 行。文件不存在/非 json-file 时返回 ok=false 走 API 兜底。
// 每文件最多读尾部 16MB，避免大日志全量载入。
func readLogFileTail(ci *containerInspect, tailN int) ([]logLine, bool) {
	m := logPathRe.FindStringSubmatch(ci.LogPath)
	if m == nil || m[1] != ci.ID || m[2] != ci.ID {
		return nil, false
	}
	dir := filepath.Join(dockerLogRoot, ci.ID)
	main := filepath.Join(dir, ci.ID+"-json.log")
	if _, err := os.Stat(main); err != nil {
		return nil, false
	}
	// 主文件不够行数时往轮转文件补（.1 最新轮转，数字越大越旧）
	var chunks [][]logLine
	total := 0
	for i := 0; i <= 5 && total < tailN; i++ {
		path := main
		if i > 0 {
			path = fmt.Sprintf("%s.%d", main, i)
		}
		lines := readJSONLogTail(path, tailN-total)
		if len(lines) == 0 {
			if i == 0 {
				return []logLine{}, true // 日志为空也是成功，不走会卡死的 API
			}
			continue
		}
		chunks = append([][]logLine{lines}, chunks...)
		total += len(lines)
	}
	var segs []logLine
	for _, c := range chunks {
		segs = append(segs, c...)
	}
	if len(segs) > tailN {
		segs = segs[len(segs)-tailN:]
	}
	return segs, true
}

// readJSONLogTail 读单个 json-file 日志尾部最多 n 行，解析为带时间戳前缀的段。
// B9：从文件尾部按 256KB 块倒读，数够 n 行即停——原来整读尾部 16MB
// 再 Split 全量，tail=500 时内存峰值数十 MB；现只载入所需尾段
// （单行超长时上限仍 16MB，防无换行巨文件）。
func readJSONLogTail(path string, n int) []logLine {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || fi.Size() == 0 {
		return nil
	}
	const maxRead = 16 << 20
	const chunk = 256 << 10
	size := fi.Size()
	start := size
	newlines := 0
	var blocks [][]byte // 倒序块
	for start > 0 && newlines <= n && size-start < maxRead {
		read := int64(chunk)
		if read > start {
			read = start
		}
		if size-(start-read) > maxRead {
			read = maxRead - (size - start)
		}
		start -= read
		buf := make([]byte, read)
		if _, err := f.ReadAt(buf, start); err != nil && len(buf) == 0 {
			break
		}
		newlines += bytes.Count(buf, []byte{'\n'})
		blocks = append(blocks, buf)
	}
	// 按序拼尾段（仅所需部分）
	var tail bytes.Buffer
	for i := len(blocks) - 1; i >= 0; i-- {
		tail.Write(blocks[i])
	}
	text := tail.String()
	if start > 0 { // 丢弃可能被截断的首行
		if i := strings.IndexByte(text, '\n'); i >= 0 {
			text = text[i+1:]
		}
	}
	rawLines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	if len(rawLines) > n {
		rawLines = rawLines[len(rawLines)-n:]
	}
	var out []logLine
	for _, rl := range rawLines {
		if strings.TrimSpace(rl) == "" {
			continue
		}
		var e struct {
			Log    string `json:"log"`
			Stream string `json:"stream"`
			Time   string `json:"time"`
		}
		if json.Unmarshal([]byte(rl), &e) != nil {
			out = append(out, logLine{Text: rl + "\n"})
			continue
		}
		out = append(out, logLine{Stream: e.Stream, Text: e.Time + " " + e.Log})
	}
	return out
}

// demuxLogSegments strips Docker's 8-byte multiplexed stream headers,
// keeping the stdout/stderr origin of each frame.
// demuxLogSegments：拆分 Docker 日志的 stdout/stderr 分段
func demuxLogSegments(raw []byte) []logLine {
	var segs []logLine
	for len(raw) >= 8 {
		typ := raw[0]
		size := int(raw[4])<<24 | int(raw[5])<<16 | int(raw[6])<<8 | int(raw[7])
		raw = raw[8:]
		if size > len(raw) {
			size = len(raw)
		}
		stream := ""
		switch typ {
		case 1:
			stream = "stdout"
		case 2:
			stream = "stderr"
		}
		segs = append(segs, logLine{Stream: stream, Text: string(raw[:size])})
		raw = raw[size:]
	}
	if len(segs) == 0 && len(raw) > 0 {
		return []logLine{{Text: string(raw)}}
	}
	return segs
}

// demuxLogs is the plain-text form (TG /logs command).
// demuxLogs：把 Docker 日志分段拼成纯文本
func demuxLogs(raw []byte) string {
	var b strings.Builder
	for _, seg := range demuxLogSegments(raw) {
		b.WriteString(seg.Text)
	}
	return b.String()
}

var dockerLogRoot = env("DOCKER_LOG_ROOT", "/docker-containers")
var logPathRe = regexp.MustCompile(`^/.*/containers/([0-9a-f]{64})/([0-9a-f]{64})-json\.log$`)

// apiContainerLogsClear truncates the container's json-file log on the host
// (mounted at DOCKER_LOG_ROOT) and removes rotated copies. The container
// keeps running; Docker appends new entries after the truncation point.
// Path is strictly validated against the inspected container id.
// apiContainerLogsClear：接口：一键清空容器日志文件（二次确认后截断）
func apiContainerLogsClear(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	// 容器名可走请求体 {"name":...} 或 ?name=；按名解析当前 ID，
	// 前端缓存的旧 ID（容器重建后失效）不可信
	name := r.URL.Query().Get("name")
	if r.Body != nil {
		var body struct {
			Name string `json:"name"`
		}
		if json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&body) == nil && body.Name != "" {
			name = body.Name
		}
	}
	ci, _, err := resolveContainerByName(r.Context(), id, name)
	if err != nil {
		writeContainerErr(w, err)
		return
	}
	m := logPathRe.FindStringSubmatch(ci.LogPath)
	if m == nil || m[1] != ci.ID || m[2] != ci.ID {
		writeJSON(w, 400, map[string]any{"error": "该容器日志不是 json-file 文件，无法清空（LogPath: " + ci.LogPath + "）"})
		return
	}
	dir := filepath.Join(dockerLogRoot, ci.ID)
	main := filepath.Join(dir, ci.ID+"-json.log")
	fi, err := os.Stat(main)
	if err != nil {
		writeJSON(w, 502, map[string]any{"error": "日志文件不可达（未挂载宿主机 containers 目录？）: " + err.Error()})
		return
	}
	cleared := fi.Size()
	if err := os.Truncate(main, 0); err != nil {
		writeJSON(w, 502, map[string]any{"error": "截断日志失败: " + err.Error()})
		return
	}
	rotated := 0
	if ents, err := os.ReadDir(dir); err == nil {
		for _, e := range ents {
			if strings.HasPrefix(e.Name(), ci.ID+"-json.log.") {
				if st, err := e.Info(); err == nil {
					cleared += st.Size()
				}
				if os.Remove(filepath.Join(dir, e.Name())) == nil {
					rotated++
				}
			}
		}
	}
	remain := int64(0)
	if st, err := os.Stat(main); err == nil {
		remain = st.Size()
	}
	writeJSON(w, 200, map[string]any{"ok": true, "cleared_bytes": cleared, "remaining_bytes": remain, "rotated_removed": rotated,
		"id": shortID(ci.ID), "name": strings.TrimPrefix(ci.Name, "/")})
}

// networkHasUserSubnet reports whether the network's IPAM has a
// user-configured subnet. Docker rejects user-specified endpoint IPs
// ("invalid endpoint settings: user specified IP address is supported
// only when connecting to networks with user configured subnets") on
// auto-subnet networks such as a plain compose *_default network, so
// static IPs are only preserved when this is true. Note an
// auto-assigned subnet also shows up in IPAM.Config, so this check
// alone cannot tell user-configured from auto (fbz_default proves
// it); the create/connect retry-without-IPAMConfig below is the
// authoritative fallback. On any doubt the IP is dropped (container
// gets a fresh DHCP address) rather than failing the recreate.
// networkHasUserSubnet：判断网络是否有用户自定义子网（决定能否保留静态 IP）
func networkHasUserSubnet(ctx context.Context, name string) bool {
	var nw struct {
		IPAM struct {
			Config []struct {
				Subnet string `json:"Subnet"`
			} `json:"Config"`
		} `json:"IPAM"`
	}
	if err := dockerJSON(ctx, "GET", "/networks/"+url.PathEscape(name), nil, &nw); err != nil {
		return false
	}
	for _, c := range nw.IPAM.Config {
		if c.Subnet != "" {
			return true
		}
	}
	return false
}

// recreate: pull image, stop, rename old, create with same
// Config/HostConfig, attach networks one by one (create only
// accepts a single endpoint reliably), start, remove old.
// Every step verifies the Docker status code; rollback failures
// are reported as such, never as success (P1-5).
// apiContainerRecreate：同步重建（自动更新/TG 内部调用），单容器锁防并发
func apiContainerRecreate(w http.ResponseWriter, r *http.Request) {
	ci, _, err := inspect(r.Context(), r.PathValue("id"))
	if err != nil {
		writeJSON(w, 502, map[string]any{"error": err.Error()})
		return
	}
	name := strings.TrimPrefix(ci.Name, "/")
	lk := recreateLock(name)
	if !lk.TryLock() {
		writeJSON(w, 409, map[string]any{"error": name + " 重建进行中"})
		return
	}
	defer lk.Unlock()
	recreateLocked(w, r, name)
}

// apiContainerRecreateAsync：A5 手动重建改后台任务，不绑浏览器请求；
// 手机断网/关页面不影响，进度走 /api/update-progress 轮询。
func apiContainerRecreateAsync(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	ci, _, err := inspect(r.Context(), id)
	if err != nil {
		writeJSON(w, 502, map[string]any{"error": err.Error()})
		return
	}
	name := strings.TrimPrefix(ci.Name, "/")
	if name == selfName {
		apiContainerRecreate(w, r) // 自身走 helper 自更新（已是后台）
		return
	}
	lk := recreateLock(name)
	if !lk.TryLock() {
		writeJSON(w, 409, map[string]any{"error": name + " 重建进行中"})
		return
	}
	setProgress(name, name, "准备重建", name, 1, false, "")
	go func() {
		defer lk.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, "POST", "/api/containers/"+id+"/recreate", nil)
		req.SetPathValue("id", id)
		rec := &fakeRW{header: http.Header{}}
		recreateLocked(rec, req, name)
		if rec.code >= 300 {
			var e struct {
				Error string `json:"error"`
			}
			_ = json.Unmarshal(rec.body.Bytes(), &e)
			setProgress(name, name, "重建失败", e.Error, 100, true, e.Error)
			log.Printf("recreate %s failed: %s", name, e.Error)
		}
	}()
	writeJSON(w, 202, map[string]any{"ok": true, "started": true, "name": name,
		"message": "重建已在后台启动，断网/关页面不影响"})
}

// recreateLocked：重建入口（审计包装）：结果按响应码记审计
func recreateLocked(w http.ResponseWriter, r *http.Request, name string) {
	rec := &fakeRW{header: http.Header{}}
	recreateLockedInner(rec, r)
	action := "container.rebuild"
	if name == selfName {
		action = "self.update"
	}
	if rec.code >= 200 && rec.code < 300 {
		auditOK(action, name)
	} else {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(rec.body.Bytes(), &e)
		auditFail(action, name, fmt.Errorf("%s", e.Error))
	}
	for k, vs := range rec.header {
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	code := rec.code
	if code == 0 {
		code = 200
	}
	w.WriteHeader(code)
	_, _ = w.Write(rec.body.Bytes())
}

// recreateLockedInner：拉取新镜像并按原参数重建容器，失败自动回滚（调用方持锁）
func recreateLockedInner(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	ctx := r.Context()
	ci, full, err := inspect(ctx, id)
	if err != nil {
		writeJSON(w, 502, map[string]any{"error": err.Error()})
		return
	}
	name := strings.TrimPrefix(ci.Name, "/")
	if name == selfName {
		// 自身更新走 helper 自更新流程（0.7.41），不再拦截
		latest, err := startSelfUpdate(ctx, true)
		if err != nil {
			writeJSON(w, 502, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "self_update": true, "target": latest,
			"message": "更新已启动，容器重建中，约 10 秒后刷新页面"})
		return
	}
	cfg, _ := full["Config"].(map[string]any)
	image, _ := cfg["Image"].(string)
	if image == "" {
		writeJSON(w, 400, map[string]any{"error": "容器无镜像信息"})
		return
	}
	setProgress(name, name, "拉取镜像", image, 2, false, "")
	if err := pullImageProgress(ctx, image, func(pct int, detail string) {
		setProgress(name, name, "拉取镜像", detail, 2+pct*68/100, false, "")
	}); err != nil {
		setProgress(name, name, "拉取失败", image, 0, true, err.Error())
		writeJSON(w, 502, map[string]any{"error": "拉取失败: " + err.Error()})
		return
	}
	setProgress(name, name, "停止旧容器", name, 75, false, "")
	wasRunning := ci.State.Running
	if wasRunning {
		code, raw, err := dockerDo(ctx, "POST", "/containers/"+url.PathEscape(id)+"/stop?t=15", nil)
		if err != nil || (code >= 300 && code != 304) {
			writeJSON(w, 502, map[string]any{"error": fmt.Sprintf("停止旧容器失败 %d %s", code, strings.TrimSpace(string(raw)))})
			return
		}
	}
	oldName := name + "-old-" + strconv.FormatInt(time.Now().Unix(), 10)
	if code, raw, err := dockerDo(ctx, "POST", "/containers/"+url.PathEscape(id)+"/rename?name="+url.QueryEscape(oldName), nil); err != nil || code >= 300 {
		note := ""
		if wasRunning {
			if c2, _, e2 := dockerDo(ctx, "POST", "/containers/"+url.PathEscape(id)+"/start", nil); e2 != nil || c2 >= 300 {
				note = "；且旧容器重启失败，请手动启动"
			}
		}
		writeJSON(w, 502, map[string]any{"error": fmt.Sprintf("改名失败 %d %s%s", code, strings.TrimSpace(string(raw)), note)})
		return
	}
	// rollback restores the old container; returns "" on success or
	// a description of what failed (old name kept for manual rescue).
	newID := ""
	rollback := func(msg string) {
		setProgress(name, name, "更新失败，正在回滚", msg, 90, false, "")
		if newID != "" {
			_, _, _ = dockerDo(ctx, "DELETE", "/containers/"+url.PathEscape(newID)+"?force=1", nil)
			newID = ""
		}
		var fails []string
		if code, raw, err := dockerDo(ctx, "POST", "/containers/"+url.PathEscape(id)+"/rename?name="+url.QueryEscape(name), nil); err != nil || code >= 300 {
			fails = append(fails, fmt.Sprintf("改回原名失败 %d %s", code, strings.TrimSpace(string(raw))))
		}
		if wasRunning {
			if code, raw, err := dockerDo(ctx, "POST", "/containers/"+url.PathEscape(id)+"/start", nil); err != nil || (code >= 300 && code != 304) {
				fails = append(fails, fmt.Sprintf("重启旧容器失败 %d %s", code, strings.TrimSpace(string(raw))))
			}
		}
		if len(fails) == 0 {
			setProgress(name, name, "更新失败（已回滚）", msg, 100, true, msg)
			writeJSON(w, 502, map[string]any{"error": msg + "（已回滚旧容器）"})
		} else {
			writeJSON(w, 502, map[string]any{"error": msg + "（回滚失败：" + strings.Join(fails, "；") +
				"；旧容器现名为 " + oldName + "，请手动处理）"})
		}
	}
	setProgress(name, name, "创建新容器", name, 85, false, "")
	createBody := map[string]any{}
	for k, v := range cfg {
		createBody[k] = v
	}
	// Inspect Hostname is usually the old short ID; don't clone it.
	if hn, _ := createBody["Hostname"].(string); hn == shortID(ci.ID) {
		delete(createBody, "Hostname")
	}
	var hostCfg any
	_ = json.Unmarshal(ci.rawHostConfig, &hostCfg)
	createBody["HostConfig"] = hostCfg
	// Networks: create carries only the first endpoint; the rest
	// are connected afterwards, preserving aliases + static IP.
	type netEp struct {
		name string
		ep   map[string]any
	}
	var nets []netEp
	if ns, ok := full["NetworkSettings"].(map[string]any); ok {
		if m, ok := ns["Networks"].(map[string]any); ok {
			names := make([]string, 0, len(m))
			for n := range m {
				names = append(names, n)
			}
			sort.Strings(names)
			for _, netName := range names {
				ep := map[string]any{}
				if netName != "host" && netName != "none" {
					if em, ok := m[netName].(map[string]any); ok {
						if aliases, ok := em["Aliases"].([]any); ok {
							kept := []any{}
							for _, a := range aliases {
								as, _ := a.(string)
								// Drop the old container's ID aliases.
								if as == "" || as == shortID(ci.ID) || as == ci.ID {
									continue
								}
								kept = append(kept, a)
							}
							if len(kept) > 0 {
								ep["Aliases"] = kept
							}
						}
						// Static IP only with a user-configured subnet:
						// bridge / auto-subnet compose nets reject IPAMConfig IPs.
						if netName != "bridge" && networkHasUserSubnet(ctx, netName) {
							ipam := map[string]any{}
							if ip, _ := em["IPAddress"].(string); ip != "" {
								ipam["IPv4Address"] = ip
							}
							if ip6, _ := em["GlobalIPv6Address"].(string); ip6 != "" {
								ipam["IPv6Address"] = ip6
							}
							if len(ipam) > 0 {
								ep["IPAMConfig"] = ipam
							}
						}
						if opts, ok := em["DriverOpts"]; ok && opts != nil {
							ep["DriverOpts"] = opts
						}
					}
				}
				nets = append(nets, netEp{netName, ep})
			}
		}
	}
	if len(nets) > 0 {
		createBody["NetworkingConfig"] = map[string]any{
			"EndpointsConfig": map[string]any{nets[0].name: nets[0].ep},
		}
	}
	var created struct {
		ID string `json:"Id"`
	}
	createErr := dockerJSON(ctx, "POST", "/containers/create?name="+url.QueryEscape(name), createBody, &created)
	if createErr != nil && strings.Contains(createErr.Error(), "user specified IP") {
		// Auto-subnet network: Docker refuses the preserved static
		// IP. Drop IPAMConfig from every endpoint and retry once;
		// the new container gets a fresh DHCP address.
		for i := range nets {
			delete(nets[i].ep, "IPAMConfig")
		}
		if len(nets) > 0 {
			createBody["NetworkingConfig"] = map[string]any{
				"EndpointsConfig": map[string]any{nets[0].name: nets[0].ep},
			}
		}
		created.ID = ""
		createErr = dockerJSON(ctx, "POST", "/containers/create?name="+url.QueryEscape(name), createBody, &created)
	}
	if createErr != nil || created.ID == "" {
		err := createErr
		if err == nil {
			err = fmt.Errorf("docker 未返回新容器 ID")
		}
		rollback("创建失败: " + err.Error())
		return
	}
	newID = created.ID
	for _, ne := range nets[min(1, len(nets)):] {
		body := map[string]any{"Container": created.ID, "EndpointConfig": ne.ep}
		connErr := dockerJSON(ctx, "POST", "/networks/"+url.PathEscape(ne.name)+"/connect", body, nil)
		if connErr != nil && strings.Contains(connErr.Error(), "user specified IP") {
			delete(ne.ep, "IPAMConfig")
			connErr = dockerJSON(ctx, "POST", "/networks/"+url.PathEscape(ne.name)+"/connect", body, nil)
		}
		if connErr != nil {
			err := connErr
			_, _, _ = dockerDo(ctx, "DELETE", "/containers/"+url.PathEscape(created.ID)+"?force=1", nil)
			rollback("连接网络 " + ne.name + " 失败: " + err.Error())
			return
		}
	}
	setProgress(name, name, "启动新容器", name, 95, false, "")
	if wasRunning {
		if code, raw, err := dockerDo(ctx, "POST", "/containers/"+url.PathEscape(created.ID)+"/start", nil); err != nil || (code >= 300 && code != 304) {
			_, _, _ = dockerDo(ctx, "DELETE", "/containers/"+url.PathEscape(created.ID)+"?force=1", nil)
			rollback(fmt.Sprintf("启动失败 %d %s", code, strings.TrimSpace(string(raw))))
			return
		}
	}
	// A5：新容器健康观察 30 秒（运行中+healthcheck 不 unhealthy+
	// 未反复重启）才删旧容器；观察失败回滚旧容器。
	if wasRunning {
		setProgress(name, name, "健康观察", "观察新容器 30 秒", 96, false, "")
		if err := observeContainerHealthy(ctx, created.ID, 30*time.Second); err != nil {
			rollback("新容器健康观察失败: " + err.Error())
			return
		}
	}
	out := map[string]any{"ok": true, "name": name, "image": image}
	if code, raw, err := dockerDo(ctx, "DELETE", "/containers/"+url.PathEscape(id)+"?force=1", nil); err != nil || code >= 300 {
		out["warning"] = fmt.Sprintf("新容器已就绪，但旧容器 %s 删除失败 %d %s，请手动删除",
			oldName, code, strings.TrimSpace(string(raw)))
	}
	setProgress(name, name, "更新完成", name, 100, true, "")
	clearPerfCaches()
	writeJSON(w, 200, out)
}

// observeContainerHealthy：观察期内容器须持续运行、healthcheck
// 不得 unhealthy、RestartCount 不得增加。
func observeContainerHealthy(ctx context.Context, id string, dur time.Duration) error {
	deadline := time.Now().Add(dur)
	restarts := -1
	for {
		ci, full, err := inspect(ctx, id)
		if err != nil {
			return err
		}
		if !ci.State.Running {
			return fmt.Errorf("容器已退出（%s）", ci.State.Status)
		}
		if ci.State.Health != nil && ci.State.Health.Status == "unhealthy" {
			return fmt.Errorf("healthcheck unhealthy")
		}
		if rc, ok := full["RestartCount"].(float64); ok {
			if restarts < 0 {
				restarts = int(rc)
			} else if int(rc) > restarts {
				return fmt.Errorf("容器反复重启")
			}
		}
		if time.Now().After(deadline) {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
}

// splitImageRef：拆分镜像引用为仓库/镜像名/标签
func splitImageRef(ref string) (registry, repo, tag string) {
	tag = "latest"
	name := ref
	if i := strings.Index(ref, "@"); i >= 0 {
		// Digest-pinned ref img@sha256:... — the digest is the
		// manifest reference, not a tag.
		name, tag = ref[:i], ref[i+1:]
	} else if i := strings.LastIndex(ref, ":"); i > strings.LastIndex(ref, "/") {
		name, tag = ref[:i], ref[i+1:]
	}
	parts := strings.Split(name, "/")
	if len(parts) > 1 && (strings.Contains(parts[0], ".") || strings.Contains(parts[0], ":") || parts[0] == "localhost") {
		registry = parts[0]
		repo = strings.Join(parts[1:], "/")
	} else {
		registry = "registry-1.docker.io"
		repo = name
		if !strings.Contains(repo, "/") {
			repo = "library/" + repo
		}
	}
	return
}

// isLocalProductImage：本地构建的产品镜像（tesea/tesen，无注册表
// 主机前缀）绝不拉取——远程不存在同名仓库，拉取必失败刷屏；
// 带注册表主机的同名镜像（如 ghcr.io/.../tesea）不受影响。
func isLocalProductImage(ref string) bool {
	name := ref
	if i := strings.Index(name, "@"); i >= 0 {
		name = name[:i]
	}
	if i := strings.LastIndex(name, ":"); i > strings.LastIndex(name, "/") {
		name = name[:i]
	}
	parts := strings.Split(name, "/")
	if len(parts) > 1 && (strings.Contains(parts[0], ".") || strings.Contains(parts[0], ":") || parts[0] == "localhost") {
		return false // 带注册表主机，是远程镜像
	}
	base := strings.ToLower(parts[len(parts)-1])
	return base == "tesea" || base == "tesen"
}

// pullImage：拉取镜像（本地产品镜像硬拦截，绝不发出拉取请求）
func pullImage(ctx context.Context, ref string) error { return pullImageProgress(ctx, ref, nil) }

// pullImageProgress：流式拉取并回调进度（按层汇总 current/total）
func pullImageProgress(ctx context.Context, ref string, cb func(pct int, detail string)) error {
	if isLocalProductImage(ref) {
		return fmt.Errorf("本地镜像 %s 不拉取（本地构建，无远程仓库）", ref)
	}
	var q url.Values
	if strings.Contains(ref, "@") {
		q = url.Values{"fromImage": {ref}}
	} else {
		_, _, tag := splitImageRef(ref)
		name := ref
		if i := strings.LastIndex(ref, ":"); i > strings.LastIndex(ref, "/") {
			name = ref[:i]
		}
		q = url.Values{"fromImage": {name}, "tag": {tag}}
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 10*time.Minute)
		defer cancel()
	}
	req, err := http.NewRequestWithContext(ctx, "POST", "http://docker/images/create?"+q.Encode(), nil)
	if err != nil {
		return err
	}
	resp, err := dockerClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		return fmt.Errorf("%s", strings.TrimSpace(string(raw)))
	}
	type layer struct {
		cur, tot int64
		done     bool
	}
	layers := map[string]*layer{}
	dec := json.NewDecoder(resp.Body)
	for {
		var m struct {
			Status         string                         `json:"status"`
			ID             string                         `json:"id"`
			Error          string                         `json:"error"`
			ProgressDetail struct{ Current, Total int64 } `json:"progressDetail"`
		}
		if err := dec.Decode(&m); err != nil {
			if err == io.EOF {
				break
			}
			return err
		}
		if m.Error != "" {
			return fmt.Errorf("%s", m.Error)
		}
		if m.ID != "" {
			l := layers[m.ID]
			if l == nil {
				l = &layer{}
				layers[m.ID] = l
			}
			if m.ProgressDetail.Total > 0 {
				l.tot = m.ProgressDetail.Total
			}
			if m.ProgressDetail.Current > 0 {
				l.cur = m.ProgressDetail.Current
			}
			if strings.Contains(m.Status, "Download complete") || strings.Contains(m.Status, "Already exists") || strings.Contains(m.Status, "Pull complete") {
				l.done = true
				if l.tot > 0 {
					l.cur = l.tot
				}
			}
		}
		if cb != nil {
			var cur, tot int64
			doneN := 0
			for _, l := range layers {
				cur += l.cur
				tot += l.tot
				if l.done {
					doneN++
				}
			}
			pct := 0
			if tot > 0 {
				pct = int(cur * 100 / tot)
			} else if len(layers) > 0 {
				pct = doneN * 100 / len(layers)
			}
			detail := m.Status
			if len(layers) > 0 {
				detail = fmt.Sprintf("%s · %d/%d 层", m.Status, doneN, len(layers))
			}
			cb(pct, detail)
		}
	}
	if cb != nil {
		cb(100, "拉取完成")
	}
	return nil
}

// imageItem：镜像列表项结构
type imageItem struct {
	ID          string   `json:"Id"`
	RepoTags    []string `json:"RepoTags"`
	RepoDigests []string `json:"RepoDigests"`
	Size        int64    `json:"Size"`
	Created     int64    `json:"Created"`
}

// apiImages：接口：镜像列表
func apiImages(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var imgs []imageItem
	if err := dockerJSON(ctx, "GET", "/images/json?all=0", nil, &imgs); err != nil {
		writeJSON(w, 502, map[string]any{"error": err.Error()})
		return
	}
	var conts []containerListItem
	if err := dockerJSON(ctx, "GET", "/containers/json?all=1", nil, &conts); err != nil {
		writeJSON(w, 502, map[string]any{"error": err.Error()})
		return
	}
	used := map[string]bool{}
	for _, c := range conts {
		used[c.ImageID] = true
	}
	type out struct {
		ID      string   `json:"id"`
		Tags    []string `json:"tags"`
		Digests []string `json:"digests,omitempty"`
		Size    int64    `json:"size"`
		Created int64    `json:"created"`
		Used    bool     `json:"used"`
	}
	results := []out{}
	for _, im := range imgs {
		tags := []string{}
		for _, t := range im.RepoTags {
			if t != "" && t != "<none>:<none>" {
				tags = append(tags, t)
			}
		}
		if len(tags) == 0 {
			tags = []string{"<none>:<none>"}
		}
		results = append(results, out{
			ID: shortID(im.ID), Tags: tags,
			Digests: im.RepoDigests, Size: im.Size, Created: im.Created,
			Used: used[im.ID],
		})
	}
	sort.Slice(results, func(i, j int) bool { return results[i].Created > results[j].Created })
	writeJSON(w, 200, map[string]any{"images": results})
}

// translateImageDeleteError：把 Docker 删除镜像的英文报错翻成中文可操作提示
func translateImageDeleteError(code int, raw []byte) string {
	msg := strings.ToLower(string(raw))
	switch {
	case strings.Contains(msg, "dependent child"):
		return "有子镜像依赖（新版本镜像基于它构建），需先删新版本"
	case strings.Contains(msg, "being used by") || strings.Contains(msg, "is in use") || strings.Contains(msg, "used by container"):
		return "正被容器使用，不能删除"
	case strings.Contains(msg, "no such image"):
		return "镜像不存在（可能已删除）"
	case code == 409:
		return "与现有镜像/容器冲突，暂时不能删除"
	default:
		return fmt.Sprintf("删除失败（%d）", code)
	}
}

// deleteImageTags：按 tag 逐个删（只摘标签，不因父子依赖冲突）；
// 无 tag 时按 ID 删。返回失败的 ref 与中文原因，全部成功返回空。
func deleteImageTags(ctx context.Context, tags []string, id string) []string {
	refs := []string{}
	for _, t := range tags {
		if t != "" && t != "<none>:<none>" {
			refs = append(refs, t)
		}
	}
	if len(refs) == 0 {
		refs = []string{id}
	}
	var fails []string
	for _, ref := range refs {
		code, raw, err := dockerDo(ctx, "DELETE", "/images/"+url.PathEscape(ref)+"?force=0&noprune=0", nil)
		if err != nil {
			fails = append(fails, ref+"：删除请求失败")
			continue
		}
		if code >= 300 {
			fails = append(fails, ref+"："+translateImageDeleteError(code, raw))
		}
	}
	return fails
}

// apiImageDelete：删除未使用镜像（使用中拒绝，多 tag 逐个删）
func apiImageDelete(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := r.PathValue("id")
	var imgs []imageItem
	if err := dockerJSON(ctx, "GET", "/images/json?all=0", nil, &imgs); err != nil {
		writeJSON(w, 502, map[string]any{"error": err.Error()})
		return
	}
	var target *imageItem
	for i := range imgs {
		if shortID(imgs[i].ID) == id || imgs[i].ID == id || strings.TrimPrefix(imgs[i].ID, "sha256:") == id {
			target = &imgs[i]
			break
		}
	}
	if target == nil {
		writeJSON(w, 404, map[string]any{"error": "镜像不存在"})
		return
	}
	var conts []containerListItem
	if err := dockerJSON(ctx, "GET", "/containers/json?all=1", nil, &conts); err != nil {
		writeJSON(w, 502, map[string]any{"error": err.Error()})
		return
	}
	for _, c := range conts {
		if c.ImageID == target.ID {
			writeJSON(w, 409, map[string]any{"error": "镜像使用中（容器 " + containerName(c) + "），不能删除"})
			return
		}
	}
	tags := []string{}
	for _, t := range target.RepoTags {
		if t != "" && t != "<none>:<none>" {
			tags = append(tags, t)
		}
	}
	if fails := deleteImageTags(ctx, tags, target.ID); len(fails) > 0 {
		writeJSON(w, 502, map[string]any{"error": "删除失败：" + strings.Join(fails, "；")})
		return
	}
	// tag 摘完后若无子镜像依赖，再按 ID 回收层（有依赖时失败忽略，层与子镜像共享）
	_, _, _ = dockerDo(ctx, "DELETE", "/images/"+url.PathEscape(target.ID)+"?force=0&noprune=0", nil)
	writeJSON(w, 200, map[string]any{"ok": true, "deleted": tags, "size": target.Size})
}

// remoteDigest queries the registry manifest digest for a ref.
// remoteDigestFetch：查远程镜像摘要（判断是否有更新，缓存见 bgroup.go）
func remoteDigestFetch(ctx context.Context, ref string) (string, error) {
	registry, repo, tag := splitImageRef(ref)
	manifestURL := "https://" + registry + "/v2/" + repo + "/manifests/" + tag
	do := func(token string) (*http.Response, error) {
		req, err := http.NewRequestWithContext(ctx, "GET", manifestURL, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", strings.Join([]string{
			"application/vnd.docker.distribution.manifest.list.v2+json",
			"application/vnd.oci.image.index.v1+json",
			"application/vnd.docker.distribution.manifest.v2+json",
			"application/vnd.oci.image.manifest.v1+json",
		}, ","))
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		return registryClient.Do(req)
	}
	resp, err := do("")
	if err != nil {
		return "", err
	}
	if resp.StatusCode == 401 {
		challenge := resp.Header.Get("Www-Authenticate")
		resp.Body.Close()
		token, err := fetchRegistryToken(ctx, challenge)
		if err != nil {
			return "", err
		}
		resp, err = do(token)
		if err != nil {
			return "", err
		}
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("registry %d", resp.StatusCode)
	}
	if d := resp.Header.Get("Docker-Content-Digest"); d != "" {
		return d, nil
	}
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

var ansiRe = regexp.MustCompile(`\x1b\[[0-9;]*m`)

var challengeRe = regexp.MustCompile(`(\w+)="([^"]*)"`)

// fetchRegistryToken：向镜像仓库换取拉取令牌
func fetchRegistryToken(ctx context.Context, challenge string) (string, error) {
	params := map[string]string{}
	for _, m := range challengeRe.FindAllStringSubmatch(challenge, -1) {
		params[m[1]] = m[2]
	}
	realm := params["realm"]
	if realm == "" {
		return "", fmt.Errorf("registry 无鉴权 realm")
	}
	u, err := url.Parse(realm)
	if err != nil {
		return "", err
	}
	q := u.Query()
	if params["service"] != "" {
		q.Set("service", params["service"])
	}
	if params["scope"] != "" {
		q.Set("scope", params["scope"])
	}
	u.RawQuery = q.Encode()
	req, _ := http.NewRequestWithContext(ctx, "GET", u.String(), nil)
	resp, err := registryClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var body struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&body)
	if body.Token != "" {
		return body.Token, nil
	}
	if body.AccessToken != "" {
		return body.AccessToken, nil
	}
	return "", fmt.Errorf("registry token 获取失败 %d", resp.StatusCode)
}

// apiCheckUpdates：接口：检查全部容器镜像是否有更新
func apiCheckUpdates(w http.ResponseWriter, r *http.Request) {
	// 可选 {refresh:true} 跳过远程 digest 缓存强制重查（B9）
	var reqBody struct {
		Refresh bool `json:"refresh"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&reqBody)
	}
	ctx := r.Context()
	var imgs []imageItem
	if err := dockerJSON(ctx, "GET", "/images/json?all=0", nil, &imgs); err != nil {
		writeJSON(w, 502, map[string]any{"error": err.Error()})
		return
	}
	type result struct {
		Ref    string `json:"ref"`
		Status string `json:"status"` // latest|update|skipped|unknown
		Detail string `json:"detail,omitempty"`
	}
	seen := map[string]bool{}
	var refs []struct {
		ref     string
		digests []string
	}
	for _, im := range imgs {
		for _, t := range im.RepoTags {
			if t == "<none>:<none>" || seen[t] {
				continue
			}
			seen[t] = true
			refs = append(refs, struct {
				ref     string
				digests []string
			}{t, im.RepoDigests})
		}
	}
	results := make([]result, len(refs))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 6)
	for i, item := range refs {
		wg.Add(1)
		go func(i int, ref string, digests []string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			if isLocalProductImage(ref) || len(digests) == 0 {
				// 本地构建镜像（含 tesea/tesen 各版本与回滚标签）无远程
				// 仓库可查，属正常跳过，不算「无法确认」。
				results[i] = result{ref, "skipped", "本地构建，无远程仓库，已跳过"}
				return
			}
			cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
			defer cancel()
			remote, err := remoteDigestMode(cctx, ref, reqBody.Refresh)
			if err != nil {
				results[i] = result{ref, "unknown", "远程查询失败: " + err.Error()}
				return
			}
			for _, d := range digests {
				if strings.HasSuffix(d, "@"+remote) {
					results[i] = result{ref, "latest", ""}
					return
				}
			}
			results[i] = result{ref, "update", "远程 digest 已变化"}
		}(i, item.ref, item.digests)
	}
	wg.Wait()
	sort.Slice(results, func(i, j int) bool { return results[i].Ref < results[j].Ref })
	writeJSON(w, 200, map[string]any{"results": results})
}

// apiPull：接口：拉取指定镜像
func apiPull(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Image string `json:"image"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	if body.Image == "" {
		writeJSON(w, 400, map[string]any{"error": "缺镜像名"})
		return
	}
	setProgress(body.Image, body.Image, "拉取镜像", body.Image, 2, false, "")
	if err := pullImageProgress(r.Context(), body.Image, func(pct int, detail string) {
		setProgress(body.Image, body.Image, "拉取镜像", detail, pct, false, "")
	}); err != nil {
		setProgress(body.Image, body.Image, "拉取失败", body.Image, 0, true, err.Error())
		writeJSON(w, 502, map[string]any{"error": err.Error()})
		return
	}
	setProgress(body.Image, body.Image, "拉取完成", body.Image, 100, true, "")
	clearPerfCaches()
	writeJSON(w, 200, map[string]any{"ok": true})
}

// apiSystemDF：接口：Docker 磁盘占用汇总（B9：结果缓存 30 秒，
// /system/df 本身是 Docker 侧重活；清理后 clearPerfCaches 失效）
func apiSystemDF(w http.ResponseWriter, r *http.Request) {
	if r.URL.Query().Get("refresh") != "1" {
		perfMu.Lock()
		cached, at := systemDFCache, systemDFAt
		perfMu.Unlock()
		if cached != nil && time.Since(at) < 30*time.Second {
			writeJSON(w, 200, cached)
			return
		}
	}
	ctx := r.Context()
	var df struct {
		Images []struct {
			ID         string   `json:"Id"`
			RepoTags   []string `json:"RepoTags"`
			Size       int64    `json:"Size"`
			Created    int64    `json:"Created"`
			Containers int      `json:"Containers"`
		} `json:"Images"`
		BuildCache []struct {
			Size   int64 `json:"Size"`
			InUse  bool  `json:"InUse"`
			Shared bool  `json:"Shared"`
		} `json:"BuildCache"`
	}
	if err := dockerJSON(ctx, "GET", "/system/df", nil, &df); err != nil {
		writeJSON(w, 502, map[string]any{"error": err.Error()})
		return
	}
	var danglingCount int
	var danglingSize int64
	type unusedImg struct {
		ID   string   `json:"id"`
		Tags []string `json:"tags"`
		Size int64    `json:"size"`
	}
	unusedTagged := []unusedImg{}
	var unusedTaggedSize int64
	for _, im := range df.Images {
		tags := []string{}
		for _, t := range im.RepoTags {
			if t != "" && t != "<none>:<none>" {
				tags = append(tags, t)
			}
		}
		if len(tags) == 0 {
			danglingCount++
			danglingSize += im.Size
		} else if im.Containers <= 0 {
			unusedTagged = append(unusedTagged, unusedImg{ID: im.ID, Tags: tags, Size: im.Size})
			unusedTaggedSize += im.Size
		}
	}
	sort.Slice(unusedTagged, func(i, j int) bool { return unusedTagged[i].Size > unusedTagged[j].Size })
	var cacheSize, cacheReclaim int64
	for _, c := range df.BuildCache {
		cacheSize += c.Size
		if !c.InUse && !c.Shared {
			cacheReclaim += c.Size
		}
	}
	outDF := map[string]any{
		"dangling_images": danglingCount, "dangling_images_size": danglingSize,
		"unused_tagged": unusedTagged, "unused_tagged_size": unusedTaggedSize,
		"unused_images": danglingCount + len(unusedTagged), "unused_images_size": danglingSize + unusedTaggedSize,
		"build_cache_size": cacheSize, "build_cache_reclaimable": cacheReclaim,
	}
	perfMu.Lock()
	systemDFCache, systemDFAt = outDF, time.Now()
	perfMu.Unlock()
	writeJSON(w, 200, outDF)
}

// apiPrune：接口：清理无标签/未使用镜像（勾选才删）
func apiPrune(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Images   bool     `json:"images"`
		Cache    bool     `json:"cache"`
		ImageIDs []string `json:"image_ids"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	ctx := r.Context()
	out := map[string]any{"ok": true}
	if body.Images {
		// dangling only — never prune tagged images implicitly.
		filters := url.QueryEscape(`{"dangling":{"true":true}}`)
		code, raw, err := dockerDo(ctx, "POST", "/images/prune?filters="+filters, nil)
		if err != nil || code >= 300 {
			writeJSON(w, 502, map[string]any{"error": fmt.Sprintf("镜像清理失败 %d %s", code, strings.TrimSpace(string(raw)))})
			return
		}
		var res struct {
			ImagesDeleted  []map[string]any `json:"ImagesDeleted"`
			SpaceReclaimed uint64           `json:"SpaceReclaimed"`
		}
		_ = json.Unmarshal(raw, &res)
		out["images_reclaimed"] = res.SpaceReclaimed
		out["images_deleted"] = len(res.ImagesDeleted)
	}
	if len(body.ImageIDs) > 0 {
		// Explicitly selected unused tagged images only; verify not in use.
		var df struct {
			Images []struct {
				ID         string   `json:"Id"`
				RepoTags   []string `json:"RepoTags"`
				Size       int64    `json:"Size"`
				Created    int64    `json:"Created"`
				Containers int      `json:"Containers"`
			} `json:"Images"`
		}
		if err := dockerJSON(ctx, "GET", "/system/df", nil, &df); err != nil {
			writeJSON(w, 502, map[string]any{"error": err.Error()})
			return
		}
		type sel struct {
			id      string
			tags    []string
			size    int64
			created int64
		}
		byID := map[string]sel{}
		containersByID := map[string]int{}
		for _, im := range df.Images {
			byID[im.ID] = sel{id: im.ID, tags: im.RepoTags, size: im.Size, created: im.Created}
			containersByID[im.ID] = im.Containers
		}
		deleted, failed := 0, []string{}
		var reclaimed int64
		var queue []sel
		for _, id := range body.ImageIDs {
			im, ok := byID[id]
			if !ok || containersByID[id] > 0 {
				name := id
				if ok && len(im.tags) > 0 {
					name = im.tags[0]
				}
				failed = append(failed, name+"：使用中或不存在")
				continue
			}
			queue = append(queue, im)
		}
		// 子镜像先删：新版本（子）排前面，父镜像随后才可回收；
		// 按 tag 摘标签本身不受依赖冲突，多轮重试兜底顺序问题。
		sort.Slice(queue, func(i, j int) bool { return queue[i].created > queue[j].created })
		for len(queue) > 0 {
			var rest []sel
			progress := false
			for _, im := range queue {
				if fails := deleteImageTags(ctx, im.tags, im.id); len(fails) > 0 {
					rest = append(rest, im)
					continue
				}
				// tag 已摘；无子依赖时顺手按 ID 回收层，有依赖忽略
				_, _, _ = dockerDo(ctx, "DELETE", "/images/"+url.PathEscape(im.id)+"?force=0&noprune=0", nil)
				deleted++
				reclaimed += im.size
				progress = true
			}
			if !progress {
				for _, im := range rest {
					name := im.id
					if len(im.tags) > 0 {
						name = im.tags[0]
					}
					failed = append(failed, name+"：有子镜像依赖或正被使用，先删新版本/停用容器后再试")
				}
				break
			}
			queue = rest
		}
		out["tagged_deleted"] = deleted
		out["tagged_reclaimed"] = reclaimed
		out["tagged_failed"] = failed
	}
	if body.Cache {
		code, raw, err := dockerDo(ctx, "POST", "/build/prune", nil)
		if err != nil || code >= 300 {
			writeJSON(w, 502, map[string]any{"error": fmt.Sprintf("缓存清理失败 %d %s", code, strings.TrimSpace(string(raw)))})
			return
		}
		var res struct {
			SpaceReclaimed uint64 `json:"SpaceReclaimed"`
		}
		_ = json.Unmarshal(raw, &res)
		out["cache_reclaimed"] = res.SpaceReclaimed
	}
	clearPerfCaches()
	writeJSON(w, 200, out)
}

// main：程序入口：加载数据、启动后台循环、注册路由、监听端口
func main() {
	if len(os.Args) > 1 && os.Args[1] == "version" {
		fmt.Println("tesen", version)
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "self-update-helper" {
		runSelfUpdateHelper()
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "agent" {
		_ = os.Setenv("AGENT_MODE", "1")
	}
	if agentMode() {
		runAgent()
		return
	}
	loadAuth()
	resumeSelfUpdateWatch()
	checkAgentBinsStartup()
	loadNodes()
	loadSettings()
	loadTG()
	go autoUpdateLoop()
	go selfAutoUpdateLoop()
	go alertLoop()
	go expiryLoop()
	go monthlyTrafficLoop()
	go nodeAutoUpdateLoop()
	go tgPollLoop()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"ok": true, "version": version, "service": "tesen", "agent_bin_ok": agentBinsOKCached()})
	})
	mux.HandleFunc("GET /api/auth/state", func(w http.ResponseWriter, r *http.Request) {
		authMu.Lock()
		needSetup := auth == nil
		authMu.Unlock()
		// B10：未登录不回显管理员账号（防账号枚举）
		isAuthed := authed(r)
		uname := ""
		if isAuthed {
			refreshSessionIfNeeded(w, r)
			authMu.Lock()
			if auth != nil {
				uname = auth.Username
			}
			authMu.Unlock()
		}
		writeJSON(w, 200, map[string]any{"need_setup": needSetup && !authCorrupt, "authed": isAuthed, "username": uname, "auth_corrupt": authCorrupt})
	})
	mux.HandleFunc("POST /api/auth/setup", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Username string `json:"username"`
			Password string `json:"password"`
		}
		if !readJSON(w, r, &body) {
			return
		}
		authMu.Lock()
		defer authMu.Unlock()
		if authCorrupt {
			writeJSON(w, 500, map[string]any{"error": "auth.json 损坏，已锁定初始化，请人工修复数据文件后重启"})
			return
		}
		if auth != nil {
			writeJSON(w, 409, map[string]any{"error": "已设置过密码"})
			return
		}
		if len(body.Password) < 8 {
			writeJSON(w, 400, map[string]any{"error": "密码至少 8 位"})
			return
		}
		body.Username = strings.TrimSpace(body.Username)
		if body.Username == "" {
			body.Username = "admin"
		}
		a := &authState{Username: body.Username, Salt: randHex(16), Secret: randHex(32)}
		h, err := hashPwBcrypt(body.Password)
		if err != nil {
			writeJSON(w, 500, map[string]any{"error": err.Error()})
			return
		}
		a.Hash = h
		if err := saveAuth(a); err != nil {
			writeJSON(w, 500, map[string]any{"error": err.Error()})
			return
		}
		auth = a
		sessionEpoch.Store(a.Epoch)
		authSecret.Store(a.Secret)
		setSession(w, r)
		writeJSON(w, 200, map[string]any{"ok": true})
	})
	mux.HandleFunc("POST /api/auth/login", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Username string `json:"username"`
			Password string `json:"password"`
		}
		if !readJSON(w, r, &body) {
			return
		}
		ip := clientIP(r)
		if loginLocked(ip, body.Username) {
			writeJSON(w, 429, map[string]any{"error": "尝试过多，10 分钟后再试"})
			return
		}
		authMu.Lock()
		userOK := auth != nil &&
			(auth.Username == "" || strings.TrimSpace(body.Username) == auth.Username)
		var snapshot *authState
		if auth != nil {
			cp := *auth
			snapshot = &cp
		}
		authMu.Unlock()
		// 用户名不对也跑一次 bcrypt（verifyPw 内 dummy），
		// 防时序枚举；bcrypt 不在 authMu 内跑（0.04 核帽下
		// 持锁数秒会堵死其它认证请求）。
		ok := userOK && verifyPw(snapshot, body.Password)
		if !userOK {
			verifyPw(nil, body.Password)
		}
		if !ok {
			loginRecordFailure(ip, body.Username)
			writeJSON(w, 401, map[string]any{"error": "账号或密码不对"})
			return
		}
		loginClear(ip, body.Username)
		// 透明重哈希：旧 SHA256 格式登录成功即升级 bcrypt。
		if !isBcryptHash(snapshot.Hash) {
			if h, err := hashPwBcrypt(body.Password); err == nil {
				authMu.Lock()
				if auth != nil && auth.Hash == snapshot.Hash {
					auth.Hash = h
					if err := saveAuth(auth); err != nil {
						log.Printf("密码哈希升级落盘失败: %v", err)
					} else {
						log.Printf("管理员密码哈希已升级为 bcrypt")
					}
				}
				authMu.Unlock()
			}
		}
		setSession(w, r)
		writeJSON(w, 200, map[string]any{"ok": true})
	})
	mux.HandleFunc("POST /api/auth/logout", func(w http.ResponseWriter, r *http.Request) {
		// Revoke server-side too: the old cookie must stop working
		// even if copied (P1-4). Only a valid session can revoke,
		// so strangers can't log the admin out.
		if authed(r) {
			if err := revokeSessions(); err != nil {
				writeJSON(w, 500, map[string]any{"error": "会话撤销落盘失败: " + err.Error()})
				return
			}
		}
		http.SetCookie(w, &http.Cookie{Name: "td_session", Value: "", Path: "/", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: cookieSecure(r)})
		writeJSON(w, 200, map[string]any{"ok": true})
	})
	mux.HandleFunc("POST /api/auth/change-password", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Username    string `json:"username"`
			OldPassword string `json:"old_password"`
			NewPassword string `json:"new_password"`
		}
		if !readJSON(w, r, &body) {
			return
		}
		if body.NewPassword != "" && len(body.NewPassword) < 8 {
			writeJSON(w, 400, map[string]any{"error": "新密码至少 8 位"})
			return
		}
		authMu.Lock()
		var snapshot *authState
		if auth != nil {
			cp := *auth
			snapshot = &cp
		}
		authMu.Unlock()
		if !verifyPw(snapshot, body.OldPassword) {
			writeJSON(w, 401, map[string]any{"error": "旧密码不对"})
			return
		}
		authMu.Lock()
		if auth == nil {
			authMu.Unlock()
			writeJSON(w, 401, map[string]any{"error": "旧密码不对"})
			return
		}
		// Secret stays (TG/node token encryption derives from it);
		// salt+hash rotate and every other session is revoked.
		if u := strings.TrimSpace(body.Username); u != "" {
			auth.Username = u
		}
		if body.NewPassword != "" {
			h, err := hashPwBcrypt(body.NewPassword)
			if err != nil {
				authMu.Unlock()
				writeJSON(w, 500, map[string]any{"error": err.Error()})
				return
			}
			auth.Salt = randHex(16)
			auth.Hash = h
		} else if !isBcryptHash(auth.Hash) {
			// 只改用户名也顺手把旧格式升级（旧密码已验证）。
			if h, err := hashPwBcrypt(body.OldPassword); err == nil {
				auth.Hash = h
			}
		}
		auth.Epoch++
		sessionEpoch.Store(auth.Epoch)
		err := saveAuth(auth)
		authMu.Unlock()
		if err != nil {
			writeJSON(w, 500, map[string]any{"error": "落盘失败: " + err.Error()})
			return
		}
		setSession(w, r) // fresh cookie for this browser only
		writeJSON(w, 200, map[string]any{"ok": true})
	}))

	mux.HandleFunc("GET /api/containers", requireAuth(apiContainers))
	mux.HandleFunc("POST /api/containers/{id}/{action}", requireAuth(apiContainerAction))
	mux.HandleFunc("GET /api/containers/{id}/logs", requireAuth(apiContainerLogs))
	mux.HandleFunc("POST /api/containers/{id}/logs/clear", requireAuth(apiContainerLogsClear))
	mux.HandleFunc("POST /api/containers/{id}/recreate", requireAuth(apiContainerRecreateAsync))
	mux.HandleFunc("GET /api/images", requireAuth(apiImages))
	mux.HandleFunc("POST /api/images/check-updates", requireAuth(apiCheckUpdates))
	mux.HandleFunc("POST /api/images/pull", requireAuth(apiPull))
	mux.HandleFunc("GET /api/update-progress", requireAuth(apiUpdateProgress))
	mux.HandleFunc("GET /api/self-update/check", requireAuth(apiSelfUpdateCheck))
	mux.HandleFunc("POST /api/self-update", requireAuth(apiSelfUpdate))
	mux.HandleFunc("DELETE /api/images/{id}", requireAuth(apiImageDelete))
	mux.HandleFunc("GET /api/system/df", requireAuth(apiSystemDF))
	mux.HandleFunc("GET /api/system", requireAuth(apiSystem))
	mux.HandleFunc("GET /api/settings", requireAuth(apiSettings))
	mux.HandleFunc("POST /api/settings", requireAuth(apiSettings))
	mux.HandleFunc("POST /api/settings/theme", requireAuth(apiSettingsTheme))
	mux.HandleFunc("GET /api/compose", requireAuth(apiComposeList))
	mux.HandleFunc("GET /api/compose/{name}", requireAuth(apiComposeFile))
	mux.HandleFunc("POST /api/compose/{name}", requireAuth(apiComposeFile))
	mux.HandleFunc("POST /api/compose/{name}/{action}", requireAuth(apiComposeAction))
	mux.HandleFunc("GET /api/files", requireAuth(apiFiles))
	mux.HandleFunc("POST /api/files/op", requireAuth(apiFileOp))
	mux.HandleFunc("GET /api/volumes-networks", requireAuth(apiVolumesNetworks))
	mux.HandleFunc("DELETE /api/containers/{id}", requireAuth(apiContainerDelete))
	mux.HandleFunc("GET /api/containers/{id}/inspect", requireAuth(apiContainerInspect))
	mux.HandleFunc("GET /api/backup", requireAuth(apiBackup))
	mux.HandleFunc("POST /api/backup/import", requireAuth(apiBackupImport))
	mux.HandleFunc("GET /api/audit", requireAuth(apiAudit))
	mux.HandleFunc("POST /api/prune", requireAuth(apiPrune))
	mux.HandleFunc("GET /api/tg", requireAuth(apiTG))
	mux.HandleFunc("POST /api/tg/token", requireAuth(apiTGToken))
	mux.HandleFunc("POST /api/tg/bind-code", requireAuth(apiTGBindCode))
	mux.HandleFunc("POST /api/tg/unbind", requireAuth(apiTGUnbind))
	mux.HandleFunc("POST /api/tg/test", requireAuth(apiTGTest))
	mux.HandleFunc("GET /agent-bin/install.sh", apiAgentInstall)
	mux.HandleFunc("GET /agent-bin/{name}", apiAgentBin)
	mux.HandleFunc("POST /agent-bin/report", apiAgentReport)
	mux.HandleFunc("GET /agent-bin/version", apiAgentVersion)
	mux.HandleFunc("GET /api/nodes/pending", requireAuth(apiPendingNode))
	mux.HandleFunc("POST /api/nodes/install-code", requireAuth(apiInstallCode))
	mux.HandleFunc("DELETE /api/nodes/pending", requireAuth(apiPendingNode))
	mux.HandleFunc("GET /api/nodes", requireAuth(apiNodes))
	mux.HandleFunc("POST /api/nodes", requireAuth(apiNodes))
	mux.HandleFunc("DELETE /api/nodes/{id}", requireAuth(apiNodeDelete))
	mux.HandleFunc("PUT /api/nodes/local", requireAuth(apiLocalNodeMeta))
	mux.HandleFunc("POST /api/nodes/local/renew", requireAuth(apiLocalNodeRenew))
	mux.HandleFunc("PUT /api/nodes/{id}", requireAuth(apiNodeMeta))
	mux.HandleFunc("GET /api/nodes/{id}/traffic", requireAuth(apiNodeTraffic))
	mux.HandleFunc("POST /api/nodes/{id}/renew", requireAuth(apiNodeRenew))
	mux.HandleFunc("POST /api/nodes/{id}/update", requireAuth(apiNodeUpdate))
	mux.HandleFunc("GET /api/nodes/{id}/containers", requireAuth(apiNodeContainers))
	mux.HandleFunc("POST /api/nodes/{id}/containers/{cid}/{action}", requireAuth(apiNodeContainerAction))
	mux.HandleFunc("GET /api/nodes/{id}/files", requireAuth(nodeFileProxy("list")))
	mux.HandleFunc("GET /api/nodes/{id}/files/download", requireAuth(nodeFileProxy("download")))
	mux.HandleFunc("POST /api/nodes/{id}/files/upload", requireAuth(nodeFileProxy("upload")))
	mux.HandleFunc("POST /api/nodes/{id}/files/delete", requireAuth(nodeFileProxy("delete")))
	mux.HandleFunc("POST /api/nodes/{id}/files/mkdir", requireAuth(nodeFileProxy("mkdir")))
	mux.HandleFunc("POST /api/containers/batch", requireAuth(apiContainerBatch))
	mux.HandleFunc("POST /api/containers/{id}/exec", requireAuth(apiContainerExec))
	mux.HandleFunc("GET /api/ports", requireAuth(apiPorts))
	mux.HandleFunc("GET /api/disk-rank", requireAuth(apiDiskRank))
	mux.HandleFunc("POST /api/alerts/test", requireAuth(apiAlertTest))
	mux.HandleFunc("GET /{$}", serveIndex)

	addr := env("ADDR", ":8420")
	log.Printf("Tesen %s listening %s (sock %s)", version, addr, sockPath)
	srv := &http.Server{Addr: addr, Handler: secureHandler(mux), ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout: 10 * time.Minute, IdleTimeout: 120 * time.Second, MaxHeaderBytes: 1 << 20}
	log.Fatal(srv.ListenAndServe())
}

// cookieSecure：Secure 属性按请求动态决定（对齐 Tesea）：
// 直连 TLS 或反代 X-Forwarded-Proto=https 时置 Secure；
// 局域网明文 http 保持 false，免得登录 Cookie 被浏览器丢弃。
func cookieSecure(r *http.Request) bool {
	if r == nil {
		return false
	}
	if r.TLS != nil {
		return true
	}
	proto := r.Header.Get("X-Forwarded-Proto")
	if i := strings.IndexByte(proto, ','); i >= 0 {
		proto = proto[:i]
	}
	return strings.EqualFold(strings.TrimSpace(proto), "https")
}

// setSession：写入登录会话 Cookie
func setSession(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name: "td_session", Value: sessionToken(), Path: "/",
		HttpOnly: true, SameSite: http.SameSiteLaxMode,
		Secure: cookieSecure(r),
		MaxAge: 30 * 24 * 3600,
	})
}
