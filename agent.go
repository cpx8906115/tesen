// 本文件：Agent 远程节点（同二进制 AGENT_MODE 模式）、节点到期/续费/费用、
// 出入站流量统计、批量操作、容器终端、端口一览、磁盘排行、
// 资源告警与健康巡检。
package main

// Agent nodes + practical extras (0.6.0):
// - Remote Agent: same binary with AGENT_MODE=1 + AGENT_TOKEN.
//   Only /agent/* endpoints, Bearer token (constant-time compare),
//   no admin password/session surface on the remote host.
//   Node tokens are stored AES-GCM encrypted (same key as TG token).
// - Resource alerts + health patrol loop (TG/webhook via notify()).
// - Batch container actions, one-shot exec terminal, port overview,
//   disk usage ranking.

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// ---------- agent mode (remote host) ----------

// agentMode：是否为 Agent 远程节点模式
func agentMode() bool { return os.Getenv("AGENT_MODE") == "1" }

// requireAgentToken：Agent 接口令牌鉴权（常量时间比较）
func requireAgentToken(fn http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		want := os.Getenv("AGENT_TOKEN")
		authz := r.Header.Get("Authorization")
		// Bearer prefix is mandatory, not optional (P3).
		got, hasPrefix := strings.CutPrefix(authz, "Bearer ")
		if want == "" || !hasPrefix || subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
			writeJSON(w, 401, map[string]any{"error": "令牌无效"})
			return
		}
		fn(w, r)
	}
}

// dockerProbe：宿主机 Docker 是否可用（sock 存在且 /info 可达）。
// 二进制 Agent 无 Docker 时降级系统节点；装好 Docker 后自动启用
// 完整容器管理，无需改配置（每次 status 重新探测）。
func dockerProbe(ctx context.Context) (info struct {
	NCPU          int    `json:"NCPU"`
	MemTotal      int64  `json:"MemTotal"`
	ServerVersion string `json:"ServerVersion"`
	Name          string `json:"Name"`
	OperatingSys  string `json:"OperatingSystem"`
}, ok bool) {
	if st, err := os.Stat(sockPath); err != nil || st.Mode()&os.ModeSocket == 0 {
		return info, false
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if err := dockerJSON(ctx, "GET", "/info", nil, &info); err != nil {
		return info, false
	}
	return info, true
}

// procMem：/proc/meminfo 的 MemTotal/MemAvailable（字节）。
// systemStatus 与 apiSystem 共用一份解析（C组去重）。
func procMem() (total, avail int64, ok bool) {
	raw, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0, 0, false
	}
	for _, line := range strings.Split(string(raw), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		kb, _ := strconv.ParseInt(f[1], 10, 64)
		switch f[0] {
		case "MemTotal:":
			total, ok = kb*1024, true
		case "MemAvailable:":
			avail = kb * 1024
		}
	}
	return total, avail, ok
}

// procLoadavg：/proc/loadavg 前三项（1/5/15 分钟负载）。
func procLoadavg() (string, bool) {
	raw, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return "", false
	}
	if f := strings.Fields(string(raw)); len(f) >= 3 {
		return strings.Join(f[:3], " "), true
	}
	return "", false
}

// procUptimeSec：/proc/uptime 的开机秒数。
func procUptimeSec() (int64, bool) {
	raw, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0, false
	}
	if f := strings.Fields(string(raw)); len(f) >= 1 {
		if sec, err := strconv.ParseFloat(f[0], 64); err == nil {
			return int64(sec), true
		}
	}
	return 0, false
}

// systemStatus：系统节点信息（CPU/内存/磁盘/负载/流量/运行时间），
// 免 Docker 二进制 Agent 与 Docker 节点共用。
func systemStatus() map[string]any {
	hostname, _ := os.Hostname()
	out := map[string]any{
		"version": version, "hostname": hostname,
		"os": runtime.GOOS + "/" + runtime.GOARCH, "goos": runtime.GOOS, "arch": runtime.GOARCH, "ncpu": runtime.NumCPU(),
	}
	if raw, err := os.ReadFile("/etc/os-release"); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			if strings.HasPrefix(line, "PRETTY_NAME=") {
				out["os"] = strings.Trim(strings.TrimPrefix(line, "PRETTY_NAME="), `"`)
			}
		}
	}
	if total, avail, ok := procMem(); ok {
		out["mem_total"], out["mem_available"] = total, avail
	}
	if load, ok := procLoadavg(); ok {
		out["loadavg"] = load
	}
	if sec, ok := procUptimeSec(); ok {
		out["uptime_sec"] = sec
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(env("AGENT_DISK_PATH", "/"), &st); err == nil {
		out["disk_total"] = st.Blocks * uint64(st.Bsize)
		out["disk_free"] = st.Bavail * uint64(st.Bsize)
	}
	if rx, tx, ok := netTraffic(); ok {
		out["net_rx"], out["net_tx"] = rx, tx
	}
	if pct, ok := cpuPct(); ok {
		out["cpu_pct"] = pct
	}
	return out
}

// cpuSampler：/proc/stat 两次采样算整机 CPU 使用率 %。
// C组前有两套实现（状态页 cpuPct + 告警巡检 hostCPUPercent）
// 各一份全局 prev，互不共享但解析重复；现合并为一套，
// 每个调用方持自己的 sampler 实例，prev 不互相污染。
type cpuSampler struct {
	mu       sync.Mutex
	prevIdle uint64
	prevTot  uint64
	prevAt   time.Time
}

// readCPUTotals：解析 /proc/stat 首行 cpu 的总/空闲 jiffies
// （idle+iowait 为空闲）。
func readCPUTotals() (idle, tot uint64, ok bool) {
	raw, err := os.ReadFile("/proc/stat")
	if err != nil {
		return 0, 0, false
	}
	for _, line := range strings.Split(string(raw), "\n") {
		f := strings.Fields(line)
		if len(f) < 5 || f[0] != "cpu" {
			continue
		}
		for i, v := range f[1:] {
			n, err := strconv.ParseUint(v, 10, 64)
			if err != nil {
				return 0, 0, false
			}
			tot += n
			if i == 3 || i == 4 {
				idle += n
			}
		}
		return idle, tot, true
	}
	return 0, 0, false
}

// pct：距本 sampler 上次采样的 CPU %；首次/计数器回退/
// 间隔 < minGap 时返回 false（但仍更新基准）。
func (s *cpuSampler) pct(minGap time.Duration) (float64, bool) {
	idle, tot, ok := readCPUTotals()
	if !ok {
		return 0, false
	}
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	prevIdle, prevTot, prevAt := s.prevIdle, s.prevTot, s.prevAt
	s.prevIdle, s.prevTot, s.prevAt = idle, tot, now
	if prevTot == 0 || tot <= prevTot || now.Sub(prevAt) < minGap {
		return 0, false
	}
	pct := 100 * (1 - float64(idle-prevIdle)/float64(tot-prevTot))
	if pct < 0 {
		pct = 0
	}
	if pct > 100 {
		pct = 100
	}
	return pct, true
}

var statusCPUSampler cpuSampler

// cpuPct：状态页 CPU %（间隔太短不报，避免抖动）。
func cpuPct() (float64, bool) { return statusCPUSampler.pct(500 * time.Millisecond) }

// requireDocker：无 Docker 时容器接口明确报系统节点不支持
func requireDocker(fn http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, ok := dockerProbe(r.Context()); !ok {
			writeJSON(w, 501, map[string]any{"error": "该节点未装 Docker，不支持容器管理"})
			return
		}
		fn(w, r)
	}
}

// runAgent：Agent 模式入口：只开放令牌鉴权的节点接口。
// 有 docker.sock = 完整容器管理；无 = 系统节点（CPU/内存/磁盘/
// 负载/流量），到期/费用在主节点侧管理。
func runAgent() {
	agentUpdateStartupCheck()
	go agentUpdateLoop()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		_, dockerOK := dockerProbe(r.Context())
		writeJSON(w, 200, map[string]any{"ok": true, "version": version,
			"service": "tesen-agent", "docker": dockerOK})
	})
	mux.HandleFunc("GET /agent/status", requireAgentToken(func(w http.ResponseWriter, r *http.Request) {
		out := systemStatus()
		info, dockerOK := dockerProbe(r.Context())
		out["docker"] = dockerOK
		if dockerOK {
			out["mode"] = "docker"
			out["docker_version"] = info.ServerVersion
			if info.Name != "" {
				out["hostname"] = info.Name
			}
			if info.OperatingSys != "" {
				out["os"] = info.OperatingSys
			}
			if info.NCPU > 0 {
				out["ncpu"] = info.NCPU
			}
			if info.MemTotal > 0 {
				out["mem_total"] = info.MemTotal
			}
			var list []containerListItem
			if err := dockerJSON(r.Context(), "GET", "/containers/json?all=1", nil, &list); err == nil {
				running := 0
				for _, c := range list {
					if c.State == "running" {
						running++
					}
				}
				out["containers"], out["running"] = len(list), running
			}
		} else {
			out["mode"] = "system"
			out["containers"], out["running"] = 0, 0
		}
		writeJSON(w, 200, out)
	}))
	mux.HandleFunc("POST /agent/update", requireAgentToken(apiAgentUpdate))
	mux.HandleFunc("GET /agent/containers", requireAgentToken(requireDocker(apiContainers)))
	mux.HandleFunc("POST /agent/containers/{id}/{action}", requireAgentToken(requireDocker(apiContainerAction)))
	registerAgentFileRoutes(mux)
	addr := env("ADDR", ":8420")
	_, dockerOK := dockerProbe(context.Background())
	log.Printf("Tesen agent %s listening %s (docker=%v sock %s)", version, addr, dockerOK, sockPath)
	srv := &http.Server{Addr: addr, Handler: secureHandler(mux), ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout: 10 * time.Minute, IdleTimeout: 120 * time.Second, MaxHeaderBytes: 1 << 20}
	log.Fatal(srv.ListenAndServe())
}

// ---------- agent binary hosting (main host) ----------
// 主节点托管 Agent 二进制 + 一键安装脚本，目标机免 Docker：
//   curl -fsSL http://主节点:8420/agent-bin/install.sh | sh -s -- <令牌> [docker]
// 加 docker 参数时顺带装 Docker，装好后 Agent 自动启用容器管理。
// 二进制为开源程序本身、无任何密钥，故免登录下载；令牌只经
// 命令行参数传入脚本，不进 URL。

var agentBinName = regexp.MustCompile(`^tesen-(linux|darwin)-(amd64|arm64)$`)

// apiAgentBin：下载 Agent 二进制（AGENT_BIN_DIR，缺省回退自身可执行文件）
func apiAgentBin(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	// <name>.sig：ed25519 签名（原始 64 字节），安装脚本用
	// openssl 验签；签名对象 (版本+名+SHA256) 见 signing.go。
	if strings.HasSuffix(name, ".sig") {
		binName := strings.TrimSuffix(name, ".sig")
		if !agentBinName.MatchString(binName) {
			writeJSON(w, 404, map[string]any{"error": "未知二进制"})
			return
		}
		parts := strings.Split(binName, "-")
		st := verifyAgentBin(parts[1], parts[2])
		if !st.OK {
			writeJSON(w, 503, map[string]any{"error": "托管 Agent 二进制与主程序版本不一致，已暂停下载"})
			return
		}
		sigB64, err := signAgentBin(version, binName, st.SHA256)
		if err != nil {
			writeJSON(w, 500, map[string]any{"error": "签名失败: " + err.Error()})
			return
		}
		sig, _ := base64.StdEncoding.DecodeString(sigB64)
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(sig)
		return
	}
	if !agentBinName.MatchString(name) {
		writeJSON(w, 404, map[string]any{"error": "未知二进制"})
		return
	}
	// A2：版本不一致的托管二进制不下载，防止装上旧版
	parts := strings.Split(name, "-")
	if len(parts) == 3 {
		if st := verifyAgentBin(parts[1], parts[2]); st.Present && !st.OK {
			writeJSON(w, 503, map[string]any{"error": "托管 Agent 二进制与主程序版本不一致，已暂停下载，请重新部署完整镜像"})
			return
		}
	}
	path := filepath.Join(env("AGENT_BIN_DIR", "/opt/tesen-bin"), name)
	if _, err := os.Stat(path); err != nil {
		// 同架构时回退为当前运行的二进制本身
		if name == "tesen-"+runtime.GOOS+"-"+runtime.GOARCH {
			if exe, err := os.Executable(); err == nil {
				path = exe
			}
		}
	}
	f, err := os.Open(path)
	if err != nil {
		writeJSON(w, 404, map[string]any{"error": "该架构二进制未打包"})
		return
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		writeJSON(w, 500, map[string]any{"error": err.Error()})
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", "attachment; filename="+name)
	http.ServeContent(w, r, name, st.ModTime(), f)
}

// apiAgentInstall：生成一键安装脚本（base 地址按请求 Host 填充）
func apiAgentInstall(w http.ResponseWriter, r *http.Request) {
	// 对外地址：设置里的公开地址优先，留空用请求 Host（不硬编码域名）
	base := publicBaseURL(r)
	host := strings.TrimPrefix(strings.TrimPrefix(base, "http://"), "https://")
	if !regexp.MustCompile(`^[A-Za-z0-9.\-:\[\]]+$`).MatchString(host) {
		writeJSON(w, 400, map[string]any{"error": "Host 无效（可在设置里填公开地址）"})
		return
	}
	if !agentBinsOK() {
		writeJSON(w, 503, map[string]any{"error": agentBinWarning()})
		return
	}
	pubPEM, err := signingPublicKeyPEM()
	if err != nil {
		writeJSON(w, 500, map[string]any{"error": "签名密钥不可用: " + err.Error()})
		return
	}
	pubB64, _ := signingPublicKey()
	script := strings.ReplaceAll(agentInstallScript, "__BASE__", base)
	script = strings.ReplaceAll(script, "__VERSION__", version)
	script = strings.ReplaceAll(script, "__PUBKEY_PEM__", strings.TrimSpace(pubPEM))
	script = strings.ReplaceAll(script, "__PUBKEY_B64__", pubB64)
	for _, s := range agentBinStatuses() {
		ph := "__SHA_" + strings.ToUpper(strings.ReplaceAll(strings.TrimPrefix(s.Name, "tesen-"), "-", "_")) + "__"
		script = strings.ReplaceAll(script, ph, s.SHA256)
	}
	w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = io.WriteString(w, script)
}

// ---------- pending node report (install.sh callback) ----------
// 安装脚本探测公网 IP 后回传，主节点暂存待添加节点，节点页自动回填
// 地址/名称/令牌。仅为表单建议（添加时仍验证可达+令牌），2 小时过期，
// 令牌加密落盘；未登录者只能写入建议、读不到令牌。

type pendingNode struct {
	Addr     string `json:"addr"`
	Name     string `json:"name"`
	TokenEnc string `json:"token_enc"`
	Docker   bool   `json:"docker"`
	TS       int64  `json:"ts"`
}

func pendingNodeFile() string { return filepath.Join(dataDir, "pending-node.json") }

// apiAgentReport：安装脚本回传节点 IP/主机名/令牌（免登录，仅写建议）
func apiAgentReport(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Token       string `json:"token"`
		IP          string `json:"ip"`
		Hostname    string `json:"hostname"`
		Docker      bool   `json:"docker"`
		InstallCode string `json:"install_code"`
	}
	// A6：限速 + 一次性安装码，未登录者不能再任意投毒覆盖待添加节点
	if !reportRateOK(clientIP(r)) {
		writeJSON(w, 429, map[string]any{"error": "回传过于频繁"})
		return
	}
	if !readJSONLimit(w, r, &body, 4096) {
		return
	}
	if !consumeInstallCode(body.InstallCode) {
		writeJSON(w, 403, map[string]any{"error": "安装码无效或已使用，请在节点页重新复制安装命令"})
		return
	}
	ip := net.ParseIP(strings.TrimSpace(body.IP))
	if ip == nil { // 探测失败时用回传来源 IP
		if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
			ip = net.ParseIP(host)
		}
	}
	if ip == nil || len(body.Token) < 16 || len(body.Token) > 256 {
		writeJSON(w, 400, map[string]any{"error": "IP 或令牌无效"})
		return
	}
	name := regexp.MustCompile(`[^A-Za-z0-9._\-]`).ReplaceAllString(body.Hostname, "")
	if len(name) > 64 {
		name = name[:64]
	}
	if name == "" {
		name = "远程节点"
	}
	enc, err := tgEncrypt(body.Token)
	if err != nil {
		writeJSON(w, 500, map[string]any{"error": err.Error()})
		return
	}
	addr := "http://" + net.JoinHostPort(ip.String(), "8420")
	pn := pendingNode{Addr: addr, Name: name, TokenEnc: enc, Docker: body.Docker, TS: time.Now().Unix()}
	raw, _ := json.Marshal(pn)
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		writeJSON(w, 500, map[string]any{"error": err.Error()})
		return
	}
	if err := atomicWriteFile(pendingNodeFile(), raw, 0o600); err != nil {
		writeJSON(w, 500, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "addr": addr})
}

// apiPendingNode：读取/清除待添加节点（需登录，令牌解密回填表单）
func apiPendingNode(w http.ResponseWriter, r *http.Request) {
	if r.Method == "DELETE" {
		_ = os.Remove(pendingNodeFile())
		writeJSON(w, 200, map[string]any{"ok": true})
		return
	}
	raw, err := os.ReadFile(pendingNodeFile())
	if err != nil {
		writeJSON(w, 200, map[string]any{"pending": nil})
		return
	}
	var pn pendingNode
	if json.Unmarshal(raw, &pn) != nil || time.Now().Unix()-pn.TS > 2*3600 {
		writeJSON(w, 200, map[string]any{"pending": nil})
		return
	}
	tok, err := tgDecrypt(pn.TokenEnc)
	if err != nil {
		writeJSON(w, 200, map[string]any{"pending": nil})
		return
	}
	writeJSON(w, 200, map[string]any{"pending": map[string]any{
		"addr": pn.Addr, "name": pn.Name, "token": tok, "docker": pn.Docker, "ts": pn.TS}})
}

// apiInstallCode：签发一次性安装码（需登录，节点页生成安装命令时调用）
func apiInstallCode(w http.ResponseWriter, r *http.Request) {
	code, err := issueInstallCode()
	if err != nil {
		writeJSON(w, 500, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, 200, map[string]any{"code": code, "expires_in": 7200})
}

const agentInstallScript = `#!/bin/sh
# Tesen Agent 一键安装（免 Docker 二进制模式）v__VERSION__
# 用法: curl -fsSL __BASE__/agent-bin/install.sh | sh -s -- <令牌> [docker]
#   加 docker 参数：无 Docker 时顺带安装，装好后自动启用容器管理。
set -eu
TOKEN="${1:-}"
WANT_DOCKER="${2:-}"
INSTALL_CODE="${3:-}"
BASE="__BASE__"
# A2：下载后 SHA256 校验（哈希由主节点生成脚本时嵌入）
verify_sha() {
  _file="$1"; _want="$2"
  if command -v sha256sum >/dev/null 2>&1; then _got="$(sha256sum "$_file" | awk '{print $1}')";
  elif command -v shasum >/dev/null 2>&1; then _got="$(shasum -a 256 "$_file" | awk '{print $1}')";
  else echo "无 sha256 校验工具，拒绝安装" >&2; exit 1; fi
  if [ "$_got" != "$_want" ]; then echo "SHA256 校验失败，拒绝安装" >&2; rm -f "$_file"; exit 1; fi
  echo "SHA256 校验通过"
}
# 发布签名校验（ed25519）：签名对象为 版本+二进制名+SHA256，
# 公钥由主节点生成脚本时嵌入。SHA 与二进制同通道下发，签名
# 才是防中间人替换的依据；验不过或无 openssl 一律拒绝安装。
# 首次安装的脚本本身经 http 下发，公钥指纹请与主节点页面核对。
PUBKEY_PEM='__PUBKEY_PEM__'
verify_sig() {
  _name="$1"; _sha="$2"
  _ossl="${OPENSSL_BIN:-openssl}"
  if ! command -v "$_ossl" >/dev/null 2>&1; then
    echo "无 openssl，无法验签，拒绝安装（请先安装 openssl 后重跑）" >&2; exit 1
  fi
  _tmpd="$(mktemp -d)"
  printf '%s\n' "$PUBKEY_PEM" > "$_tmpd/pub.pem"
  printf 'tesen-agent-v1\n__VERSION__\n%s\n%s\n' "$_name" "$_sha" > "$_tmpd/msg"
  if ! curl -fsSL "$BASE/agent-bin/$_name.sig" -o "$_tmpd/sig"; then
    echo "下载签名失败，拒绝安装" >&2; rm -rf "$_tmpd"; exit 1
  fi
  if ! "$_ossl" pkeyutl -verify -pubin -inkey "$_tmpd/pub.pem" -rawin -in "$_tmpd/msg" -sigfile "$_tmpd/sig" >/dev/null 2>&1; then
    echo "签名校验失败，拒绝安装" >&2; rm -rf "$_tmpd"; exit 1
  fi
  rm -rf "$_tmpd"
  echo "签名校验通过"
}
if [ -z "$TOKEN" ]; then echo "用法: install.sh <令牌> [docker]" >&2; exit 1; fi
if [ "$(id -u)" != "0" ]; then echo "请用 root 运行" >&2; exit 1; fi
case "$(uname -m)" in
  x86_64|amd64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) echo "不支持的架构: $(uname -m)" >&2; exit 1 ;;
esac
case "$ARCH" in amd64) SHA_LINUX="__SHA_LINUX_AMD64__"; SHA_DARWIN="__SHA_DARWIN_AMD64__";; *) SHA_LINUX="__SHA_LINUX_ARM64__"; SHA_DARWIN="__SHA_DARWIN_ARM64__";; esac
echo "下载 Tesen Agent ($ARCH) ..."
curl -fsSL "$BASE/agent-bin/tesen-linux-$ARCH" -o /usr/local/bin/tesen-agent.tmp
verify_sha /usr/local/bin/tesen-agent.tmp "$SHA_LINUX"
verify_sig "tesen-linux-$ARCH" "$SHA_LINUX"
chmod +x /usr/local/bin/tesen-agent.tmp
mv /usr/local/bin/tesen-agent.tmp /usr/local/bin/tesen-agent
if [ "$(uname -s)" = "Darwin" ]; then
  echo "下载 Tesen Agent for Mac ($ARCH) ..."
  mkdir -p /usr/local/bin /usr/local/etc
  curl -fsSL "$BASE/agent-bin/tesen-darwin-$ARCH" -o /usr/local/bin/tesen-agent.tmp
  verify_sha /usr/local/bin/tesen-agent.tmp "$SHA_DARWIN"
  verify_sig "tesen-darwin-$ARCH" "$SHA_DARWIN"
  chmod +x /usr/local/bin/tesen-agent.tmp
  mv /usr/local/bin/tesen-agent.tmp /usr/local/bin/tesen-agent
  umask 077
  cat > /usr/local/etc/tesen-agent.env <<EOF
AGENT_MODE=1
AGENT_TOKEN=$TOKEN
AGENT_MAIN_URL=$BASE
AGENT_SIGNING_PUBKEY=__PUBKEY_B64__
ADDR=:8420
SELF_NAME=tesen-agent
EOF
  cat > /Library/LaunchDaemons/com.tesen.agent.plist <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>com.tesen.agent</string>
<key>ProgramArguments</key><array><string>/usr/local/bin/tesen-agent</string></array>
<key>EnvironmentVariables</key><dict>
<key>AGENT_MODE</key><string>1</string>
<key>AGENT_TOKEN</key><string>$TOKEN</string>
<key>AGENT_MAIN_URL</key><string>$BASE</string>
<key>AGENT_SIGNING_PUBKEY</key><string>__PUBKEY_B64__</string>
<key>ADDR</key><string>:8420</string>
<key>SELF_NAME</key><string>tesen-agent</string>
</dict>
<key>RunAtLoad</key><true/><key>KeepAlive</key><true/>
<key>StandardOutPath</key><string>/var/log/tesen-agent.log</string>
<key>StandardErrorPath</key><string>/var/log/tesen-agent.log</string>
</dict></plist>
EOF
  chmod 600 /Library/LaunchDaemons/com.tesen.agent.plist
  launchctl bootout system/com.tesen.agent 2>/dev/null || true
  launchctl bootstrap system /Library/LaunchDaemons/com.tesen.agent.plist 2>/dev/null || launchctl load -w /Library/LaunchDaemons/com.tesen.agent.plist
  launchctl kickstart -k system/com.tesen.agent 2>/dev/null || true
  sleep 1
  if curl -fsS -m 3 -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8420/agent/status >/dev/null 2>&1; then echo "自检：令牌验证通过（${#TOKEN} 位）"; else echo "自检失败：请看 /var/log/tesen-agent.log"; fi
  PUBIP="$(curl -fsS -m 5 https://api.ipify.org 2>/dev/null || true)"
  HOSTNAME_V="$(hostname 2>/dev/null | tr -cd 'A-Za-z0-9._-' | cut -c1-64)"
  if [ -n "$PUBIP" ]; then
    curl -fsS -m 5 -X POST "$BASE/agent-bin/report" -H 'Content-Type: application/json' -d "{\"token\":\"$TOKEN\",\"ip\":\"$PUBIP\",\"hostname\":\"$HOSTNAME_V\",\"docker\":false,\"install_code\":\"$INSTALL_CODE\"}" >/dev/null 2>&1 || true
    echo "完成：节点地址 http://$PUBIP:8420（已回传主节点）"
  fi
  exit 0
fi
if { [ "$WANT_DOCKER" = "docker" ] || [ "$WANT_DOCKER" = "docker-cn" ]; } && ! command -v docker >/dev/null 2>&1; then
  echo "安装 Docker ..."
  if [ "$WANT_DOCKER" = "docker-cn" ]; then curl -fsSL https://get.docker.com | sh -s -- --mirror Aliyun; else curl -fsSL https://get.docker.com | sh; fi
  systemctl enable --now docker 2>/dev/null || service docker start || true
fi
umask 077
cat > /etc/tesen-agent.env <<EOF
AGENT_MODE=1
AGENT_TOKEN=$TOKEN
AGENT_MAIN_URL=$BASE
AGENT_SIGNING_PUBKEY=__PUBKEY_B64__
ADDR=:8420
SELF_NAME=tesen-agent
EOF
if command -v systemctl >/dev/null 2>&1; then
  cat > /etc/systemd/system/tesen-agent.service <<'EOF'
[Unit]
Description=Tesen Agent
After=network-online.target docker.service
Wants=network-online.target
[Service]
EnvironmentFile=/etc/tesen-agent.env
ExecStart=/usr/local/bin/tesen-agent
Restart=on-failure
RestartSec=3
[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable tesen-agent >/dev/null 2>&1 || true
  # 必须 restart：enable --now 不重启已运行服务，旧进程仍持旧令牌，
  # 与回传的新令牌不一致会报令牌无效（0.7.24 修复）
  systemctl restart tesen-agent
  sleep 1
  systemctl --no-pager --lines=3 status tesen-agent || true
else
  echo "无 systemd，后台启动（重启后需手动拉起）"
  pkill -x tesen-agent 2>/dev/null || true; sleep 1
  set -a; . /etc/tesen-agent.env; set +a
  nohup /usr/local/bin/tesen-agent >/var/log/tesen-agent.log 2>&1 &
fi
# 自动放行 8420（本机防火墙；云厂商安全组无法自动，需在控制台放行 TCP 8420）
FW_DONE="未检测到本机防火墙（可能无需放行；云服务器请在安全组放行 TCP 8420）"
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi active; then
  ufw allow 8420/tcp >/dev/null 2>&1 && FW_DONE="ufw 已放行 8420/tcp" || true
elif command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
  firewall-cmd --permanent --add-port=8420/tcp >/dev/null 2>&1 && firewall-cmd --reload >/dev/null 2>&1 && FW_DONE="firewalld 已放行 8420/tcp" || true
elif command -v nft >/dev/null 2>&1 && nft list ruleset 2>/dev/null | grep -q .; then
  nft add rule inet filter input tcp dport 8420 accept 2>/dev/null && FW_DONE="nftables 已放行 8420/tcp（重启后可能失效）" ||   nft add rule ip filter INPUT tcp dport 8420 accept 2>/dev/null && FW_DONE="nftables 已放行 8420/tcp（重启后可能失效）" || true
elif command -v iptables >/dev/null 2>&1; then
  iptables -C INPUT -p tcp --dport 8420 -j ACCEPT 2>/dev/null || iptables -I INPUT -p tcp --dport 8420 -j ACCEPT 2>/dev/null && FW_DONE="iptables 已放行 8420/tcp（重启后可能失效）" || true
fi
echo "防火墙：$FW_DONE"
# 安装后自检：本机 8420 是否监听
sleep 1
if curl -fsS -m 3 http://127.0.0.1:8420/healthz >/dev/null 2>&1; then echo "自检：Agent 本机 8420 正常监听"; else echo "自检失败：Agent 未监听 8420，请看 systemctl status tesen-agent"; fi
# 令牌自检：确认运行中 Agent 持有的正是本次安装令牌（${#TOKEN} 位）
if curl -fsS -m 3 -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8420/agent/status >/dev/null 2>&1; then echo "自检：令牌验证通过（${#TOKEN} 位）"; else echo "自检失败：运行中 Agent 令牌与本次不一致，请 systemctl restart tesen-agent 后重试"; fi
DOCKER_OK=false
if command -v docker >/dev/null 2>&1 && [ -S /var/run/docker.sock ]; then DOCKER_OK=true; fi
# 探测公网 IP（失败回退内网 IP），回传主节点自动回填添加表单
PUBIP="$(curl -fsS -m 5 https://api.ipify.org 2>/dev/null || curl -fsS -m 5 https://ifconfig.me/ip 2>/dev/null || true)"
case "$PUBIP" in *[!0-9a-fA-F.:]*|"") PUBIP="$(hostname -I 2>/dev/null | awk '{print $1}')" ;; esac
HOSTNAME_V="$(hostname 2>/dev/null | tr -cd 'A-Za-z0-9._-' | cut -c1-64)"
if [ -n "$PUBIP" ]; then
  curl -fsS -m 5 -X POST "$BASE/agent-bin/report" -H 'Content-Type: application/json' \
    -d "{\"token\":\"$TOKEN\",\"ip\":\"$PUBIP\",\"hostname\":\"$HOSTNAME_V\",\"docker\":$DOCKER_OK,\"install_code\":\"$INSTALL_CODE\"}" >/dev/null 2>&1 || true
  echo "完成：节点地址 http://$PUBIP:8420（已回传主节点，添加节点页会自动填好地址/名称/令牌，点「添加并验证」即可）"
else
  echo "完成：回 Tesen 添加节点，地址 http://本机IP:8420"
fi
if [ "$DOCKER_OK" = "true" ]; then echo "已检测到 Docker，容器管理已启用。"; else echo "已安装（未装 Docker）。"; fi
`

// ---------- nodes (main host) ----------

// nodeMeta: billing info shared by local + remote nodes (0.7.4).
// All fields optional; old nodes.json entries without them load
// as unset (notify defaults on).
// nodeMeta：节点计费信息：到期时间/续费周期/费用/提醒开关
type nodeMeta struct {
	Name             string  `json:"name,omitempty"`      // 本机节点自定义名（远程节点用 node.Name）
	ExpireAt         string  `json:"expire_at,omitempty"` // YYYY-MM-DD
	RenewCycle       string  `json:"renew_cycle,omitempty"`
	Cost             float64 `json:"cost,omitempty"`
	Currency         string  `json:"currency,omitempty"`
	NotifyExpire     *bool   `json:"notify_expire,omitempty"`    // nil = on
	TrafficQuotaGB   float64 `json:"traffic_quota_gb,omitempty"` // 每月流量额度 GB（0=不限）
	PlanType         string  `json:"plan_type,omitempty"`        // free/paid（空=按费用推断）
	BillingDays      int     `json:"billing_days,omitempty"`     // 账单周期天数（30/90/365…）
	Homepage         string  `json:"homepage,omitempty"`         // 管理后台地址
	Country          string  `json:"country,omitempty"`          // 国家代码（2 字母，国旗显示）
	AutoUpdate       *bool   `json:"auto_update,omitempty"`      // Agent 自动更新（nil=开）
	LastExpireNotify string  `json:"last_expire_notify,omitempty"`
}

// node：远程 Agent 节点（地址+加密令牌+计费信息）
type node struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Addr     string `json:"addr"` // http://host:port
	TokenEnc string `json:"token_enc"`
	nodeMeta
}

// renewCycles：续费周期到月数的映射
var renewCycles = map[string]int{ // cycle -> months
	"monthly": 1, "quarterly": 3, "semiannual": 6,
	"yearly": 12, "biennial": 24, "triennial": 36,
}

// cycleLabels：续费周期中文标签
var cycleLabels = map[string]string{
	"monthly": "月付", "quarterly": "季付", "semiannual": "半年付",
	"yearly": "年付", "biennial": "两年付", "triennial": "三年付",
	"once": "一次性",
}

// validateNodeMeta：校验节点计费字段（日期/周期/费用）
func validateNodeMeta(m *nodeMeta) error {
	m.ExpireAt = strings.TrimSpace(m.ExpireAt)
	if m.ExpireAt != "" {
		if _, err := time.ParseInLocation("2006-01-02", m.ExpireAt, time.Local); err != nil {
			return fmt.Errorf("到期时间格式应为 YYYY-MM-DD")
		}
	}
	m.RenewCycle = strings.TrimSpace(m.RenewCycle)
	if m.RenewCycle != "" && m.RenewCycle != "once" {
		if _, ok := renewCycles[m.RenewCycle]; !ok {
			return fmt.Errorf("续费周期无效")
		}
	}
	if m.TrafficQuotaGB < 0 || m.TrafficQuotaGB > 1e6 {
		return fmt.Errorf("每月流量额度应在 0 到 1000000 GB 之间")
	}
	m.PlanType = strings.ToLower(strings.TrimSpace(m.PlanType))
	if m.PlanType != "" && m.PlanType != "free" && m.PlanType != "paid" {
		return fmt.Errorf("套餐类型无效")
	}
	if m.PlanType == "free" {
		m.Cost = 0
	}
	if m.BillingDays < 0 || m.BillingDays > 3650 {
		return fmt.Errorf("账单周期应在 0 到 3650 天之间")
	}
	// 账单周期天数与续费周期互相同步（到期提醒/续费沿用周期口径）
	if m.BillingDays > 0 {
		switch {
		case m.BillingDays <= 31:
			m.RenewCycle = "monthly"
		case m.BillingDays <= 92:
			m.RenewCycle = "quarterly"
		case m.BillingDays <= 183:
			m.RenewCycle = "semiannual"
		case m.BillingDays <= 366:
			m.RenewCycle = "yearly"
		case m.BillingDays <= 731:
			m.RenewCycle = "biennial"
		default:
			m.RenewCycle = "triennial"
		}
	} else if months, ok := renewCycles[m.RenewCycle]; ok {
		m.BillingDays = months * 30
		if m.RenewCycle == "yearly" {
			m.BillingDays = 365
		}
	}
	m.Homepage = strings.TrimSpace(m.Homepage)
	if m.Homepage != "" && !strings.HasPrefix(m.Homepage, "http://") && !strings.HasPrefix(m.Homepage, "https://") {
		return fmt.Errorf("管理后台地址应以 http:// 或 https:// 开头")
	}
	m.Country = strings.ToUpper(strings.TrimSpace(m.Country))
	if m.Country != "" && (len(m.Country) != 2 || m.Country[0] < 'A' || m.Country[0] > 'Z' || m.Country[1] < 'A' || m.Country[1] > 'Z') {
		return fmt.Errorf("国家代码应为 2 个字母（如 CN、US）")
	}
	if m.Cost < 0 || m.Cost > 1e9 {
		return fmt.Errorf("费用应在 0 到 10 亿之间")
	}
	m.Currency = strings.ToUpper(strings.TrimSpace(m.Currency))
	if m.Currency == "" {
		m.Currency = "CNY"
	}
	switch m.Currency {
	case "CNY", "USD", "EUR", "HKD", "JPY", "GBP", "SGD", "AUD", "CAD", "TWD", "KRW":
	default:
		return fmt.Errorf("币种无效")
	}
	return nil
}

// planType：套餐类型（未设置时按费用推断：有费用=付费）
func (m nodeMeta) planType() string {
	if m.PlanType == "free" || m.PlanType == "paid" {
		return m.PlanType
	}
	if m.Cost > 0 {
		return "paid"
	}
	return "free"
}

// autoUpdateOn：Agent 自动更新是否开启（默认开）
func (m nodeMeta) autoUpdateOn() bool { return m.AutoUpdate == nil || *m.AutoUpdate }

// notifyOn：节点到期提醒是否开启（默认开）
func (m nodeMeta) notifyOn() bool { return m.NotifyExpire == nil || *m.NotifyExpire }

// daysLeft: whole days from today (local) to expire date; nil if unset.
// daysLeft：距到期还剩多少天
func (m nodeMeta) daysLeft() *int {
	if m.ExpireAt == "" {
		return nil
	}
	exp, err := time.ParseInLocation("2006-01-02", m.ExpireAt, time.Local)
	if err != nil {
		return nil
	}
	now := time.Now()
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.Local)
	d := int(exp.Sub(today).Hours() / 24)
	return &d
}

// out：把节点计费信息转成前端输出（含剩余天数）
func (m nodeMeta) out() map[string]any {
	o := map[string]any{
		"name":      m.Name,
		"expire_at": m.ExpireAt, "renew_cycle": m.RenewCycle,
		"renew_cycle_label": cycleLabels[m.RenewCycle],
		"cost":              m.Cost, "currency": m.Currency,
		"notify_expire": m.notifyOn(), "traffic_quota_gb": m.TrafficQuotaGB, "auto_update": m.autoUpdateOn(),
		"plan_type": m.planType(), "billing_days": m.BillingDays,
		"homepage": m.Homepage, "country": m.Country,
	}
	if o["currency"] == "" {
		o["currency"] = "CNY"
	}
	if d := m.daysLeft(); d != nil {
		o["days_left"] = *d
	}
	return o
}

// addCycle advances a date by one renew cycle.
// addCycle：到期日顺延一个续费周期
func addCycle(expireAt, cycle string) (string, error) {
	months, ok := renewCycles[cycle]
	if !ok {
		return "", fmt.Errorf("该节点没有可续的周期（先设置续费周期）")
	}
	base, err := time.ParseInLocation("2006-01-02", expireAt, time.Local)
	if err != nil {
		return "", fmt.Errorf("先设置到期时间")
	}
	now := time.Now()
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.Local)
	if base.Before(today) {
		base = today
	}
	return base.AddDate(0, months, 0).Format("2006-01-02"), nil
}

// ---------- local node meta ----------
var (
	localMetaMu sync.Mutex
	localMeta   nodeMeta
)

// localMetaFile：本机节点计费信息文件路径
func localMetaFile() string { return filepath.Join(dataDir, "local-node.json") }

// loadLocalMeta：加载本机节点计费信息
func loadLocalMeta() {
	raw, _, err := readStateFile(localMetaFile())
	if err != nil {
		return
	}
	localMetaMu.Lock()
	defer localMetaMu.Unlock()
	_ = json.Unmarshal(raw, &localMeta)
}

// localMetaSnapshot：读取本机节点计费信息快照
func localMetaSnapshot() nodeMeta {
	localMetaMu.Lock()
	defer localMetaMu.Unlock()
	return localMeta
}

// saveLocalMetaLocked：保存本机节点计费信息（调用方持锁）
func saveLocalMetaLocked() error {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return err
	}
	raw, _ := json.MarshalIndent(localMeta, "", "  ")
	return atomicWriteFile(localMetaFile(), raw, 0o600)
}

// ---------- network traffic ----------
// netTraffic sums cumulative rx/tx over physical-ish interfaces
// from /proc/net/dev (container netns view in bridge mode, same
// 口径 local + agent). lo/docker/veth/bridge ifaces excluded so
// host-network agents don't double count container traffic.
// netTraffic：统计网卡累计入/出站流量（排除 lo/docker/veth 防重复）
func netTraffic() (rx, tx uint64, ok bool) {
	raw, err := os.ReadFile("/proc/net/dev")
	if err != nil {
		return 0, 0, false
	}
	for _, line := range strings.Split(string(raw), "\n") {
		f := strings.Fields(line)
		if len(f) < 10 || !strings.HasSuffix(f[0], ":") {
			continue
		}
		name := strings.TrimSuffix(f[0], ":")
		if name == "lo" || name == "docker0" ||
			strings.HasPrefix(name, "veth") || strings.HasPrefix(name, "br-") {
			continue
		}
		a, err1 := strconv.ParseUint(f[1], 10, 64)
		b, err2 := strconv.ParseUint(f[9], 10, 64)
		if err1 != nil || err2 != nil {
			continue
		}
		rx += a
		tx += b
		ok = true
	}
	return rx, tx, ok
}

// trafficSample：流量采样点（算速率用）
type trafficSample struct {
	rx, tx uint64
	at     time.Time
}

var (
	trafficMu      sync.Mutex
	trafficSamples = map[string]trafficSample{}
)

// monthTraffic：单节点自然月流量累计（落盘 traffic-monthly.json）。
// Rx/Tx 为本月已累计增量；LastRx/LastTx 为上次采样计数器值，
// 增量 = 本次-上次（计数器重置/重启时以本次值计）。
type monthTraffic struct {
	Month           string `json:"month"` // YYYY-MM（本地时区）
	Rx              uint64 `json:"rx"`
	Tx              uint64 `json:"tx"`
	LastRx          uint64 `json:"last_rx"`
	LastTx          uint64 `json:"last_tx"`
	LastAt          int64  `json:"last_at"`                   // unix 秒
	SinceAt         int64  `json:"since_at,omitempty"`        // 本月统计起始（首次采样建基线时）
	SinceDateOnly   bool   `json:"since_date_only,omitempty"` // 旧数据只有日期、无准确时刻
	LastQuotaNotify string `json:"last_quota_notify,omitempty"`
}

var (
	monthMu       sync.Mutex
	monthData     map[string]*monthTraffic
	monthLoaded   bool
	monthLastSave time.Time
)

// monthTrafficFile：月流量数据文件路径
func monthTrafficFile() string { return filepath.Join(dataDir, "traffic-monthly.json") }

// loadMonthLocked：加载月流量数据（调用方持 monthMu）
func loadMonthLocked() {
	if monthLoaded {
		return
	}
	monthLoaded = true
	monthData = map[string]*monthTraffic{}
	if raw, _, err := readStateFile(monthTrafficFile()); err == nil {
		_ = json.Unmarshal(raw, &monthData)
	}
}

// saveMonthLocked：保存月流量数据（调用方持 monthMu，节流 20 秒）
func saveMonthLocked(force bool) {
	if !force && time.Since(monthLastSave) < 20*time.Second {
		return
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return
	}
	raw, _ := json.MarshalIndent(monthData, "", "  ")
	if atomicWriteFile(monthTrafficFile(), raw, 0o600) == nil {
		monthLastSave = time.Now()
	}
}

// monthAdd：把一次计数器采样计入自然月累计，返回月份、本月入/出、统计起始。
// 跨月时新月从本次采样起算（跨月间隙流量无法归属，不计）；
// 首次采样只建基线，不把开机以来累计算进本月——所以月中接入的节点
// 本月数只含接入后增量，与网卡开机累计口径不同，起始时间须回传前端标注。
func monthAdd(key string, rx, tx uint64, now time.Time) (string, uint64, uint64, int64, bool) {
	month := now.Format("2006-01")
	monthMu.Lock()
	defer monthMu.Unlock()
	loadMonthLocked()
	rec, ok := monthData[key]
	if !ok || rec.Month != month {
		// 跨月/首次只建基线；日统计同样不把开机累计算入
		rec = &monthTraffic{Month: month, LastRx: rx, LastTx: tx, LastAt: now.Unix(), SinceAt: now.Unix()}
		monthData[key] = rec
		saveMonthLocked(true)
		dayBaselineLocked(key, rx, tx, now)
		return month, 0, 0, rec.SinceAt, false
	}
	if rec.SinceAt == 0 {
		// 旧数据无起始时间：用日统计最早日期近似（只到日），避免前端无从标注
		rec.SinceDateOnly = true
		loadDayLocked()
		earliest := ""
		for d := range dayData[key] {
			if len(d) >= 7 && d[:7] == month && (earliest == "" || d < earliest) {
				earliest = d
			}
		}
		if earliest != "" {
			if t, err := time.ParseInLocation("2006-01-02", earliest, now.Location()); err == nil {
				rec.SinceAt = t.Unix()
			}
		}
		saveMonthLocked(true)
	}
	var drx, dtx uint64
	if rx >= rec.LastRx {
		drx = rx - rec.LastRx
	} else {
		drx = rx // 计数器重置（重启）：本次值即重置后流量
	}
	if tx >= rec.LastTx {
		dtx = tx - rec.LastTx
	} else {
		dtx = tx
	}
	rec.Rx += drx
	rec.Tx += dtx
	rec.LastRx, rec.LastTx, rec.LastAt = rx, tx, now.Unix()
	saveMonthLocked(false)
	dayAddLocked(key, drx, dtx, now)
	return month, rec.Rx, rec.Tx, rec.SinceAt, rec.SinceDateOnly
}

// ---------- 日流量统计（traffic-daily.json，保留 62 天） ----------
// dayTraffic：单节点单日入/出增量
type dayTraffic struct {
	Rx uint64 `json:"rx"`
	Tx uint64 `json:"tx"`
}

var (
	dayData   map[string]map[string]*dayTraffic
	dayLoaded bool
	daySaveAt time.Time
)

func dayTrafficFile() string { return filepath.Join(dataDir, "traffic-daily.json") }

func loadDayLocked() {
	if dayLoaded {
		return
	}
	dayLoaded = true
	dayData = map[string]map[string]*dayTraffic{}
	if raw, _, err := readStateFile(dayTrafficFile()); err == nil {
		_ = json.Unmarshal(raw, &dayData)
	}
}

func saveDayLocked(force bool) {
	if !force && time.Since(daySaveAt) < 20*time.Second {
		return
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return
	}
	raw, _ := json.Marshal(dayData)
	if atomicWriteFile(dayTrafficFile(), raw, 0o600) == nil {
		daySaveAt = time.Now()
	}
}

// dayBaselineLocked：首次/跨月采样只确保今日条目存在（调用方持 monthMu）
func dayBaselineLocked(key string, rx, tx uint64, now time.Time) {
	loadDayLocked()
	if dayData[key] == nil {
		dayData[key] = map[string]*dayTraffic{}
	}
	d := now.Format("2006-01-02")
	if dayData[key][d] == nil {
		dayData[key][d] = &dayTraffic{}
		saveDayLocked(true)
	}
}

// dayAddLocked：增量计入今日并清理 62 天前（调用方持 monthMu）
func dayAddLocked(key string, drx, dtx uint64, now time.Time) {
	loadDayLocked()
	if dayData[key] == nil {
		dayData[key] = map[string]*dayTraffic{}
	}
	d := now.Format("2006-01-02")
	rec := dayData[key][d]
	if rec == nil {
		rec = &dayTraffic{}
		dayData[key][d] = rec
	}
	rec.Rx += drx
	rec.Tx += dtx
	cutoff := now.AddDate(0, 0, -62).Format("2006-01-02")
	for date := range dayData[key] {
		if date < cutoff {
			delete(dayData[key], date)
		}
	}
	saveDayLocked(false)
}

// apiNodeTraffic：接口：节点日流量序列（7/15/30 天，上传=出站 下载=入站）
func apiNodeTraffic(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	key := "local"
	if id != "local" {
		if _, ok := findNode(id); !ok {
			writeJSON(w, 404, map[string]any{"error": "节点不存在"})
			return
		}
		key = "node:" + id
	}
	days, _ := strconv.Atoi(r.URL.Query().Get("days"))
	if days != 7 && days != 15 && days != 30 {
		days = 7
	}
	now := time.Now()
	monthMu.Lock()
	loadDayLocked()
	series := make([]map[string]any, 0, days)
	var totRx, totTx uint64
	for i := days - 1; i >= 0; i-- {
		d := now.AddDate(0, 0, -i).Format("2006-01-02")
		var rx, tx uint64
		if rec := dayData[key][d]; rec != nil {
			rx, tx = rec.Rx, rec.Tx
		}
		totRx += rx
		totTx += tx
		series = append(series, map[string]any{"date": d, "rx": rx, "tx": tx})
	}
	monthMu.Unlock()
	writeJSON(w, 200, map[string]any{"days": days, "series": series,
		"total_rx": totRx, "total_tx": totTx, "total": totRx + totTx})
}

// monthSnapshot：读某节点本月累计（不采样）
func monthSnapshot(key string) (string, uint64, uint64, bool) {
	monthMu.Lock()
	defer monthMu.Unlock()
	loadMonthLocked()
	rec, ok := monthData[key]
	if !ok {
		return time.Now().Format("2006-01"), 0, 0, false
	}
	if rec.Month != time.Now().Format("2006-01") {
		return time.Now().Format("2006-01"), 0, 0, true
	}
	return rec.Month, rec.Rx, rec.Tx, true
}

// trafficOut records a sample and returns cumulative + rate (B/s).
// Rate is nil on first sample / counter reset / stale gap.
// trafficOut：记录流量采样并返回累计量、速率与本月流量
func trafficOut(key string, rx, tx uint64) map[string]any {
	now := time.Now()
	trafficMu.Lock()
	// 界限 map 大小（C组）：节点删除后采样点残留，条目多
	// 时扫超 7 天未更新的（速率计算本就只认 1 小时内）。
	if len(trafficSamples) >= 256 {
		for k, smp := range trafficSamples {
			if now.Sub(smp.at) > 7*24*time.Hour {
				delete(trafficSamples, k)
			}
		}
	}
	prev, had := trafficSamples[key]
	trafficSamples[key] = trafficSample{rx, tx, now}
	trafficMu.Unlock()
	o := map[string]any{"net_rx": rx, "net_tx": tx}
	if had {
		dt := now.Sub(prev.at).Seconds()
		if dt >= 1 && dt <= 3600 && rx >= prev.rx && tx >= prev.tx {
			o["net_rx_rate"] = float64(rx-prev.rx) / dt
			o["net_tx_rate"] = float64(tx-prev.tx) / dt
		}
	}
	month, mrx, mtx, sinceAt, sinceDateOnly := monthAdd(key, rx, tx, now)
	o["month"] = month
	o["month_rx"], o["month_tx"] = mrx, mtx
	o["month_total"] = mrx + mtx
	o["month_since_at"] = sinceAt
	o["month_since_date_only"] = sinceDateOnly
	return o
}

// fmtBytes：字节数转人类可读（通知文案用）
func fmtBytesDec(n uint64) string {
	units := []string{"B", "KB", "MB", "GB", "TB", "PB"}
	v := float64(n)
	i := 0
	for v >= 1000 && i < len(units)-1 {
		v /= 1000
		i++
	}
	return fmt.Sprintf("%.2f %s", v, units[i])
}

// checkTrafficQuota：本月用量达额度 90%/100% 时各提醒一次（按月去重）
func checkTrafficQuota(key, name string, quotaGB float64) {
	if quotaGB <= 0 || !hasAlertChannel() {
		return
	}
	month, mrx, mtx, ok := monthSnapshot(key)
	if !ok {
		return
	}
	used := mrx + mtx
	quota := uint64(quotaGB * 1073741824) // GB 按 1024^3，与前端 fmtB 一致（1024 GB = 1 TB）
	bucket := ""
	switch {
	case used >= quota:
		bucket = "100"
	case used*10 >= quota*9:
		bucket = "90"
	default:
		return
	}
	dedup := month + ":" + bucket
	monthMu.Lock()
	loadMonthLocked()
	rec := monthData[key]
	if rec == nil || rec.LastQuotaNotify == dedup ||
		(bucket == "90" && rec.LastQuotaNotify == month+":100") {
		monthMu.Unlock()
		return
	}
	rec.LastQuotaNotify = dedup
	saveMonthLocked(true)
	monthMu.Unlock()
	remain := uint64(0)
	if quota > used {
		remain = quota - used
	}
	if bucket == "100" {
		alertNotify(fmt.Sprintf("⚠ Tesen 节点流量超额：%s %s 已用 %s / 额度 %s（入 %s · 出 %s）",
			name, month, fmtBytesDec(used), fmtBytesDec(quota), fmtBytesDec(mrx), fmtBytesDec(mtx)))
	} else {
		alertNotify(fmt.Sprintf("⏰ Tesen 节点流量将超额：%s %s 已用 %s / 额度 %s，剩余 %s（入 %s · 出 %s）",
			name, month, fmtBytesDec(used), fmtBytesDec(quota), fmtBytesDec(remain), fmtBytesDec(mrx), fmtBytesDec(mtx)))
	}
}

// monthlyTrafficLoop：每分钟采样本机+远程节点流量计入月累计
// （不用开页面也累计），并检查额度提醒。
func monthlyTrafficLoop() {
	time.Sleep(20 * time.Second)
	for {
		_ = localTrafficOut()
		lm := localMetaSnapshot()
		name := lm.Name
		if name == "" {
			name = "本机节点"
		}
		checkTrafficQuota("local", name, lm.TrafficQuotaGB)
		nodesMu.Lock()
		snapshot := append([]node(nil), nodes...)
		nodesMu.Unlock()
		for _, n := range snapshot {
			ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
			code, raw, err := nodeCall(ctx, n, "GET", "/agent/status")
			cancel()
			if err == nil && code < 300 {
				var st map[string]any
				if json.Unmarshal(raw, &st) == nil {
					if rxF, ok1 := st["net_rx"].(float64); ok1 {
						if txF, ok2 := st["net_tx"].(float64); ok2 {
							_ = trafficOut("node:"+n.ID, uint64(rxF), uint64(txF))
						}
					}
				}
			}
			checkTrafficQuota("node:"+n.ID, n.Name, n.TrafficQuotaGB)
		}
		time.Sleep(time.Minute)
	}
}

// localTrafficOut：本机节点流量输出
func localTrafficOut() map[string]any {
	if rx, tx, ok := netTraffic(); ok {
		return trafficOut("local", rx, tx)
	}
	return nil
}

var (
	nodesMu sync.Mutex
	nodes   []node
)

// nodesFile：远程节点数据文件路径
func nodesFile() string { return filepath.Join(dataDir, "nodes.json") }

// loadNodes：加载远程节点列表
func loadNodes() {
	loadLocalMeta()
	raw, _, err := readStateFile(nodesFile())
	if err != nil {
		return
	}
	nodesMu.Lock()
	defer nodesMu.Unlock()
	_ = json.Unmarshal(raw, &nodes)
}

// saveNodesLocked：保存远程节点列表（调用方持锁）
func saveNodesLocked() error {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return err
	}
	raw, _ := json.MarshalIndent(nodes, "", "  ")
	return atomicWriteFile(nodesFile(), raw, 0o600)
}

// findNode：按 ID 查远程节点
func findNode(id string) (node, bool) {
	nodesMu.Lock()
	defer nodesMu.Unlock()
	for _, n := range nodes {
		if n.ID == id {
			return n, true
		}
	}
	return node{}, false
}

// nodeClient：调用远程 Agent 的 HTTP 客户端（常规接口 8 秒）
var nodeClient = &http.Client{Timeout: 8 * time.Second}

// nodeLongClient：更新推送专用——Agent 下载+验签+自检在
// 响应前同步完成，慢链路可达数分钟；此前共用 8 秒 client
// 与推送侧 3 分钟 ctx 冲突，推送必超时误报（A组竞态修复）。
var nodeLongClient = &http.Client{Timeout: 5 * time.Minute}

// nodeCall：调用远程 Agent 接口（带令牌）
func nodeCall(ctx context.Context, n node, method, path string) (int, []byte, error) {
	tok, err := tgDecrypt(n.TokenEnc)
	if err != nil {
		return 0, nil, fmt.Errorf("节点令牌解密失败")
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(n.Addr, "/")+path, nil)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := nodeClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	return resp.StatusCode, raw, err
}

func nodeCallBodyClient(ctx context.Context, client *http.Client, n node, method, path string, body []byte) (int, []byte, error) {
	tok, err := tgDecrypt(n.TokenEnc)
	if err != nil {
		return 0, nil, fmt.Errorf("节点令牌解密失败")
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(n.Addr, "/")+path,
		strings.NewReader(string(body)))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	return resp.StatusCode, raw, err
}

// apiNodes：接口：节点列表/添加远程节点（先验证可达与令牌）
func apiNodes(w http.ResponseWriter, r *http.Request) {
	if r.Method == "POST" {
		var body struct {
			Name  string `json:"name"`
			Addr  string `json:"addr"`
			Token string `json:"token"`
			nodeMeta
		}
		if !readJSON(w, r, &body) {
			return
		}
		body.Name = strings.TrimSpace(body.Name)
		body.Addr = strings.TrimRight(strings.TrimSpace(body.Addr), "/")
		body.Token = strings.TrimSpace(body.Token)
		if body.Name == "" || strings.TrimSpace(body.Token) == "" ||
			(!strings.HasPrefix(body.Addr, "http://") && !strings.HasPrefix(body.Addr, "https://")) {
			writeJSON(w, 400, map[string]any{"error": "名称、http(s) 地址、令牌必填"})
			return
		}
		if err := validateNodeMeta(&body.nodeMeta); err != nil {
			writeJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		body.LastExpireNotify = ""
		enc, err := tgEncrypt(body.Token)
		if err != nil {
			writeJSON(w, 500, map[string]any{"error": err.Error()})
			return
		}
		n := node{ID: randHex(6), Name: body.Name, Addr: body.Addr, TokenEnc: enc, nodeMeta: body.nodeMeta}
		// verify reachability + token before saving
		vctx, vcancel := context.WithTimeout(r.Context(), 6*time.Second)
		code, raw, err := nodeCall(vctx, n, "GET", "/agent/status")
		vcancel()
		if err != nil || code >= 300 {
			msg := fmt.Sprintf("节点不可达（%d）", code)
			if err != nil {
				msg = "节点不可达：请确认目标机 Agent 已运行（systemctl status tesen-agent）、本机防火墙与云厂商安全组已放行 TCP 8420。详情：" + err.Error()
			} else if code == 401 {
				msg = "节点令牌无效：与目标机 Agent 令牌不一致。若刚重新生成过令牌，请在目标机用新安装命令重跑安装；或把令牌改回安装时用的那个"
			}
			_ = raw
			writeJSON(w, 502, map[string]any{"error": msg})
			return
		}
		nodesMu.Lock()
		nodes = append(nodes, n)
		if err := saveNodesLocked(); err != nil {
			nodes = nodes[:len(nodes)-1]
			nodesMu.Unlock()
			writeJSON(w, 500, map[string]any{"error": "节点落盘失败: " + err.Error()})
			return
		}
		nodesMu.Unlock()
		clearNodesProbeCache()
		auditOK("node.add", n.Name)
		writeJSON(w, 200, map[string]any{"ok": true, "id": n.ID})
		return
	}
	// GET: list with live status (no token echoed). Probe
	// results are cached 4s with singleflight (B8,
	// 2026-12-25): the node page polls every 5s and every
	// poll used to fan out to every Agent; multiple tabs
	// multiplied that. Local meta/traffic stay per-request
	// fresh; node edits clear the cache.
	nodesMu.Lock()
	snapshot := append([]node(nil), nodes...)
	nodesMu.Unlock()
	results := probeNodesCached(snapshot)
	local := map[string]any{"meta": localMetaSnapshot().out()}
	if t := localTrafficOut(); t != nil {
		local["traffic"] = t
	}
	writeJSON(w, 200, map[string]any{"nodes": results, "local": local, "version": version,
		"agent_bin_ok": agentBinsOK(), "agent_bin_warning": agentBinWarning()})
}

type nodeOut struct {
	ID      string         `json:"id"`
	Name    string         `json:"name"`
	Addr    string         `json:"addr"`
	Online  bool           `json:"online"`
	Status  map[string]any `json:"status,omitempty"`
	Error   string         `json:"error,omitempty"`
	Meta    map[string]any `json:"meta"`
	Traffic map[string]any `json:"traffic,omitempty"`
}

var nodesProbeCache struct {
	sync.Mutex
	at      time.Time
	key     string
	results []nodeOut
}

const nodesProbeTTL = 4 * time.Second

func clearNodesProbeCache() {
	nodesProbeCache.Lock()
	nodesProbeCache.at = time.Time{}
	nodesProbeCache.results = nil
	nodesProbeCache.Unlock()
}

// probeNodesCached fans out to every Agent at most once per
// TTL; concurrent callers wait on the mutex and share the
// fresh result (singleflight).
func probeNodesCached(snapshot []node) []nodeOut {
	var kb strings.Builder
	for _, n := range snapshot {
		kb.WriteString(n.ID)
		kb.WriteByte('|')
		kb.WriteString(n.Addr)
		kb.WriteByte(';')
	}
	key := kb.String()
	nodesProbeCache.Lock()
	defer nodesProbeCache.Unlock()
	if nodesProbeCache.results != nil && nodesProbeCache.key == key &&
		time.Since(nodesProbeCache.at) < nodesProbeTTL {
		return nodesProbeCache.results
	}
	results := make([]nodeOut, len(snapshot))
	var wg sync.WaitGroup
	for i, n := range snapshot {
		wg.Add(1)
		go func(i int, n node) {
			defer wg.Done()
			o := nodeOut{ID: n.ID, Name: n.Name, Addr: n.Addr, Meta: n.nodeMeta.out()}
			// Background context: one client disconnecting
			// must not poison the shared cache with errors.
			vctx, vcancel := context.WithTimeout(context.Background(), 6*time.Second)
			code, raw, err := nodeCall(vctx, n, "GET", "/agent/status")
			vcancel()
			if err != nil {
				msg := err.Error()
				if i := strings.Index(msg, `": `); i >= 0 {
					msg = msg[i+3:]
				}
				o.Error = msg
			} else if code >= 300 {
				o.Error = fmt.Sprintf("HTTP %d", code)
			} else {
				o.Online = true
				_ = json.Unmarshal(raw, &o.Status)
				if rxF, ok1 := o.Status["net_rx"].(float64); ok1 {
					if txF, ok2 := o.Status["net_tx"].(float64); ok2 {
						o.Traffic = trafficOut("node:"+n.ID, uint64(rxF), uint64(txF))
					}
				}
			}
			results[i] = o
		}(i, n)
	}
	wg.Wait()
	nodesProbeCache.at = time.Now()
	nodesProbeCache.key = key
	nodesProbeCache.results = results
	return results
}

// ---------- node meta edit / renew / expiry reminder ----------

// nodeEditBody：编辑节点请求（计费信息 + 可选地址/新令牌，空=不改）
type nodeEditBody struct {
	nodeMeta
	Addr  string `json:"addr,omitempty"`
	Token string `json:"token,omitempty"`
}

// readNodeMeta：从请求读取并校验节点计费信息
func readNodeMeta(w http.ResponseWriter, r *http.Request) (nodeMeta, bool) {
	m, _, ok := readNodeEdit(w, r)
	return m, ok
}

func readNodeEdit(w http.ResponseWriter, r *http.Request) (nodeMeta, nodeEditBody, bool) {
	var body nodeEditBody
	if !readJSON(w, r, &body) {
		return body.nodeMeta, body, false
	}
	m := body.nodeMeta
	m.Name = strings.TrimSpace(m.Name)
	if len([]rune(m.Name)) > 40 {
		writeJSON(w, 400, map[string]any{"error": "节点名称最长 40 字"})
		return m, body, false
	}
	if err := validateNodeMeta(&m); err != nil {
		writeJSON(w, 400, map[string]any{"error": err.Error()})
		return m, body, false
	}
	body.Addr = strings.TrimRight(strings.TrimSpace(body.Addr), "/")
	if body.Addr != "" && !strings.HasPrefix(body.Addr, "http://") && !strings.HasPrefix(body.Addr, "https://") {
		writeJSON(w, 400, map[string]any{"error": "节点地址应以 http:// 或 https:// 开头"})
		return m, body, false
	}
	body.Token = strings.TrimSpace(body.Token)
	m.LastExpireNotify = "" // re-arm reminder after edit
	return m, body, true
}

// apiNodeMeta：接口：编辑远程节点到期/费用
func apiNodeMeta(w http.ResponseWriter, r *http.Request) {
	m, edit, ok := readNodeEdit(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	nodesMu.Lock()
	defer nodesMu.Unlock()
	for i := range nodes {
		if nodes[i].ID == id {
			prev := nodes[i].nodeMeta
			prevName, prevAddr, prevEnc := nodes[i].Name, nodes[i].Addr, nodes[i].TokenEnc
			if m.Name != "" {
				nodes[i].Name = m.Name
			}
			m.Name = ""
			nodes[i].nodeMeta = m
			if edit.Addr != "" {
				nodes[i].Addr = edit.Addr
			}
			if edit.Token != "" {
				enc, err := tgEncrypt(edit.Token)
				if err != nil {
					nodes[i].nodeMeta, nodes[i].Name = prev, prevName
					writeJSON(w, 500, map[string]any{"error": err.Error()})
					return
				}
				nodes[i].TokenEnc = enc
			}
			if err := saveNodesLocked(); err != nil {
				nodes[i].nodeMeta = prev
				nodes[i].Name, nodes[i].Addr, nodes[i].TokenEnc = prevName, prevAddr, prevEnc
				writeJSON(w, 500, map[string]any{"error": "节点落盘失败: " + err.Error()})
				return
			}
			clearNodesProbeCache()
			writeJSON(w, 200, map[string]any{"ok": true, "name": nodes[i].Name, "meta": m.out()})
			return
		}
	}
	writeJSON(w, 404, map[string]any{"error": "节点不存在"})
}

// apiLocalNodeMeta：接口：编辑本机节点到期/费用
func apiLocalNodeMeta(w http.ResponseWriter, r *http.Request) {
	m, ok := readNodeMeta(w, r)
	if !ok {
		return
	}
	localMetaMu.Lock()
	defer localMetaMu.Unlock()
	prev := localMeta
	localMeta = m
	if err := saveLocalMetaLocked(); err != nil {
		localMeta = prev
		writeJSON(w, 500, map[string]any{"error": "本机节点落盘失败: " + err.Error()})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "meta": m.out()})
}

// apiNodeRenew：接口：远程节点续费一周期
func apiNodeRenew(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	nodesMu.Lock()
	defer nodesMu.Unlock()
	for i := range nodes {
		if nodes[i].ID == id {
			next, err := addCycle(nodes[i].ExpireAt, nodes[i].RenewCycle)
			if err != nil {
				writeJSON(w, 400, map[string]any{"error": err.Error()})
				return
			}
			prev := nodes[i].nodeMeta
			nodes[i].ExpireAt = next
			nodes[i].LastExpireNotify = ""
			if err := saveNodesLocked(); err != nil {
				nodes[i].nodeMeta = prev
				writeJSON(w, 500, map[string]any{"error": "节点落盘失败: " + err.Error()})
				return
			}
			writeJSON(w, 200, map[string]any{"ok": true, "meta": nodes[i].nodeMeta.out()})
			return
		}
	}
	writeJSON(w, 404, map[string]any{"error": "节点不存在"})
}

// apiLocalNodeRenew：接口：本机节点续费一周期
func apiLocalNodeRenew(w http.ResponseWriter, r *http.Request) {
	localMetaMu.Lock()
	defer localMetaMu.Unlock()
	next, err := addCycle(localMeta.ExpireAt, localMeta.RenewCycle)
	if err != nil {
		writeJSON(w, 400, map[string]any{"error": err.Error()})
		return
	}
	prev := localMeta
	localMeta.ExpireAt = next
	localMeta.LastExpireNotify = ""
	if err := saveLocalMetaLocked(); err != nil {
		localMeta = prev
		writeJSON(w, 500, map[string]any{"error": "本机节点落盘失败: " + err.Error()})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "meta": localMeta.out()})
}

// expiryLoop reminds via TG/webhook at 7/3/1/0 days left and once
// overdue; per-node switch defaults on, dedup persisted so a
// restart doesn't re-send the same bucket.
// expiryLoop：到期提醒后台循环（剩 7/3/1/0 天及逾期各提醒一次）
func expiryLoop() {
	time.Sleep(45 * time.Second)
	for {
		checkExpiry()
		time.Sleep(time.Hour)
	}
}

// expiryBucket：到期提醒分桶（去重用）
func expiryBucket(days int) (string, bool) {
	switch {
	case days < 0:
		return "overdue", true
	case days == 0:
		return "0", true
	case days <= 1:
		return "1", true
	case days <= 3:
		return "3", true
	case days <= 7:
		return "7", true
	}
	return "", false
}

// expiryText：生成到期提醒文案
func expiryText(name string, m nodeMeta, days int) string {
	cost := ""
	if m.Cost > 0 {
		cost = fmt.Sprintf("，费用 %.2f %s", m.Cost, m.Currency)
	}
	if days < 0 {
		return fmt.Sprintf("⚠ Tesen 节点到期：%s 已于 %s 到期（逾期 %d 天）%s，请续费", name, m.ExpireAt, -days, cost)
	}
	if days == 0 {
		return fmt.Sprintf("⚠ Tesen 节点到期：%s 今天（%s）到期%s，请续费", name, m.ExpireAt, cost)
	}
	return fmt.Sprintf("⏰ Tesen 节点临期：%s 将于 %s 到期（还剩 %d 天）%s", name, m.ExpireAt, days, cost)
}

// checkExpiry：检查全部节点到期情况并发送提醒
func checkExpiry() {
	if !hasAlertChannel() {
		return // don't burn dedup before a channel exists
	}
	type target struct {
		name  string
		meta  nodeMeta
		apply func(key string) // persist dedup key
	}
	var targets []target
	lm := localMetaSnapshot()
	localName := lm.Name
	if localName == "" {
		localName = "本机节点"
	}
	targets = append(targets, target{localName, lm, func(key string) {
		localMetaMu.Lock()
		defer localMetaMu.Unlock()
		prev := localMeta.LastExpireNotify
		localMeta.LastExpireNotify = key
		if err := saveLocalMetaLocked(); err != nil {
			localMeta.LastExpireNotify = prev
		}
	}})
	nodesMu.Lock()
	snapshot := append([]node(nil), nodes...)
	nodesMu.Unlock()
	for _, n := range snapshot {
		n := n
		targets = append(targets, target{n.Name, n.nodeMeta, func(key string) {
			nodesMu.Lock()
			defer nodesMu.Unlock()
			for i := range nodes {
				if nodes[i].ID == n.ID {
					prev := nodes[i].LastExpireNotify
					nodes[i].LastExpireNotify = key
					if err := saveNodesLocked(); err != nil {
						nodes[i].LastExpireNotify = prev
					}
				}
			}
		}})
	}
	for _, t := range targets {
		if !t.meta.notifyOn() {
			continue
		}
		d := t.meta.daysLeft()
		if d == nil {
			continue
		}
		bucket, due := expiryBucket(*d)
		if !due {
			continue
		}
		key := t.meta.ExpireAt + ":" + bucket
		if t.meta.LastExpireNotify == key {
			continue
		}
		t.apply(key)
		alertNotify(expiryText(t.name, t.meta, *d))
	}
}

// apiNodeDelete：接口：删除远程节点
func apiNodeDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	nodesMu.Lock()
	defer nodesMu.Unlock()
	for i, n := range nodes {
		if n.ID == id {
			removed := nodes[i]
			nodes = append(nodes[:i], nodes[i+1:]...)
			if err := saveNodesLocked(); err != nil {
				nodes = append(nodes[:i], append([]node{removed}, nodes[i:]...)...)
				writeJSON(w, 500, map[string]any{"error": "节点落盘失败: " + err.Error()})
				return
			}
			monthMu.Lock()
			loadMonthLocked()
			delete(monthData, "node:"+id)
			saveMonthLocked(true)
			monthMu.Unlock()
			clearNodesProbeCache()
			auditOK("node.delete", removed.Name)
			writeJSON(w, 200, map[string]any{"ok": true})
			return
		}
	}
	writeJSON(w, 404, map[string]any{"error": "节点不存在"})
}

// apiNodeContainers：接口：远程节点容器列表
func apiNodeContainers(w http.ResponseWriter, r *http.Request) {
	n, ok := findNode(r.PathValue("id"))
	if !ok {
		writeJSON(w, 404, map[string]any{"error": "节点不存在"})
		return
	}
	code, raw, err := nodeCall(r.Context(), n, "GET", "/agent/containers")
	if err != nil || code >= 300 {
		msg := fmt.Sprintf("远程节点请求失败 %d %s", code, strings.TrimSpace(string(raw)))
		if err != nil {
			msg = "远程节点不可达: " + err.Error()
		}
		writeJSON(w, 502, map[string]any{"error": msg})
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_, _ = w.Write(raw)
}

// apiNodeContainerAction：接口：远程容器启动/停止/重启
func apiNodeContainerAction(w http.ResponseWriter, r *http.Request) {
	n, ok := findNode(r.PathValue("id"))
	if !ok {
		writeJSON(w, 404, map[string]any{"error": "节点不存在"})
		return
	}
	action := r.PathValue("action")
	if action != "start" && action != "stop" && action != "restart" {
		writeJSON(w, 400, map[string]any{"error": "未知操作"})
		return
	}
	code, raw, err := nodeCall(r.Context(), n, "POST",
		"/agent/containers/"+r.PathValue("cid")+"/"+action)
	if err != nil || code >= 300 {
		auditFail("node.container."+action, n.Name+"/"+r.PathValue("cid"), fmt.Errorf("远程操作失败 %d", code))
		writeJSON(w, 502, map[string]any{"error": fmt.Sprintf("远程操作失败 %d %s", code, strings.TrimSpace(string(raw)))})
		return
	}
	auditOK("node.container."+action, n.Name+"/"+r.PathValue("cid"))
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_, _ = w.Write(raw)
}

// ---------- batch actions / exec / ports / disk rank ----------

// apiContainerBatch：接口：批量启动/停止/重启容器，逐个汇报成败
func apiContainerBatch(w http.ResponseWriter, r *http.Request) {
	var body struct {
		IDs    []string `json:"ids"`
		Action string   `json:"action"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	if body.Action != "start" && body.Action != "stop" && body.Action != "restart" {
		writeJSON(w, 400, map[string]any{"error": "未知操作"})
		return
	}
	if len(body.IDs) == 0 || len(body.IDs) > 50 {
		writeJSON(w, 400, map[string]any{"error": "选择 1-50 个容器"})
		return
	}
	type res struct {
		ID   string `json:"id"`
		Name string `json:"name"`
		OK   bool   `json:"ok"`
		Err  string `json:"error,omitempty"`
	}
	results := make([]res, 0, len(body.IDs))
	for _, id := range body.IDs {
		rr := res{ID: id}
		ci, _, err := inspect(r.Context(), id)
		if err != nil {
			rr.Err = "容器不存在或 Docker 不可达"
			results = append(results, rr)
			continue
		}
		rr.Name = strings.TrimPrefix(ci.Name, "/")
		path := "/containers/" + url.PathEscape(id) + "/" + body.Action
		if body.Action != "start" {
			path += "?t=10"
		}
		code, raw, err := dockerDo(r.Context(), "POST", path, nil)
		if err != nil {
			rr.Err = err.Error()
		} else if code >= 300 && code != 304 {
			rr.Err = strings.TrimSpace(string(raw))
		} else {
			rr.OK = true
		}
		if rr.OK {
			auditOK("container."+body.Action, rr.Name)
		} else {
			auditFail("container."+body.Action, rr.Name, fmt.Errorf("%s", rr.Err))
		}
		results = append(results, rr)
	}
	clearPerfCaches()
	writeJSON(w, 200, map[string]any{"results": results})
}

// one-shot exec: admin-only, UI double-confirm, 20s timeout, output capped
// apiContainerExec：接口：容器内执行一条命令（终端，二次确认+超时）
func apiContainerExec(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Cmd string `json:"cmd"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	body.Cmd = strings.TrimSpace(body.Cmd)
	if body.Cmd == "" || len(body.Cmd) > 2000 {
		writeJSON(w, 400, map[string]any{"error": "命令为空或过长"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	id := r.PathValue("id")
	var created struct {
		ID string `json:"Id"`
	}
	err := dockerJSON(ctx, "POST", "/containers/"+url.PathEscape(id)+"/exec", map[string]any{
		"AttachStdout": true, "AttachStderr": true, "Tty": false,
		"Cmd": []string{"sh", "-c", body.Cmd},
	}, &created)
	if err != nil {
		writeJSON(w, 502, map[string]any{"error": err.Error()})
		return
	}
	code, raw, err := dockerDo(ctx, "POST", "/exec/"+url.PathEscape(created.ID)+"/start",
		strings.NewReader(`{"Detach":false,"Tty":false}`))
	if err != nil || code >= 300 {
		writeJSON(w, 502, map[string]any{"error": fmt.Sprintf("exec 失败 %d", code)})
		return
	}
	out := demuxLogs(raw)
	if len(out) > 60000 {
		out = strings.ToValidUTF8(out[:60000], "") + "\n…（输出截断）"
	}
	var insp struct {
		ExitCode *int `json:"ExitCode"`
	}
	_ = dockerJSON(ctx, "GET", "/exec/"+url.PathEscape(created.ID)+"/json", nil, &insp)
	exit := -1
	if insp.ExitCode != nil {
		exit = *insp.ExitCode
	}
	writeJSON(w, 200, map[string]any{"output": out, "exit_code": exit})
}

// apiPorts：接口：全部已发布端口一览
func apiPorts(w http.ResponseWriter, r *http.Request) {
	var list []containerListItem
	if err := dockerJSON(r.Context(), "GET", "/containers/json?all=1", nil, &list); err != nil {
		writeJSON(w, 502, map[string]any{"error": err.Error()})
		return
	}
	type portOut struct {
		HostPort int    `json:"host_port"`
		ContPort int    `json:"container_port"`
		Proto    string `json:"proto"`
		IP       string `json:"ip"`
		Name     string `json:"container"`
		State    string `json:"state"`
	}
	seen := map[string]bool{}
	var ports []portOut
	for _, c := range list {
		name := containerName(c)
		for _, p := range c.Ports {
			if p.PublicPort == 0 {
				continue
			}
			key := fmt.Sprintf("%s|%d|%d|%s|%s", p.IP, p.PublicPort, p.PrivatePort, p.Type, name)
			if seen[key] {
				continue
			}
			seen[key] = true
			ports = append(ports, portOut{p.PublicPort, p.PrivatePort, p.Type, p.IP, name, c.State})
		}
	}
	sort.Slice(ports, func(i, j int) bool { return ports[i].HostPort < ports[j].HostPort })
	writeJSON(w, 200, map[string]any{"ports": ports})
}

// apiDiskRank：接口：磁盘占用排行（镜像/容器/卷/目录）
// B9：结果缓存 60 秒（?refresh=1 强制重算）；目录遍历全局上限
// 20 万文件、WalkDir 不跟随符号链接，降低内存/CPU 峰值。
func apiDiskRank(w http.ResponseWriter, r *http.Request) {
	if r.URL.Query().Get("refresh") != "1" {
		perfMu.Lock()
		cached, at := diskRankCache, diskRankAt
		perfMu.Unlock()
		if cached != nil && time.Since(at) < 60*time.Second {
			writeJSON(w, 200, cached)
			return
		}
	}
	ctx := r.Context()
	var df struct {
		Images []struct {
			RepoTags []string `json:"RepoTags"`
			Size     int64    `json:"Size"`
		} `json:"Images"`
		Containers []struct {
			Names     []string `json:"Names"`
			SizeRw    int64    `json:"SizeRw"`
			SizeRootF int64    `json:"SizeRootFs"`
		} `json:"Containers"`
		Volumes []struct {
			Name      string `json:"Name"`
			UsageData *struct {
				Size int64 `json:"Size"`
			} `json:"UsageData"`
		} `json:"Volumes"`
	}
	if err := dockerJSON(ctx, "GET", "/system/df", nil, &df); err != nil {
		writeJSON(w, 502, map[string]any{"error": err.Error()})
		return
	}
	type item struct {
		Name string `json:"name"`
		Size int64  `json:"size"`
	}
	rank := func(items []item) []item {
		if items == nil {
			items = []item{}
		}
		sort.Slice(items, func(i, j int) bool { return items[i].Size > items[j].Size })
		if len(items) > 15 {
			items = items[:15]
		}
		return items
	}
	var imgs, conts, vols []item
	for _, im := range df.Images {
		name := "<none>"
		if len(im.RepoTags) > 0 {
			name = im.RepoTags[0]
		}
		imgs = append(imgs, item{name, im.Size})
	}
	for _, c := range df.Containers {
		name := ""
		if len(c.Names) > 0 {
			name = strings.TrimPrefix(c.Names[0], "/")
		}
		conts = append(conts, item{name, c.SizeRw})
	}
	for _, v := range df.Volumes {
		var sz int64
		if v.UsageData != nil {
			sz = v.UsageData.Size
		}
		vols = append(vols, item{v.Name, sz})
	}
	// stack subdir sizes (bounded walk; escaping symlinks skipped)
	var dirs []item
	if entries, err := os.ReadDir(stackDir); err == nil {
		seen := 0 // 全局遍历上限（原来每目录 20 万，多目录叠加峰值高）
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			if _, err := safeStackPath(e.Name()); err != nil {
				continue
			}
			var total int64
			_ = filepath.WalkDir(filepath.Join(stackDir, e.Name()), func(_ string, de os.DirEntry, err error) error {
				if err == nil && de != nil && de.Type().IsRegular() {
					if fi, ierr := de.Info(); ierr == nil {
						total += fi.Size()
					}
				}
				seen++
				if seen > 200000 {
					return filepath.SkipAll
				}
				return nil
			})
			dirs = append(dirs, item{e.Name(), total})
			if seen > 200000 {
				break
			}
		}
	}
	outRank := map[string]any{
		"images": rank(imgs), "containers_rw": rank(conts),
		"volumes": rank(vols), "stack_dirs": rank(dirs),
		"cached_at": time.Now().Unix(),
	}
	perfMu.Lock()
	diskRankCache, diskRankAt = outRank, time.Now()
	perfMu.Unlock()
	writeJSON(w, 200, outRank)
}

// ---------- resource alerts + health patrol ----------

var (
	alertMu   sync.Mutex
	alertLast = map[string]time.Time{} // key -> last notified
	alertOver = map[string]time.Time{} // key -> first over-threshold time
)

// alertSustained：持续超阈值判定（连续超阈值满 3 分钟才返回 true，
// 回落到阈值内立即清零，避免瞬时尖峰刷屏）
func alertSustained(key string, over bool) bool {
	return alertSustainedDur(key, over, 3*time.Minute)
}

// alertSustainedDur：同 alertSustained，持续时长可调（整机紧急告警用 1 分钟）
// sweepAlertMapsLocked：界限告警状态 map（C组）。调用方
// 持 alertMu。alertLast 冷却最长 2 小时，超 24 小时的
// 条目无用；alertOver 是持续计时，超 1 小时未更新的
// （容器消失/巡检中断）清掉。只在条目多时扫，摊薄成本。
func sweepAlertMapsLocked(now time.Time) {
	if len(alertLast) >= 256 {
		for k, t := range alertLast {
			if now.Sub(t) > 24*time.Hour {
				delete(alertLast, k)
			}
		}
	}
	if len(alertOver) >= 256 {
		for k, t := range alertOver {
			if now.Sub(t) > time.Hour {
				delete(alertOver, k)
			}
		}
	}
}

func alertSustainedDur(key string, over bool, dur time.Duration) bool {
	alertMu.Lock()
	defer alertMu.Unlock()
	sweepAlertMapsLocked(time.Now())
	if !over {
		delete(alertOver, key)
		return false
	}
	if _, ok := alertOver[key]; !ok {
		alertOver[key] = time.Now()
		return false
	}
	return time.Since(alertOver[key]) >= dur
}

// alertClearOver：清掉某容器的持续超阈值计时（容器停止/告警关闭时）
func alertClearOver(name string) {
	alertMu.Lock()
	delete(alertOver, "cpu:"+name)
	delete(alertOver, "mem:"+name)
	alertMu.Unlock()
}

// alertOnce：告警去重发送（同容器冷却期内不重复）
func alertOnce(key, text string) { alertOnceCooldown(key, text, 2*time.Hour) }

// alertOnceCooldown：同 alertOnce，冷却时长可调（整机紧急告警 30 分钟）
func alertOnceCooldown(key, text string, cooldown time.Duration) {
	// No reachable channel: don't burn the cooldown, so the alert
	// still fires once a channel is configured (P2-10).
	if !hasAlertChannel() {
		return
	}
	alertMu.Lock()
	sweepAlertMapsLocked(time.Now())
	if time.Since(alertLast[key]) < cooldown {
		alertMu.Unlock()
		return
	}
	alertLast[key] = time.Now()
	alertMu.Unlock()
	alertNotify(text)
}

// 整机 CPU 采样（/proc/stat 为宿主机口径，容器内读到的也是整机）：
// 守线默认 26%（商家封禁线整机 29%）：守线-1 预警、守线+2 紧急，随设置平移。
// 与状态页共用 cpuSampler 实现，实例独立（巡检每分钟一次，
// 基准不被状态页的高频采样冲掉）。
var hostCPUSampler cpuSampler

// hostCPUPercent：距上次巡检采样的整机 CPU 占用 %；
// 首次采样无基准返回 ok=false。
func hostCPUPercent() (float64, bool) { return hostCPUSampler.pct(0) }

// alertLoop：资源告警+健康巡检后台循环（每分钟）
// B1：整机守线与容器告警开关独立；容器启动后 30 分钟观察期降级
// 汇总；告警带运行时长/峰值/整机 CPU；恢复发通知；另含节点离线、
// 磁盘、Docker 健康告警。
func alertLoop() {
	for {
		time.Sleep(60 * time.Second)
		setMu.Lock()
		s := settings
		setMu.Unlock()
		hostOn, contOn := hostAlertOn(s), containerAlertOn(s)
		if !hostOn && !contOn {
			alertMu.Lock()
			alertOver = map[string]time.Time{}
			alertMu.Unlock()
			continue
		}
		// 整机采样每分钟一次（容器告警文案也要整机 CPU 上下文）
		hostPct := lastHostCPU()
		if pct, ok := hostCPUPercent(); ok {
			hostPct = pct
			lastHostCPUPct.Store(pct)
			if hostOn {
				hostCPUAlertWith(pct)
			}
		}
		if !contOn {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Second)
		var list []containerListItem
		if err := dockerJSON(ctx, "GET", "/containers/json?all=1", nil, &list); err != nil {
			dockerHealthNote(err)
			cancel()
			nodeOfflineCheck()
			diskAlertCheck(s)
			continue
		}
		dockerHealthNote(nil)
		// Bounded-concurrency probe collection (B8,
		// 2026-12-25): inspect+stats used to run serially
		// under one shared 50s context, so a few slow
		// containers starved the rest of the patrol. Probe
		// in parallel (sem 4, per-container 10s), then
		// evaluate alert state serially below.
		type alertProbe struct {
			health      string
			cpuLimit    float64 // cores, 0 = unlimited
			memLimitCfg int64
			startedAt   time.Time
			inspectErr  error
			cpu         float64
			memUsed     uint64
			memLimitH   uint64
			statsErr    error
		}
		probes := make([]alertProbe, len(list))
		sem := make(chan struct{}, 4)
		var pwg sync.WaitGroup
		for i, c := range list {
			pwg.Add(1)
			go func(i int, c containerListItem) {
				defer pwg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				pctx, pcancel := context.WithTimeout(ctx, 10*time.Second)
				defer pcancel()
				var pr alertProbe
				if ci, _, err := inspect(pctx, c.ID); err != nil {
					pr.inspectErr = err
				} else {
					if ci.State.Health != nil {
						pr.health = ci.State.Health.Status
					}
					pr.cpuLimit = float64(ci.HostConfig.NanoCpus) / 1e9
					pr.memLimitCfg = ci.HostConfig.Memory
					pr.startedAt, _ = time.Parse(time.RFC3339Nano, ci.State.StartedAt)
				}
				if c.State == "running" {
					pr.cpu, pr.memUsed, pr.memLimitH, _, _, _, _, pr.statsErr =
						containerStatsErr(pctx, c.ID)
				}
				probes[i] = pr
			}(i, c)
		}
		pwg.Wait()
		seenNames := map[string]bool{}
		for i, c := range list {
			name := containerName(c)
			seenNames[name] = true
			pr := probes[i]
			health, cpuLimit, memLimitCfg, startedAt :=
				pr.health, pr.cpuLimit, pr.memLimitCfg, pr.startedAt
			healthKnown := pr.inspectErr == nil
			stateKey := c.State + "/" + health
			alertMu.Lock()
			wasHealthAlerted := healthAlerted[name]
			alertMu.Unlock()
			// Inspect failure means health is unknown, not
			// recovered: never clear a health alert or send
			// a recovery notice on missing data (B8).
			bad := c.State == "dead" || c.State == "restarting" ||
				(healthKnown && health == "unhealthy")
			if bad {
				alertMu.Lock()
				healthAlerted[name] = stateKey
				alertMu.Unlock()
				up := ""
				if !startedAt.IsZero() {
					up = fmt.Sprintf("，已运行 %s", fmtUptime(time.Since(startedAt)))
				}
				alertOnce("health:"+name+stateKey,
					fmt.Sprintf("⚠ Tesen 健康巡检：容器 %s 状态 %s（健康 %s）%s，整机 CPU %.1f%%", name, c.State, health, up, hostPct))
			} else if wasHealthAlerted != "" && c.State == "running" && healthKnown {
				alertMu.Lock()
				delete(healthAlerted, name)
				alertMu.Unlock()
				if hasAlertChannel() {
					alertNotify(fmt.Sprintf("✅ Tesen 健康恢复：容器 %s 状态 %s（健康 %s）", name, c.State, health))
				}
			}
			if c.State != "running" {
				alertClearOver(name)
				episodeForget(name)
				continue
			}
			// Stats/inspect failure: skip resource evaluation
			// WITHOUT clearing the sustained timers — zero
			// values from a failed probe used to reset the
			// 3-minute over-threshold clock every hiccup, so
			// the alert could never fire (B8).
			if pr.statsErr != nil || pr.inspectErr != nil {
				continue
			}
			cpu, memUsed, memLimitHost := pr.cpu, pr.memUsed, pr.memLimitH
			eff, basis := cpu, "单核口径（无上限）"
			if cpuLimit > 0 {
				eff = cpu / cpuLimit
				basis = fmt.Sprintf("上限 %.2f 核", cpuLimit)
			}
			memLimit := uint64(memLimitCfg)
			memBasis := "容器 limit"
			if memLimit == 0 {
				memLimit = memLimitHost
				memBasis = "宿主机总量（无 limit）"
			}
			memPct := 0.0
			if memLimit > 0 {
				memPct = float64(memUsed) / float64(memLimit) * 100
			}
			sustainedCPU := false
			if s.AlertCPUPct > 0 {
				sustainedCPU = alertSustained("cpu:"+name, eff > s.AlertCPUPct)
			} else {
				alertSustained("cpu:"+name, false)
			}
			sustainedMem := false
			if s.AlertMemPct > 0 && memLimit > 0 {
				sustainedMem = alertSustained("mem:"+name, memPct > s.AlertMemPct)
			} else {
				alertSustained("mem:"+name, false)
			}
			ep := episodeObserve(name, startedAt, time.Now(), eff, memPct, hostPct,
				s.AlertCPUPct, s.AlertMemPct, sustainedCPU, sustainedMem)
			if hasAlertChannel() {
				for _, m := range ep.Msgs {
					alertNotify(m)
				}
			}
			if sustainedCPU && !ep.SuppressCPU {
				alertOnce("cpu:"+name,
					fmt.Sprintf("⚠ Tesen 资源告警：容器 %s CPU %.1f%%（%s，实际 %.1f%%）持续 3 分钟超过阈值 %.0f%%%s",
						name, eff, basis, cpu, s.AlertCPUPct, alertContextText(ep, hostPct)))
			}
			if sustainedMem && !ep.SuppressMem {
				alertOnce("mem:"+name,
					fmt.Sprintf("⚠ Tesen 资源告警：容器 %s 内存 %.1f%%（%s）持续 3 分钟超过阈值 %.0f%%%s",
						name, memPct, memBasis, s.AlertMemPct, alertContextText(ep, hostPct)))
			}
		}
		// 容器已删除：清观察/健康/告警状态（C组：healthAlerted
		// 与 alertLast/alertOver 的容器键以前只增不删）
		episodeMu.Lock()
		for name := range episodes {
			if !seenNames[name] {
				delete(episodes, name)
			}
		}
		episodeMu.Unlock()
		alertMu.Lock()
		for name := range healthAlerted {
			if !seenNames[name] {
				delete(healthAlerted, name)
			}
		}
		for _, m := range []map[string]time.Time{alertLast, alertOver} {
			for k := range m {
				for _, pfx := range []string{"cpu:", "mem:", "health:"} {
					if strings.HasPrefix(k, pfx) {
						rest := strings.TrimPrefix(k, pfx)
						// health 键为 name+stateKey，无分隔符：
						// 任一现存容器名是其前缀即保留。
						keep := seenNames[rest]
						if !keep && pfx == "health:" {
							for n := range seenNames {
								if strings.HasPrefix(rest, n) {
									keep = true
									break
								}
							}
						}
						if !keep {
							delete(m, k)
						}
					}
				}
			}
		}
		alertMu.Unlock()
		cancel()
		nodeOfflineCheck()
		diskAlertCheck(s)
	}
}
