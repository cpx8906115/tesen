package main

// A 组安全加固（0.7.45）：状态文件原子写、Agent 二进制版本校验、
// 安装回传一次性码、容器重建锁。

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

// ---------- A1 原子写 ----------

// atomicWriteFile：临时文件+fsync+rename，旧内容保留为 .bak。
// 崩溃/断电最多丢最后一次写，不会把状态文件截断成半截 JSON。
func atomicWriteFile(path string, raw []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if old, err := os.ReadFile(path); err == nil && len(old) > 0 && !bytes.Equal(old, raw) {
		_ = writeFileSync(path+".bak", old, perm)
	}
	return writeFileSync(path, raw, perm)
}

func writeFileSync(path string, raw []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tesen-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
	return nil
}

// readStateFile：读状态文件；主文件损坏（非法 JSON）时回退 .bak。
// 返回 raw, recoveredFromBak, err（文件不存在 err 为 not-exist）。
func readStateFile(path string) ([]byte, bool, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		// 主文件没了但 .bak 在：恢复
		if bak, berr := os.ReadFile(path + ".bak"); berr == nil && json.Valid(bak) {
			log.Printf("state %s missing, recovered from .bak", filepath.Base(path))
			return bak, true, nil
		}
		return nil, false, err
	}
	if json.Valid(raw) {
		return raw, false, nil
	}
	if bak, berr := os.ReadFile(path + ".bak"); berr == nil && json.Valid(bak) {
		log.Printf("state %s corrupt, recovered from .bak", filepath.Base(path))
		return bak, true, nil
	}
	return raw, false, fmt.Errorf("state file %s corrupt and no valid .bak", filepath.Base(path))
}

// authCorrupt：auth.json 存在但主/.bak 都解析不了。此时拒绝 setup，
// 防止任何人重设管理员接管 docker.sock；需人工修复文件后重启。
var authCorrupt bool

// ---------- A2 Agent 二进制版本校验 ----------

type agentBinStatus struct {
	Name    string `json:"name"`
	Present bool   `json:"present"`
	OK      bool   `json:"ok"`
	Detail  string `json:"detail,omitempty"`
	SHA256  string `json:"sha256,omitempty"`
}

var agentBinCombos = [][2]string{
	{"linux", "amd64"}, {"linux", "arm64"},
	{"darwin", "amd64"}, {"darwin", "arm64"},
}

// verifyAgentBin：校验单个托管二进制版本与主程序一致。
// 本机架构直接运行 version 自检；异架构扫描内嵌版本串
// （旧版二进制不含新版本号，D4 事故即此类）。
func verifyAgentBin(goos, arch string) agentBinStatus {
	name := "tesen-" + goos + "-" + arch
	st := agentBinStatus{Name: name}
	path := agentBinPathOS(goos, arch)
	raw, err := os.ReadFile(path)
	if err != nil {
		st.Detail = "未打包"
		return st
	}
	st.Present = true
	sum := sha256.Sum256(raw)
	st.SHA256 = hex.EncodeToString(sum[:])
	if goos == runtime.GOOS && arch == runtime.GOARCH {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		out, err := exec.CommandContext(ctx, path, "version").Output()
		cancel()
		if err == nil && strings.Contains(string(out), version) {
			st.OK = true
			return st
		}
		st.Detail = "version 自检不符（期望 " + version + "）"
		return st
	}
	if bytes.Contains(raw, []byte(version)) {
		st.OK = true
		return st
	}
	st.Detail = "内嵌版本与主程序 " + version + " 不符"
	return st
}

var (
	agentBinMu     sync.Mutex
	agentBinCache  []agentBinStatus
	agentBinCached time.Time
)

// agentBinStatuses：四架构校验结果（缓存 1 分钟，避免每次读 4 个二进制）。
func agentBinStatuses() []agentBinStatus {
	agentBinMu.Lock()
	if agentBinCache != nil && time.Since(agentBinCached) < time.Minute {
		cached := agentBinCache
		agentBinMu.Unlock()
		return cached
	}
	agentBinMu.Unlock()
	// 校验（读 4 个二进制+exec 自检）在锁外做：持锁 exec 会
	// 堵住所有并发状态查询（healthz/节点页）。
	out := make([]agentBinStatus, 0, len(agentBinCombos))
	for _, c := range agentBinCombos {
		out = append(out, verifyAgentBin(c[0], c[1]))
	}
	agentBinMu.Lock()
	agentBinCache = out
	agentBinCached = time.Now()
	agentBinMu.Unlock()
	return out
}

// agentBinsOKCached：只读缓存不触发校验（healthz 用，未登录
// 请求不应触发读二进制+exec 的重活）。无缓存返回 true
// （未知不报假警，启动校验会填缓存）。
func agentBinsOKCached() bool {
	agentBinMu.Lock()
	defer agentBinMu.Unlock()
	for _, s := range agentBinCache {
		if !s.OK {
			return false
		}
	}
	return true
}

// agentBinsOK：全部四架构齐全且版本一致。
func agentBinsOK() bool {
	for _, s := range agentBinStatuses() {
		if !s.OK {
			return false
		}
	}
	return true
}

// agentBinWarning：不一致时的人读告警（空=正常）。
func agentBinWarning() string {
	var bad []string
	for _, s := range agentBinStatuses() {
		if !s.OK {
			bad = append(bad, s.Name+"（"+s.Detail+"）")
		}
	}
	if len(bad) == 0 {
		return ""
	}
	return "托管 Agent 二进制与主程序 v" + version + " 不一致：" +
		strings.Join(bad, "、") + "。Agent 更新推送已暂停，请重新部署完整镜像。"
}

// checkAgentBinsStartup：启动时校验并醒目告警。
func checkAgentBinsStartup() {
	if w := agentBinWarning(); w != "" {
		log.Printf("⚠ %s", w)
	} else {
		log.Printf("agent binaries verified: 4 archs at v%s", version)
	}
}

// ---------- A6 安装回传一次性码 ----------

type installCode struct {
	Hash string `json:"hash"`
	Exp  int64  `json:"exp"`
}

var installCodeMu sync.Mutex

func installCodesFile() string { return filepath.Join(dataDir, "install-codes.json") }

func loadInstallCodesLocked() []installCode {
	raw, _, err := readStateFile(installCodesFile())
	if err != nil {
		return nil
	}
	var codes []installCode
	_ = json.Unmarshal(raw, &codes)
	now := time.Now().Unix()
	kept := codes[:0]
	for _, c := range codes {
		if c.Exp > now {
			kept = append(kept, c)
		}
	}
	return kept
}

func saveInstallCodesLocked(codes []installCode) error {
	raw, _ := json.Marshal(codes)
	return atomicWriteFile(installCodesFile(), raw, 0o600)
}

// issueInstallCode：签发一次性安装码（2 小时有效，最多同时 5 个）。
func issueInstallCode() (string, error) {
	code := randHex(16)
	sum := sha256.Sum256([]byte(code))
	installCodeMu.Lock()
	defer installCodeMu.Unlock()
	codes := loadInstallCodesLocked()
	codes = append(codes, installCode{Hash: hex.EncodeToString(sum[:]), Exp: time.Now().Add(2 * time.Hour).Unix()})
	if len(codes) > 5 {
		codes = codes[len(codes)-5:]
	}
	if err := saveInstallCodesLocked(codes); err != nil {
		return "", err
	}
	return code, nil
}

// consumeInstallCode：校验并消费一次性码（用过即废）。
func consumeInstallCode(code string) bool {
	if len(code) < 16 || len(code) > 128 {
		return false
	}
	sum := sha256.Sum256([]byte(code))
	h := hex.EncodeToString(sum[:])
	installCodeMu.Lock()
	defer installCodeMu.Unlock()
	codes := loadInstallCodesLocked()
	for i, c := range codes {
		if c.Hash == h {
			codes = append(codes[:i], codes[i+1:]...)
			_ = saveInstallCodesLocked(codes)
			return true
		}
	}
	return false
}

// report 限速：单 IP 每小时 20 次尝试。
var (
	reportMu    sync.Mutex
	reportTries = map[string][]time.Time{}
)

func reportRateOK(ip string) bool {
	reportMu.Lock()
	defer reportMu.Unlock()
	now := time.Now()
	// 界限 map 大小（C组）：IP 攻击者可控，条目多时先扫
	// 过期键；扫完仍满则拒绝新 IP（限速 fail-closed，
	// 已记录的 IP 不受影响）。
	if len(reportTries) >= 1024 {
		for k, ts := range reportTries {
			live := false
			for _, t := range ts {
				if now.Sub(t) < time.Hour {
					live = true
					break
				}
			}
			if !live {
				delete(reportTries, k)
			}
		}
	}
	if _, ok := reportTries[ip]; !ok && len(reportTries) >= 4096 {
		return false
	}
	kept := reportTries[ip][:0]
	for _, t := range reportTries[ip] {
		if now.Sub(t) < time.Hour {
			kept = append(kept, t)
		}
	}
	if len(kept) >= 20 {
		reportTries[ip] = kept
		return false
	}
	reportTries[ip] = append(kept, now)
	return true
}

// ---------- A5 容器重建锁 ----------

var recreateLocks sync.Map // container name -> *sync.Mutex

func recreateLock(name string) *sync.Mutex {
	m, _ := recreateLocks.LoadOrStore(name, &sync.Mutex{})
	return m.(*sync.Mutex)
}
