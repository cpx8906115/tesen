// 本文件：远程 Agent 自动更新（0.7.32）。
// 双通道：主节点发现 Agent 版本落后时推送更新（POST /agent/update），
// Agent 若装时写入了 AGENT_MAIN_URL 也会自检轮询主节点版本。
// 更新流程：下载新二进制 → SHA256 校验 → 运行 version 自检 →
// 备份旧版 .bak → 原子替换 → exec 自重启（令牌/配置在 env 文件，
// 不受影响）。新版启动后写尝试计数，健康运行 8 秒清标记；
// 若新版反复崩溃（3 次启动未健康），自动恢复 .bak 旧版并 exec。
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// versionNewer：a 是否比 b 新（x.y.z 数字比较）。
// 同步点：index.html 的 verNewer 是同一逻辑的 JS 版（前端
// 判断节点可否更新），改这里必须同步改那边，反之亦然；
// cgroup_test.go 的一致性测试钉住两边语义（3 段、前缀
// 数字解析，如 "50-dev" 按 50 算，与 JS parseInt 一致）。
func versionNewer(a, b string) bool {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < 3; i++ {
		x, y := versionSeg(pa, i), versionSeg(pb, i)
		if x != y {
			return x > y
		}
	}
	return false
}

// versionSeg：第 i 段的前缀数字（无数字/缺段为 0）。
func versionSeg(parts []string, i int) int {
	if i >= len(parts) {
		return 0
	}
	s := parts[i]
	n := 0
	for n < len(s) && s[n] >= '0' && s[n] <= '9' {
		n++
	}
	v, _ := strconv.Atoi(s[:n])
	return v
}

// ---------- agent side ----------

var agentUpdateMu sync.Mutex

// updateMarker：更新待确认标记（新版健康运行后删除）
type updateMarker struct {
	Target   string `json:"target"`
	Attempts int    `json:"attempts"`
	TS       int64  `json:"ts"`
}

func markerPath(exe string) string { return exe + ".update-pending" }

// agentUpdateStartupCheck：Agent 启动时检查更新标记。
// 新版连续 3 次启动未健康（标记未被清）→ 恢复旧版 .bak 并 exec。
func agentUpdateStartupCheck() {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	raw, err := os.ReadFile(markerPath(exe))
	if err != nil {
		return
	}
	var m updateMarker
	if json.Unmarshal(raw, &m) != nil {
		_ = os.Remove(markerPath(exe))
		return
	}
	if m.Target != version {
		// 已回滚到旧版或标记过期，清理
		_ = os.Remove(markerPath(exe))
		return
	}
	m.Attempts++
	if m.Attempts >= 3 {
		bak := exe + ".bak"
		if _, err := os.Stat(bak); err == nil {
			log.Printf("agent update to %s failed %d starts, rolling back", m.Target, m.Attempts)
			_ = os.Remove(markerPath(exe))
			if err := os.Rename(bak, exe); err == nil {
				_ = syscall.Exec(exe, os.Args, os.Environ())
			}
		}
		_ = os.Remove(markerPath(exe))
		return
	}
	raw, _ = json.Marshal(m)
	_ = atomicWriteFile(markerPath(exe), raw, 0o600)
	// 健康运行 8 秒后清标记，确认更新成功
	go func() {
		time.Sleep(8 * time.Second)
		_ = os.Remove(markerPath(exe))
		log.Printf("agent update to %s confirmed healthy", version)
	}()
}

// agentSelfUpdate：下载校验并替换自身二进制，成功后 exec 重启。
// base 为主节点地址，wantVersion/sha 为目标版本与对应架构二进制
// 哈希，sig 为主节点对 (版本+名+哈希) 的 ed25519 签名（base64）。
// 验签在下载前做：签名不过连下载都不发起（A组）。旧版 Agent
// 不验签，可直接升到带签名的版本，之后强制验签。
func agentSelfUpdate(base, wantVersion, wantSHA, sig string) error {
	if !agentUpdateMu.TryLock() {
		return fmt.Errorf("更新进行中")
	}
	defer agentUpdateMu.Unlock()
	if !versionNewer(wantVersion, version) {
		return fmt.Errorf("已是最新版本 %s", version)
	}
	u, err := url.Parse(strings.TrimRight(base, "/"))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("主节点地址无效")
	}
	if len(wantSHA) != 64 {
		return fmt.Errorf("校验值无效")
	}
	if _, err := hex.DecodeString(wantSHA); err != nil {
		return fmt.Errorf("校验值无效")
	}
	binName := "tesen-" + runtime.GOOS + "-" + runtime.GOARCH
	if !verifyAgentSignature(wantVersion, binName, wantSHA, sig) {
		return fmt.Errorf("新版签名校验不通过，已拒绝更新（主节点签名密钥可能已更换，请在目标机重跑一次安装命令）")
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	exe, _ = filepath.EvalSymlinks(exe)
	dlURL := strings.TrimRight(base, "/") + "/agent-bin/tesen-" + runtime.GOOS + "-" + runtime.GOARCH
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", dlURL, nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("下载新版失败: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("下载新版失败 HTTP %d", resp.StatusCode)
	}
	tmp := exe + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	h := sha256.New()
	_, copyErr := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, 64<<20))
	closeErr := f.Close()
	if copyErr != nil || closeErr != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("下载新版失败: %v %v", copyErr, closeErr)
	}
	if hex.EncodeToString(h.Sum(nil)) != strings.ToLower(wantSHA) {
		_ = os.Remove(tmp)
		return fmt.Errorf("新版校验不通过，已放弃更新")
	}
	// 运行自检：新二进制 version 必须报目标版本
	out, err := exec.Command(tmp, "version").Output()
	if err != nil || !strings.Contains(string(out), wantVersion) {
		_ = os.Remove(tmp)
		return fmt.Errorf("新版自检失败，已放弃更新")
	}
	// 备份旧版（回滚用），写待确认标记，原子替换
	bak := exe + ".bak"
	if raw, err := os.ReadFile(exe); err == nil {
		_ = atomicWriteFile(bak, raw, 0o755)
	}
	marker, _ := json.Marshal(updateMarker{Target: wantVersion, TS: time.Now().Unix()})
	_ = atomicWriteFile(markerPath(exe), marker, 0o600)
	if err := os.Rename(tmp, exe); err != nil {
		_ = os.Remove(tmp)
		_ = os.Remove(markerPath(exe))
		return fmt.Errorf("替换二进制失败: %w", err)
	}
	log.Printf("agent updating %s -> %s, restarting", version, wantVersion)
	go func() {
		time.Sleep(400 * time.Millisecond)
		if err := syscall.Exec(exe, os.Args, os.Environ()); err != nil {
			log.Printf("agent exec new version failed: %v, rolling back", err)
			_ = os.Remove(markerPath(exe))
			if os.Rename(bak, exe) == nil {
				_ = syscall.Exec(exe, os.Args, os.Environ())
			}
			os.Exit(1) // 交给 systemd Restart 拉起（已恢复旧版）
		}
	}()
	return nil
}

// apiAgentUpdate：Agent 接口：主节点推送更新（令牌鉴权）
func apiAgentUpdate(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Base      string `json:"base"`
		Version   string `json:"version"`
		SHA256    string `json:"sha256"`
		Signature string `json:"signature"`
	}
	if !readJSONLimit(w, r, &body, 4096) {
		return
	}
	if err := agentSelfUpdate(body.Base, body.Version, body.SHA256, body.Signature); err != nil {
		writeJSON(w, 400, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "from": version, "to": body.Version})
}

// agentUpdateLoop：Agent 自检轮询主节点版本（AGENT_MAIN_URL，
// AGENT_AUTO_UPDATE=0 关闭）。主节点推送是主通道，此为兜底。
func agentUpdateLoop() {
	base := strings.TrimRight(os.Getenv("AGENT_MAIN_URL"), "/")
	if base == "" || os.Getenv("AGENT_AUTO_UPDATE") == "0" {
		return
	}
	time.Sleep(2 * time.Minute)
	for {
		func() {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			req, err := http.NewRequestWithContext(ctx, "GET", base+"/agent-bin/version", nil)
			if err != nil {
				return
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				return
			}
			defer resp.Body.Close()
			var v struct {
				Version    string            `json:"version"`
				SHA256     map[string]string `json:"sha256"`
				Signatures map[string]string `json:"signatures"`
			}
			if json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&v) != nil {
				return
			}
			sha := v.SHA256[runtime.GOOS+"-"+runtime.GOARCH]
			sig := v.Signatures[runtime.GOOS+"-"+runtime.GOARCH]
			if sha == "" && runtime.GOOS == "linux" {
				sha = v.SHA256[runtime.GOARCH]
				sig = v.Signatures[runtime.GOARCH]
			}
			if versionNewer(v.Version, version) && sha != "" {
				if err := agentSelfUpdate(base, v.Version, sha, sig); err != nil {
					log.Printf("agent auto update: %v", err)
				}
			}
		}()
		time.Sleep(30 * time.Minute)
	}
}

// ---------- main side ----------

func agentBinPathOS(goos, arch string) string {
	name := "tesen-" + goos + "-" + arch
	path := filepath.Join(env("AGENT_BIN_DIR", "/opt/tesen-bin"), name)
	if _, err := os.Stat(path); err != nil && goos == runtime.GOOS && arch == runtime.GOARCH {
		if exe, err := os.Executable(); err == nil {
			return exe
		}
	}
	return path
}

func agentBinSHAOS(goos, arch string) (string, error) {
	f, err := os.Open(agentBinPathOS(goos, arch))
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// apiAgentVersion：主节点版本+各架构二进制哈希（Agent 自检用，免登录：
// 只有版本号与哈希，无密钥）
func apiAgentVersion(w http.ResponseWriter, r *http.Request) {
	// A2：只公布版本校验通过的二进制哈希；不一致的不公布，
	// Agent 自检拿不到 sha 就不会更新，避免 D4 式自检失败循环。
	shas := map[string]string{}
	sigs := map[string]string{}
	statuses := agentBinStatuses()
	for _, s := range statuses {
		if !s.OK {
			continue
		}
		key := strings.TrimPrefix(s.Name, "tesen-")
		shas[key] = s.SHA256
		if sig, err := signAgentBin(version, s.Name, s.SHA256); err == nil {
			sigs[key] = sig
		}
		if strings.HasPrefix(key, "linux-") {
			shas[strings.TrimPrefix(key, "linux-")] = s.SHA256
			if sig, ok := sigs[key]; ok {
				sigs[strings.TrimPrefix(key, "linux-")] = sig
			}
		}
	}
	pub, _ := signingPublicKey()
	writeJSON(w, 200, map[string]any{"version": version, "sha256": shas,
		"signatures": sigs, "signing_pubkey": pub,
		"agent_bin_ok": agentBinsOK(), "agent_bins": statuses,
		"warning": agentBinWarning()})
}

// updateBase：Agent 回连主节点下载新版的地址（环境变量 >
// 设置公开地址；都未设置返回 ""，后台自动更新据此跳过）
func updateBase() string { return publicBaseURL(nil) }

// nodePushLocks：按节点推送锁，手动推送与自动推送轮询
// 不对同一节点并发推送（Agent 侧虽有 TryLock，主节点侧
// 并发会互相误报失败/重复通知）。
var nodePushLocks sync.Map // nodeID -> *sync.Mutex

func nodePushLock(id string) *sync.Mutex {
	m, _ := nodePushLocks.LoadOrStore(id, &sync.Mutex{})
	return m.(*sync.Mutex)
}

// pushNodeUpdate：向远程 Agent 推送更新到主节点版本。
// base 为 Agent 回连主节点的地址（公开地址/请求 Host）。
func pushNodeUpdate(n node, base string) error {
	lock := nodePushLock(n.ID)
	if !lock.TryLock() {
		return fmt.Errorf("该节点更新推送进行中")
	}
	defer lock.Unlock()
	if base == "" {
		return fmt.Errorf("未设置公开地址：请在设置里填「公开地址」（域名:端口），Agent 才能回连下载新版")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	code, raw, err := nodeCall(ctx, n, "GET", "/agent/status")
	cancel()
	if err != nil || code >= 300 {
		return fmt.Errorf("节点不可达")
	}
	var st struct {
		Version string `json:"version"`
		Arch    string `json:"arch"`
		GOOS    string `json:"goos"`
	}
	_ = json.Unmarshal(raw, &st)
	if st.Version != "" && !versionNewer(version, st.Version) {
		return fmt.Errorf("已是最新版本 %s", st.Version)
	}
	arch := st.Arch
	if arch != "amd64" && arch != "arm64" {
		arch = "amd64" // 旧 Agent 无 arch 字段，按 amd64 试（校验不过会放弃）
	}
	goos := st.GOOS
	if goos != "darwin" {
		goos = "linux"
	}
	if st := verifyAgentBin(goos, arch); !st.OK {
		return fmt.Errorf("托管 Agent 二进制 %s 与主程序 v%s 不一致（%s），已暂停推送，请重新部署完整镜像", st.Name, version, st.Detail)
	}
	sha, err := agentBinSHAOS(goos, arch)
	if err != nil {
		return fmt.Errorf("主节点未打包 %s 二进制", arch)
	}
	sig, err := signAgentBin(version, "tesen-"+goos+"-"+arch, sha)
	if err != nil {
		return fmt.Errorf("签名失败: %w", err)
	}
	body, _ := json.Marshal(map[string]any{
		"base": base, "version": version, "sha256": sha, "signature": sig})
	ctx, cancel = context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	code, raw, err = nodeCallBodyClient(ctx, nodeLongClient, n, "POST", "/agent/update", body)
	if err != nil {
		return fmt.Errorf("推送更新失败: %w", err)
	}
	if code == 404 {
		return fmt.Errorf("该节点 Agent 版本过旧，不支持自动更新，请在目标机重跑一次安装命令升级（之后自动更新）")
	}
	if code >= 300 {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(raw, &e)
		if e.Error != "" {
			return fmt.Errorf("%s", e.Error)
		}
		return fmt.Errorf("推送更新失败 HTTP %d", code)
	}
	return nil
}

// apiNodeUpdate：接口：手动更新远程 Agent 到主节点版本
func apiNodeUpdate(w http.ResponseWriter, r *http.Request) {
	n, ok := findNode(r.PathValue("id"))
	if !ok {
		writeJSON(w, 404, map[string]any{"error": "节点不存在"})
		return
	}
	if err := pushNodeUpdate(n, publicBaseURL(r)); err != nil {
		auditFail("node.update", n.Name, err)
		writeJSON(w, 502, map[string]any{"error": err.Error()})
		return
	}
	auditOK("node.update", n.Name)
	writeJSON(w, 200, map[string]any{"ok": true, "version": version})
}

var (
	nodeUpdMu       sync.Mutex
	nodeUpdAttempt  = map[string]time.Time{} // nodeID+version -> 上次尝试
	nodeUpdNotified = map[string]bool{}      // nodeID+version+result 去重通知
)

// nodeAutoUpdateLoop：每 10 分钟检查远程 Agent 版本，落后且开启
// 自动更新（默认开）则推送更新；同版本失败 1 小时内不重试，
// 成功/失败各通知一次。
func nodeAutoUpdateLoop() {
	time.Sleep(time.Minute)
	for {
		if updateBase() == "" {
			// 未设置公开地址：Agent 无从回连，静默跳过自动推送
			// （手动更新走请求 Host 不受影响）
			time.Sleep(10 * time.Minute)
			continue
		}
		nodesMu.Lock()
		snapshot := append([]node(nil), nodes...)
		nodesMu.Unlock()
		if !agentBinsOK() {
			// A2：托管二进制不一致时暂停全部推送（启动日志+节点页已告警）
			time.Sleep(10 * time.Minute)
			continue
		}
		// 界限 map（C组）：键含版本号，旧版本键永不再用，
		// 每轮清掉非当前版本的尝试/通知记录。
		nodeUpdMu.Lock()
		for k := range nodeUpdAttempt {
			if !strings.HasSuffix(k, ":"+version) {
				delete(nodeUpdAttempt, k)
			}
		}
		for k := range nodeUpdNotified {
			if !strings.Contains(k, ":"+version+":") {
				delete(nodeUpdNotified, k)
			}
		}
		nodeUpdMu.Unlock()
		for _, n := range snapshot {
			if !n.autoUpdateOn() {
				continue
			}
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			code, raw, err := nodeCall(ctx, n, "GET", "/agent/status")
			cancel()
			if err != nil || code >= 300 {
				continue
			}
			var st struct {
				Version string `json:"version"`
			}
			_ = json.Unmarshal(raw, &st)
			if st.Version == "" || !versionNewer(version, st.Version) {
				continue
			}
			key := n.ID + ":" + version
			nodeUpdMu.Lock()
			last, tried := nodeUpdAttempt[key]
			if tried && time.Since(last) < time.Hour {
				nodeUpdMu.Unlock()
				continue
			}
			nodeUpdAttempt[key] = time.Now()
			nodeUpdMu.Unlock()
			err = pushNodeUpdate(n, updateBase())
			// 等 Agent 重启后确认版本
			confirmed := false
			if err == nil {
				for i := 0; i < 6 && !confirmed; i++ {
					time.Sleep(3 * time.Second)
					ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
					code, raw, err2 := nodeCall(ctx, n, "GET", "/agent/status")
					cancel()
					if err2 == nil && code < 300 {
						var st2 struct {
							Version string `json:"version"`
						}
						_ = json.Unmarshal(raw, &st2)
						confirmed = st2.Version == version
					}
				}
			}
			notifyKey := key + ":ok"
			if err != nil || !confirmed {
				notifyKey = key + ":fail"
			}
			nodeUpdMu.Lock()
			already := nodeUpdNotified[notifyKey]
			nodeUpdNotified[notifyKey] = true
			nodeUpdMu.Unlock()
			if err != nil && strings.Contains(err.Error(), "版本过旧") {
				continue // 旧版 Agent 需手动重跑安装一次，不发失败通知
			}
			if already || !hasAlertChannel() {
				continue
			}
			if err == nil && confirmed {
				alertNotify(fmt.Sprintf("✅ Tesen 节点 %s Agent 已自动更新到 %s", n.Name, version))
			} else if err != nil {
				alertNotify(fmt.Sprintf("⚠ Tesen 节点 %s Agent 自动更新失败：%s", n.Name, err.Error()))
			} else {
				alertNotify(fmt.Sprintf("⚠ Tesen 节点 %s Agent 更新后未确认新版本，请查看节点页", n.Name))
			}
		}
		time.Sleep(10 * time.Minute)
	}
}
