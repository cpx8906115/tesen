// 本文件：Tesen 自身更新（0.7.40）。
// 检查 GHCR 最新版 → 拉取镜像 → 临时 helper 容器（新镜像运行，
// 挂 docker.sock + 数据卷）按原参数重建自身容器；新容器健康
// 验证失败自动回滚旧容器。自身进程无法重建自己，故用 helper。
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

const selfGHCRImage = "ghcr.io/cpx8906115/tesen"

var selfUpdating atomic.Bool

// ghcrLatestVersionFetch：查 GHCR 标签列表，返回最高 x.y.z 版本（缓存见 bgroup.go）
func ghcrLatestVersionFetch(ctx context.Context) (string, error) {
	tokReq, _ := http.NewRequestWithContext(ctx, "GET",
		"https://ghcr.io/token?service=ghcr.io&scope=repository:cpx8906115/tesen:pull", nil)
	resp, err := registryClient.Do(tokReq)
	if err != nil {
		return "", err
	}
	var tok struct {
		Token string `json:"token"`
	}
	_ = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&tok)
	resp.Body.Close()
	if tok.Token == "" {
		return "", fmt.Errorf("GHCR 匿名令牌获取失败")
	}
	req, _ := http.NewRequestWithContext(ctx, "GET",
		"https://ghcr.io/v2/cpx8906115/tesen/tags/list?n=1000", nil)
	req.Header.Set("Authorization", "Bearer "+tok.Token)
	resp, err = registryClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var out struct {
		Tags []string `json:"tags"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil {
		return "", err
	}
	best := ""
	for _, t := range out.Tags {
		if !isVersionTag(t) {
			continue
		}
		if best == "" || versionNewer(t, best) {
			best = t
		}
	}
	if best == "" {
		return "", fmt.Errorf("GHCR 无版本标签")
	}
	return best, nil
}

// ghcrManifestDigest：HEAD manifest 拿 Docker-Content-Digest。
func ghcrManifestDigest(ctx context.Context, tag string) (string, error) {
	tokReq, _ := http.NewRequestWithContext(ctx, "GET",
		"https://ghcr.io/token?service=ghcr.io&scope=repository:cpx8906115/tesen:pull", nil)
	resp, err := registryClient.Do(tokReq)
	if err != nil {
		return "", err
	}
	var tok struct {
		Token string `json:"token"`
	}
	_ = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&tok)
	resp.Body.Close()
	if tok.Token == "" {
		return "", fmt.Errorf("GHCR 匿名令牌获取失败")
	}
	req, _ := http.NewRequestWithContext(ctx, "HEAD",
		"https://ghcr.io/v2/cpx8906115/tesen/manifests/"+url.PathEscape(tag), nil)
	req.Header.Set("Authorization", "Bearer "+tok.Token)
	req.Header.Set("Accept", "application/vnd.oci.image.index.v1+json, "+
		"application/vnd.docker.distribution.manifest.list.v2+json, "+
		"application/vnd.oci.image.manifest.v1+json, "+
		"application/vnd.docker.distribution.manifest.v2+json")
	resp, err = registryClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("GHCR manifest HTTP %d", resp.StatusCode)
	}
	digest := resp.Header.Get("Docker-Content-Digest")
	if !strings.HasPrefix(digest, "sha256:") {
		return "", fmt.Errorf("GHCR 未返回有效 digest")
	}
	return digest, nil
}

// verifyPulledDigest：本地镜像 RepoDigests 必须含期望 digest。
func verifyPulledDigest(ctx context.Context, image, wantDigest string) error {
	var img struct {
		RepoDigests []string `json:"RepoDigests"`
	}
	if err := dockerJSON(ctx, "GET", "/images/"+image+"/json", nil, &img); err != nil {
		return fmt.Errorf("拉取后查询镜像失败: %w", err)
	}
	for _, rd := range img.RepoDigests {
		if strings.HasSuffix(rd, "@"+wantDigest) {
			return nil
		}
	}
	return fmt.Errorf("镜像 digest 校验不通过（期望 %s，本地 %v），已中止自更新", wantDigest, img.RepoDigests)
}

// watchSelfUpdateResult 等 helper 结果落盘后释放自更新锁。
// 结果文件在本次启动后被写入、或计划文件消失（helper 已
// 收尾）即释放；10 分钟超时兜底释放并告警，避免永久锁死。
func watchSelfUpdateResult() {
	start := time.Now()
	deadline := start.Add(10 * time.Minute)
	for time.Now().Before(deadline) {
		if info, err := os.Stat(selfResultFile()); err == nil &&
			info.ModTime().After(start.Add(-time.Second)) {
			selfUpdating.Store(false)
			return
		}
		if _, err := os.Stat(selfPlanFile()); os.IsNotExist(err) &&
			time.Since(start) > 5*time.Second {
			selfUpdating.Store(false)
			return
		}
		time.Sleep(2 * time.Second)
	}
	log.Printf("⚠ 自更新结果 10 分钟未落盘，释放自更新锁（请检查 helper/计划文件）")
	selfUpdating.Store(false)
}

// resumeSelfUpdateWatch：进程启动时若计划文件还在（helper
// 正在重建本容器或上次崩在半路），先占住自更新锁等结果，
// 防新进程立刻又启动一次自更新。
func resumeSelfUpdateWatch() {
	if _, err := os.Stat(selfPlanFile()); err == nil {
		if selfUpdating.CompareAndSwap(false, true) {
			log.Printf("检测到未完成的自更新计划，等待 helper 结果落盘")
			go watchSelfUpdateResult()
		}
	}
}

func isVersionTag(t string) bool {
	parts := strings.Split(t, ".")
	if len(parts) != 3 {
		return false
	}
	for _, p := range parts {
		if p == "" {
			return false
		}
		if _, err := strconv.Atoi(p); err != nil {
			return false
		}
	}
	return true
}

// apiSelfUpdateCheck：检查 GHCR 最新版
func apiSelfUpdateCheck(w http.ResponseWriter, r *http.Request) {
	latest, err := ghcrLatestVersionMode(r.Context(), r.URL.Query().Get("refresh") == "1")
	if err != nil {
		writeJSON(w, 502, map[string]any{"error": "检查失败: " + err.Error(), "current": version})
		return
	}
	setMu.Lock()
	auto := settings.SelfAutoUpdate
	setMu.Unlock()
	writeJSON(w, 200, map[string]any{
		"current": version, "latest": latest,
		"update_available": versionNewer(latest, version),
		"image":            selfGHCRImage + ":latest", "auto_update": auto,
	})
}

type selfNetEp struct {
	Name string         `json:"name"`
	Ep   map[string]any `json:"ep"`
}

type selfUpdatePlan struct {
	Name          string         `json:"name"`
	OldID         string         `json:"old_id"`
	OldName       string         `json:"old_name"`
	CreateBody    map[string]any `json:"create_body"`
	Networks      []selfNetEp    `json:"networks"`
	TargetVersion string         `json:"target_version"`
	NewImage      string         `json:"new_image"`
	LocalTags     []string       `json:"local_tags,omitempty"`
	CreatedUnix   int64          `json:"created_unix"`
}

func selfPlanFile() string   { return filepath.Join(dataDir, "self-update-plan.json") }
func selfResultFile() string { return filepath.Join(dataDir, "self-update-result.json") }

// buildSelfCreateBody：按旧容器参数生成创建体（镜像换 GHCR 新版）
func buildSelfCreateBody(ctx context.Context, ci *containerInspect, full map[string]any, newImage string) (map[string]any, []selfNetEp) {
	cfg, _ := full["Config"].(map[string]any)
	body := map[string]any{}
	for k, v := range cfg {
		body[k] = v
	}
	body["Image"] = newImage
	if hn, _ := body["Hostname"].(string); hn == shortID(ci.ID) {
		delete(body, "Hostname")
	}
	var hostCfg any
	_ = json.Unmarshal(ci.rawHostConfig, &hostCfg)
	body["HostConfig"] = hostCfg
	var nets []selfNetEp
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
								if as == "" || as == shortID(ci.ID) || as == ci.ID {
									continue
								}
								kept = append(kept, a)
							}
							if len(kept) > 0 {
								ep["Aliases"] = kept
							}
						}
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
				nets = append(nets, selfNetEp{netName, ep})
			}
		}
	}
	if len(nets) > 0 {
		body["NetworkingConfig"] = map[string]any{
			"EndpointsConfig": map[string]any{nets[0].Name: nets[0].Ep},
		}
	}
	return body, nets
}

// startSelfUpdate：拉取 GHCR latest 并启动 helper 重建自身
func startSelfUpdate(ctx context.Context, force bool) (string, error) {
	if !selfUpdating.CompareAndSwap(false, true) {
		return "", fmt.Errorf("自更新已在进行中")
	}
	// 锁持有到 helper 结果落盘（A组竞态修复）：此前函数一返回
	// 就释放，helper 还在重建时第二次自更新能并发启动，两个
	// helper 抢改名/重建。失败路径立即释放；成功启动 helper
	// 后由 watcher 等结果文件出现（或超时）再释放。新进程
	// 启动时若计划文件还在，同样先占锁（见 watchSelfUpdateResult
	// 的启动调用）。
	helperStarted := false
	defer func() {
		if !helperStarted {
			selfUpdating.Store(false)
		}
	}()
	latest, err := ghcrLatestVersion(ctx)
	if err != nil {
		return "", fmt.Errorf("检查最新版失败: %w", err)
	}
	// A3：force 只许同版重装，绝不降级（GHCR 落后本地时覆盖
	// tesen:latest 会把新版换回旧版）
	if versionNewer(version, latest) {
		return "", fmt.Errorf("GHCR 最新版 %s 低于当前 %s，拒绝降级更新", latest, version)
	}
	if !force && !versionNewer(latest, version) {
		return "", fmt.Errorf("已是最新版 %s", version)
	}
	ci, full, err := inspect(ctx, selfName)
	if err != nil {
		return "", fmt.Errorf("读取自身容器失败: %w", err)
	}
	newImage := selfGHCRImage + ":" + latest
	// 拉取前先向 GHCR 要该标签的 manifest digest，拉完校验
	// 本地镜像 RepoDigests 含此 digest（A组）：标签在拉取
	// 窗口内被挪动/中间人换镜像都会在此中止，不进 helper。
	wantDigest, err := ghcrManifestDigest(ctx, latest)
	if err != nil {
		return "", fmt.Errorf("获取 GHCR 镜像 digest 失败: %w", err)
	}
	setProgress(selfName, selfName, "拉取镜像", newImage, 2, false, "")
	if err := pullImageProgress(ctx, newImage, func(pct int, detail string) {
		setProgress(selfName, selfName, "拉取镜像", detail, 2+pct*68/100, false, "")
	}); err != nil {
		setProgress(selfName, selfName, "拉取失败", newImage, 0, true, err.Error())
		return "", fmt.Errorf("拉取失败: %w", err)
	}
	if err := verifyPulledDigest(ctx, newImage, wantDigest); err != nil {
		setProgress(selfName, selfName, "digest 校验失败", newImage, 0, true, err.Error())
		return "", err
	}
	// 找数据卷与 docker.sock 的宿主机源路径，helper 要挂同样的
	dataSrc, sockSrc := "", sockPath
	if mounts, ok := full["Mounts"].([]any); ok {
		for _, mv := range mounts {
			m, _ := mv.(map[string]any)
			src, _ := m["Source"].(string)
			dst, _ := m["Destination"].(string)
			if dst == dataDir {
				dataSrc = src
			}
			if dst == sockPath {
				sockSrc = src
			}
		}
	}
	if dataSrc == "" {
		return "", fmt.Errorf("未找到数据卷挂载（%s），无法自更新，请用 compose 更新", dataDir)
	}
	body, nets := buildSelfCreateBody(ctx, ci, full, newImage)
	// 本地标签同步：原镜像是 tesen:latest 等本地名时，更新后把
	// 新镜像也打上本地标签，compose 不改也能继续用。
	var localTags []string
	if cfg, _ := full["Config"].(map[string]any); cfg != nil {
		if img, _ := cfg["Image"].(string); img != "" && isLocalProductImage(img) {
			localTags = append(localTags, img, "tesen:"+latest)
		}
	}
	plan := selfUpdatePlan{
		Name: selfName, OldID: ci.ID,
		OldName:    selfName + "-old-" + strconv.FormatInt(time.Now().Unix(), 10),
		CreateBody: body, Networks: nets, TargetVersion: latest,
		NewImage: newImage, LocalTags: localTags, CreatedUnix: time.Now().Unix(),
	}
	raw, _ := json.Marshal(plan)
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return "", err
	}
	if err := atomicWriteFile(selfPlanFile(), raw, 0o600); err != nil {
		return "", err
	}
	helperName := "tesen-selfupdate-" + strconv.FormatInt(time.Now().Unix(), 10)
	helperBody := map[string]any{
		"Image": newImage,
		"Cmd":   []string{"self-update-helper"},
		"Env":   []string{"DATA_DIR=/data", "SELF_NAME=" + selfName, "TZ=Asia/Shanghai"},
		"HostConfig": map[string]any{
			"AutoRemove": true,
			"Binds":      []string{sockSrc + ":/var/run/docker.sock", dataSrc + ":/data"},
			// A3：helper 与 tesen 同帽，不突破整机 CPU 预算
			"NanoCpus": int64(40000000), // 0.04 核
			"Memory":   int64(128 << 20),
		},
	}
	var created struct {
		ID string `json:"Id"`
	}
	if err := dockerJSON(ctx, "POST", "/containers/create?name="+url.QueryEscape(helperName), helperBody, &created); err != nil {
		return "", fmt.Errorf("创建更新 helper 失败: %w", err)
	}
	if code, raw2, err := dockerDo(ctx, "POST", "/containers/"+url.PathEscape(created.ID)+"/start", nil); err != nil || code >= 300 {
		_, _, _ = dockerDo(ctx, "DELETE", "/containers/"+url.PathEscape(created.ID)+"?force=1", nil)
		return "", fmt.Errorf("启动更新 helper 失败 %d %s", code, strings.TrimSpace(string(raw2)))
	}
	setProgress(selfName, selfName, "重建自身容器", "helper 已启动，页面将短暂断开", 80, false, "")
	log.Printf("self-update: helper started, %s -> %s", version, latest)
	helperStarted = true
	go watchSelfUpdateResult()
	return latest, nil
}

// apiSelfUpdate：一键自更新
func apiSelfUpdate(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Force bool `json:"force"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body)
	latest, err := startSelfUpdate(r.Context(), body.Force)
	if err != nil {
		auditFail("self.update", selfName, err)
		writeJSON(w, 502, map[string]any{"error": err.Error()})
		return
	}
	auditOK("self.update", selfName+" -> "+latest)
	writeJSON(w, 200, map[string]any{"ok": true, "current": version, "target": latest,
		"message": "更新已启动，容器重建中，约 10 秒后刷新页面"})
}

// runSelfUpdateHelper：helper 容器入口，执行重建/回滚
func runSelfUpdateHelper() {
	log.SetFlags(log.LstdFlags)
	raw, err := os.ReadFile(selfPlanFile())
	if err != nil {
		log.Fatalf("self-update helper: 读计划失败: %v", err)
	}
	var plan selfUpdatePlan
	if err := json.Unmarshal(raw, &plan); err != nil {
		log.Fatalf("self-update helper: 计划解析失败: %v", err)
	}
	ctx := context.Background()
	result := func(ok bool, msg string) {
		b, _ := json.Marshal(map[string]any{"ok": ok, "message": msg,
			"target": plan.TargetVersion, "time": time.Now().Unix()})
		_ = atomicWriteFile(selfResultFile(), b, 0o600)
		_ = os.Remove(selfPlanFile())
	}
	rollback := func(msg string, newID string) {
		log.Printf("self-update helper: %s，回滚", msg)
		if newID != "" {
			_, _, _ = dockerDo(ctx, "DELETE", "/containers/"+url.PathEscape(newID)+"?force=1", nil)
		}
		if code, raw2, err := dockerDo(ctx, "POST", "/containers/"+url.PathEscape(plan.OldID)+"/rename?name="+url.QueryEscape(plan.Name), nil); err != nil || code >= 300 {
			result(false, msg+"；回滚改名失败 "+fmt.Sprint(code)+" "+strings.TrimSpace(string(raw2))+"，旧容器现名为 "+plan.OldName)
			return
		}
		if code, raw2, err := dockerDo(ctx, "POST", "/containers/"+url.PathEscape(plan.OldID)+"/start", nil); err != nil || (code >= 300 && code != 304) {
			result(false, msg+"；回滚启动失败 "+fmt.Sprint(code)+" "+strings.TrimSpace(string(raw2)))
			return
		}
		result(false, msg+"（已回滚旧容器）")
	}
	time.Sleep(2 * time.Second) // 等主进程把响应发完
	if code, raw2, err := dockerDo(ctx, "POST", "/containers/"+url.PathEscape(plan.OldID)+"/stop?t=15", nil); err != nil || (code >= 300 && code != 304) {
		result(false, fmt.Sprintf("停止旧容器失败 %d %s", code, strings.TrimSpace(string(raw2))))
		return
	}
	if code, raw2, err := dockerDo(ctx, "POST", "/containers/"+url.PathEscape(plan.OldID)+"/rename?name="+url.QueryEscape(plan.OldName), nil); err != nil || code >= 300 {
		_, _, _ = dockerDo(ctx, "POST", "/containers/"+url.PathEscape(plan.OldID)+"/start", nil)
		result(false, fmt.Sprintf("改名失败 %d %s（旧容器已重启）", code, strings.TrimSpace(string(raw2))))
		return
	}
	var created struct {
		ID string `json:"Id"`
	}
	createErr := dockerJSON(ctx, "POST", "/containers/create?name="+url.QueryEscape(plan.Name), plan.CreateBody, &created)
	if createErr != nil && strings.Contains(createErr.Error(), "user specified IP") {
		for i := range plan.Networks {
			delete(plan.Networks[i].Ep, "IPAMConfig")
		}
		if len(plan.Networks) > 0 {
			plan.CreateBody["NetworkingConfig"] = map[string]any{
				"EndpointsConfig": map[string]any{plan.Networks[0].Name: plan.Networks[0].Ep}}
		}
		created.ID = ""
		createErr = dockerJSON(ctx, "POST", "/containers/create?name="+url.QueryEscape(plan.Name), plan.CreateBody, &created)
	}
	if createErr != nil || created.ID == "" {
		msg := "创建新容器失败"
		if createErr != nil {
			msg += ": " + createErr.Error()
		}
		rollback(msg, "")
		return
	}
	for _, ne := range plan.Networks[min(1, len(plan.Networks)):] {
		body := map[string]any{"Container": created.ID, "EndpointConfig": ne.Ep}
		connErr := dockerJSON(ctx, "POST", "/networks/"+url.PathEscape(ne.Name)+"/connect", body, nil)
		if connErr != nil && strings.Contains(connErr.Error(), "user specified IP") {
			delete(ne.Ep, "IPAMConfig")
			connErr = dockerJSON(ctx, "POST", "/networks/"+url.PathEscape(ne.Name)+"/connect", body, nil)
		}
		if connErr != nil {
			rollback("连接网络 "+ne.Name+" 失败: "+connErr.Error(), created.ID)
			return
		}
	}
	if code, raw2, err := dockerDo(ctx, "POST", "/containers/"+url.PathEscape(created.ID)+"/start", nil); err != nil || (code >= 300 && code != 304) {
		rollback(fmt.Sprintf("启动新容器失败 %d %s", code, strings.TrimSpace(string(raw2))), created.ID)
		return
	}
	// 健康验证：持续运行 + 能探到时 /healthz 版本对上
	healthy := false
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		time.Sleep(2 * time.Second)
		ci, full, err := inspect(ctx, created.ID)
		if err != nil || !ci.State.Running {
			break
		}
		if v, ok := probeHealthVersion(full); ok {
			if v == plan.TargetVersion {
				healthy = true
			}
			break
		}
		// 探不到 IP 时以持续运行 10 秒为准
		if time.Until(deadline) < 20*time.Second {
			healthy = ci.State.Running
		}
	}
	if !healthy {
		rollback("新容器健康验证失败", created.ID)
		return
	}
	for _, tag := range plan.LocalTags {
		_, _, _ = dockerDo(ctx, "POST", "/images/"+url.PathEscape(plan.NewImage)+"/tag?repo="+
			url.QueryEscape(strings.Split(tag, ":")[0])+"&tag="+url.QueryEscape(tag[strings.LastIndex(tag, ":")+1:]), nil)
	}
	if code, raw2, err := dockerDo(ctx, "DELETE", "/containers/"+url.PathEscape(plan.OldID)+"?force=1", nil); err != nil || code >= 300 {
		result(true, "已更新到 "+plan.TargetVersion+"，但旧容器 "+plan.OldName+" 删除失败 "+
			fmt.Sprint(code)+" "+strings.TrimSpace(string(raw2)))
		return
	}
	result(true, "已更新到 "+plan.TargetVersion)
	log.Printf("self-update helper: done -> %s", plan.TargetVersion)
}

// probeHealthVersion：探新容器 /healthz 版本（探不到返回 ok=false）
func probeHealthVersion(full map[string]any) (string, bool) {
	ns, _ := full["NetworkSettings"].(map[string]any)
	nets, _ := ns["Networks"].(map[string]any)
	client := &http.Client{Timeout: 2 * time.Second}
	for _, nv := range nets {
		em, _ := nv.(map[string]any)
		ip, _ := em["IPAddress"].(string)
		if ip == "" {
			continue
		}
		resp, err := client.Get("http://" + ip + ":8420/healthz")
		if err != nil {
			continue
		}
		var h struct {
			Version string `json:"version"`
		}
		_ = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&h)
		resp.Body.Close()
		if h.Version != "" {
			return h.Version, true
		}
	}
	return "", false
}

// selfAutoUpdateLoop：自动自更新（开关开时每 6 小时检查一次，
// 有新版自动更新；同一目标失败 24 小时内不重试防刷屏）
func selfAutoUpdateLoop() {
	time.Sleep(2 * time.Minute)
	for {
		setMu.Lock()
		s := settings
		setMu.Unlock()
		if s.SelfAutoUpdate && time.Now().Unix()-s.SelfLastAttemptUnix > 6*3600 {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
			latest, err := ghcrLatestVersion(ctx)
			if err == nil && versionNewer(latest, version) {
				setMu.Lock()
				settings.SelfLastAttemptUnix = time.Now().Unix()
				_ = saveSettingsLocked()
				setMu.Unlock()
				if _, err := startSelfUpdate(ctx, false); err != nil {
					auditFail("self.update", selfName+"（自动）", err)
					log.Printf("self auto-update: %v", err)
					notify("Tesen 自更新失败: " + err.Error())
				} else {
					auditOK("self.update", selfName+"（自动） -> "+latest)
					notify("Tesen 正在自更新到 " + latest)
					cancel()
					return // 容器即将重建
				}
			}
			cancel()
		}
		time.Sleep(30 * time.Minute)
	}
}
