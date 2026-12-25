// 本文件：导航总览、Compose 项目管理、文件管理（限栈目录）、
// 数据卷/网络、系统总览、设置（自动更新/通知/自定义链接）、备份导出。
package main

// Dockter-parity additions: navigation cards, compose projects,
// file manager (confined to stack dir), volumes/networks, system
// overview, settings (auto-update schedule, notify webhook,
// custom links), config backup export.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"
)

// stackDir：Compose/文件管理根目录
var stackDir = env("STACK_DIR", "/stack")

// ---------- settings ----------
// appSettings：应用设置结构（自动更新/通知/自定义链接/告警阈值等）
type appSettings struct {
	Theme            string   `json:"theme"` // dark|light|auto
	AutoUpdate       bool     `json:"auto_update"`
	AutoUpdateTime   string   `json:"auto_update_time"` // HH:MM daily
	AutoUpdateNames  []string `json:"auto_update_names"`
	CleanAfterUpdate bool     `json:"clean_after_update"`
	UpdateNotify     bool     `json:"update_notify"`
	NotifyWebhook    string   `json:"notify_webhook"`
	CustomLinks      []struct {
		Name string `json:"name"`
		URL  string `json:"url"`
	} `json:"custom_links"`
	LastAutoRun string `json:"last_auto_run,omitempty"`
	// 自动更新当日尝试状态落盘：重启/升级不重置，
	// 避免 attempt 回到 1 反复发「将重试」通知刷屏。
	AutoAttemptDay      string `json:"auto_attempt_day,omitempty"`
	AutoAttempts        int    `json:"auto_attempts,omitempty"`
	AutoLastAttemptUnix int64  `json:"auto_last_attempt_unix,omitempty"`
	AlertEnabled        bool   `json:"alert_enabled"`
	// B1 开关拆分：整机守线 vs 容器/健康告警独立开关；
	// nil=旧设置，跟随 AlertEnabled（见 bgroup.go hostAlertOn）。
	HostAlertEnabled      *bool    `json:"host_alert_enabled,omitempty"`
	ContainerAlertEnabled *bool    `json:"container_alert_enabled,omitempty"`
	AlertCPUPct           float64  `json:"alert_cpu_pct"`
	AlertMemPct           float64  `json:"alert_mem_pct"`
	AlertDiskPct          *float64 `json:"alert_disk_pct,omitempty"` // nil=默认 90，0=关
	// CPU 上限合计守线（%）：每台主机各自设置，默认 26（本机封禁线口径）；
	// 无此限制的主机可改大（如 100）。整机告警随之平移（守线-1 预警 / +2 紧急）。
	CPULimitGuardPct float64 `json:"cpu_limit_guard_pct"`
	SelfAutoUpdate   bool    `json:"self_auto_update"` // Tesen 自身自动更新（GHCR）
	// PublicHost：对外访问地址 host[:port]（安装命令/Agent 更新
	// 回连用）；留空=用请求 Host，后台自动更新留空则跳过推送。
	PublicHost          string `json:"public_host,omitempty"`
	SelfLastAttemptUnix int64  `json:"self_last_attempt_unix,omitempty"`
}

var (
	setMu    sync.Mutex
	settings = appSettings{Theme: "auto", AutoUpdateTime: "03:30", AlertCPUPct: 85, AlertMemPct: 90, CPULimitGuardPct: 26}
)

// settingsFile：设置文件路径
func settingsFile() string { return filepath.Join(dataDir, "settings.json") }

// loadSettings：加载设置
func loadSettings() {
	raw, _, err := readStateFile(settingsFile())
	if err == nil {
		_ = json.Unmarshal(raw, &settings)
	}
	if settings.CPULimitGuardPct <= 0 {
		settings.CPULimitGuardPct = 26 // 旧设置无此字段：默认守线
	}
}

// saveSettingsLocked：保存设置（调用方持锁）
func saveSettingsLocked() error {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return err
	}
	raw, _ := json.MarshalIndent(settings, "", "  ")
	return atomicWriteFile(settingsFile(), raw, 0o600)
}

// hhmmRe：时:分格式校验正则
var hhmmRe = regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9]$`)

// validHTTPURL: custom links / webhooks are http(s) only (P1-1/P2-9).
// validHTTPURL：校验链接/回调地址只允许 http(s)
func validHTTPURL(u string) bool {
	parsed, err := url.Parse(strings.TrimSpace(u))
	return err == nil && (parsed.Scheme == "http" || parsed.Scheme == "https") && parsed.Host != ""
}

// cpuGuardPct：当前主机 CPU 上限守线 %（未设置/非法时默认 26）
func cpuGuardPct() float64 {
	setMu.Lock()
	defer setMu.Unlock()
	if settings.CPULimitGuardPct <= 0 {
		return 26
	}
	return settings.CPULimitGuardPct
}

// validateSettings：校验设置字段合法性
func validateSettings(s *appSettings) error {
	if s.Theme == "" {
		s.Theme = "auto"
	}
	if s.Theme != "auto" && s.Theme != "dark" && s.Theme != "light" {
		return fmt.Errorf("主题只能是 auto/dark/light")
	}
	if s.AutoUpdateTime == "" {
		s.AutoUpdateTime = "03:30"
	}
	if !hhmmRe.MatchString(s.AutoUpdateTime) {
		return fmt.Errorf("自动更新时间格式应为 HH:MM")
	}
	if s.AlertCPUPct < 0 || s.AlertCPUPct > 600 {
		return fmt.Errorf("CPU 告警阈值应在 0-600（0=该项不告警）")
	}
	if s.CPULimitGuardPct == 0 {
		s.CPULimitGuardPct = 26
	}
	if s.CPULimitGuardPct < 1 || s.CPULimitGuardPct > 1000 {
		return fmt.Errorf("CPU 上限守线应在 1-1000%%")
	}
	if s.AlertMemPct < 0 || s.AlertMemPct > 100 {
		return fmt.Errorf("内存告警阈值应在 0-100（0=该项不告警）")
	}
	if s.AlertDiskPct != nil && (*s.AlertDiskPct < 0 || *s.AlertDiskPct > 100) {
		return fmt.Errorf("磁盘告警阈值应在 0-100（0=不告警）")
	}
	// B1：拆分开关已设置时，总开关与之同步（旧客户端兼容）
	if s.HostAlertEnabled != nil || s.ContainerAlertEnabled != nil {
		s.AlertEnabled = hostAlertOn(*s) || containerAlertOn(*s)
	}
	s.PublicHost = strings.TrimSpace(s.PublicHost)
	if err := validatePublicHost(s.PublicHost); err != nil {
		return err
	}
	s.NotifyWebhook = strings.TrimSpace(s.NotifyWebhook)
	if s.NotifyWebhook != "" && !validHTTPURL(s.NotifyWebhook) {
		return fmt.Errorf("webhook 地址只允许 http(s)://")
	}
	if len(s.CustomLinks) > 50 {
		return fmt.Errorf("自定义链接最多 50 条")
	}
	for i := range s.CustomLinks {
		s.CustomLinks[i].Name = strings.TrimSpace(s.CustomLinks[i].Name)
		s.CustomLinks[i].URL = strings.TrimSpace(s.CustomLinks[i].URL)
		if s.CustomLinks[i].Name == "" || len(s.CustomLinks[i].Name) > 64 {
			return fmt.Errorf("自定义链接名称为空或过长")
		}
		if !validHTTPURL(s.CustomLinks[i].URL) {
			return fmt.Errorf("自定义链接「%s」只允许 http(s):// 地址", s.CustomLinks[i].Name)
		}
	}
	if len(s.AutoUpdateNames) > 100 {
		return fmt.Errorf("自动更新容器最多 100 个")
	}
	seen := map[string]bool{}
	names := s.AutoUpdateNames[:0]
	for _, n := range s.AutoUpdateNames {
		n = strings.TrimSpace(n)
		// 本地产品容器（Tesea/tesen）不进自动更新名单：
		// 本地构建镜像无远程可拉，进名单只会失败刷屏。
		if strings.EqualFold(n, "tesea") || strings.EqualFold(n, "tesen") || n == selfName {
			continue
		}
		if n != "" && !seen[n] {
			seen[n] = true
			names = append(names, n)
		}
	}
	s.AutoUpdateNames = names
	return nil
}

// apiSettings：接口：读取/保存设置
func apiSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method == "POST" {
		var s appSettings
		// Illegal JSON must not wipe existing settings (P1-2).
		if !readJSON(w, r, &s) {
			return
		}
		if err := validateSettings(&s); err != nil {
			writeJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		setMu.Lock()
		defer setMu.Unlock()
		s.LastAutoRun = settings.LastAutoRun
		s.AutoAttemptDay = settings.AutoAttemptDay
		s.AutoAttempts = settings.AutoAttempts
		s.AutoLastAttemptUnix = settings.AutoLastAttemptUnix
		s.SelfLastAttemptUnix = settings.SelfLastAttemptUnix
		prev := settings
		settings = s
		if err := saveSettingsLocked(); err != nil {
			settings = prev
			auditFail("settings.save", "", err)
			writeJSON(w, 500, map[string]any{"error": "设置落盘失败: " + err.Error()})
			return
		}
		auditOK("settings.save", "")
		writeJSON(w, 200, settings)
		return
	}
	setMu.Lock()
	defer setMu.Unlock()
	writeJSON(w, 200, settings)
}

// apiSettingsTheme updates only the theme (topbar toggle must not
// overwrite unsaved settings-form values, P2-9).
// apiSettingsTheme：接口：只更新主题（不覆盖未保存的表单输入）
func apiSettingsTheme(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Theme string `json:"theme"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	if body.Theme != "auto" && body.Theme != "dark" && body.Theme != "light" {
		writeJSON(w, 400, map[string]any{"error": "主题只能是 auto/dark/light"})
		return
	}
	setMu.Lock()
	defer setMu.Unlock()
	prev := settings.Theme
	settings.Theme = body.Theme
	if err := saveSettingsLocked(); err != nil {
		settings.Theme = prev
		writeJSON(w, 500, map[string]any{"error": "主题落盘失败: " + err.Error()})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "theme": body.Theme})
}

// notify: update notices. Webhook honours the update_notify switch.
// notify：发送更新类通知（TG+webhook）
func notify(text string) { notifyKind(text, false) }

// alertNotify: resource/health alerts. The webhook fires whenever
// one is configured — update_notify does not gate alerts (P2-9).
// Sent asynchronously with bounded concurrency (B8,
// 2026-12-25): TG+webhook can block 15s+, and the alert
// patrol used to stall serially behind every notification.
// Update notices (notify) stay synchronous — callers report
// their outcome. Overflow beyond the bound is dropped with a
// log line rather than queued unboundedly behind a dead
// webhook.
// alertNotify：发送告警类通知（不受更新通知开关限制）
var alertNotifySem = make(chan struct{}, 4)

func alertNotify(text string) {
	select {
	case alertNotifySem <- struct{}{}:
		go func() {
			defer func() { <-alertNotifySem }()
			notifyKind(text, true)
		}()
	default:
		log.Printf("notify dropped (queue full): %s", text)
	}
}

// notifyKind：通知分发：按类型走 TG 与 webhook
func notifyKind(text string, isAlert bool) {
	// 留带时间戳的日志，事后可核对通知到底何时发出。
	log.Printf("notify: %s", text)
	notifyTG(text)
	setMu.Lock()
	hook, on := settings.NotifyWebhook, settings.UpdateNotify
	setMu.Unlock()
	if hook == "" || (!isAlert && !on) {
		return
	}
	body, _ := json.Marshal(map[string]any{"text": text, "content": text, "msgtype": "text"})
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "POST", hook, bytes.NewReader(body))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: 15 * time.Second}
	if resp, err := client.Do(req); err == nil {
		resp.Body.Close()
	}
}

// hasAlertChannel reports whether an alert could reach anyone;
// without a channel alerts must not consume cooldown (P2-10).
// hasAlertChannel：是否有可用通知渠道（无渠道不烧告警冷却）
func hasAlertChannel() bool {
	tgMu.Lock()
	tgOK := tgToken != "" && tgCfg.ChatID != 0
	tgMu.Unlock()
	if tgOK {
		return true
	}
	setMu.Lock()
	defer setMu.Unlock()
	return settings.NotifyWebhook != ""
}

// auto-update scheduler: once a day at configured time, check
// named containers' images and recreate those with updates.
// Default off; 用户的 03:30 dockter->qB host script untouched.
var (
	autoMu      sync.Mutex
	autoRunning bool
)

// autoMaxAttempts：自动更新每日最多尝试次数，超限当日放弃防刷屏
const autoMaxAttempts = 3

// autoUpdateLoop: daily at the configured time; a missed minute
// still runs within a 4h catch-up window. LastAutoRun is written
// only after a fully successful run, so failures retry (15min
// backoff) instead of being marked done (P2-9).
// autoUpdateLoop：自动更新后台循环（每日定时，错过可补跑）
func autoUpdateLoop() {
	for {
		time.Sleep(30 * time.Second)
		setMu.Lock()
		s := settings
		setMu.Unlock()
		if !s.AutoUpdate || len(s.AutoUpdateNames) == 0 {
			continue
		}
		now := time.Now()
		sched, err := time.ParseInLocation("15:04", s.AutoUpdateTime, now.Location())
		if err != nil {
			continue
		}
		sched = time.Date(now.Year(), now.Month(), now.Day(),
			sched.Hour(), sched.Minute(), 0, 0, now.Location())
		if now.Before(sched) || now.After(sched.Add(4*time.Hour)) {
			continue
		}
		day := now.Format("2006-01-02")
		if s.LastAutoRun == day {
			continue
		}
		autoMu.Lock()
		if autoRunning {
			autoMu.Unlock()
			continue
		}
		// 尝试次数/上次尝试时间读落盘状态：进程重启或升级
		// 不重置计数，attempt 不会回到 1 重复发通知。
		setMu.Lock()
		if settings.AutoAttemptDay != day {
			settings.AutoAttemptDay, settings.AutoAttempts = day, 0
		}
		if settings.AutoAttempts >= autoMaxAttempts ||
			(settings.AutoLastAttemptUnix > 0 &&
				now.Unix()-settings.AutoLastAttemptUnix < int64(15*time.Minute/time.Second)) {
			setMu.Unlock()
			autoMu.Unlock()
			continue
		}
		settings.AutoAttempts++
		settings.AutoLastAttemptUnix = now.Unix()
		attempt := settings.AutoAttempts
		s = settings
		if err := saveSettingsLocked(); err != nil {
			log.Printf("auto-update: 尝试状态落盘失败: %v", err)
		}
		setMu.Unlock()
		autoRunning = true
		autoMu.Unlock()
		log.Printf("auto-update: 开始第 %d 次尝试（%s）", attempt, day)
		go func() {
			defer func() {
				autoMu.Lock()
				autoRunning = false
				autoMu.Unlock()
			}()
			// 全部成功、或失败已达每日上限（放弃当日）都标记完成，
			// 避免本地镜像等永久失败每 15 分钟重试刷屏。
			if runAutoUpdate(s, attempt) || attempt >= autoMaxAttempts {
				setMu.Lock()
				settings.LastAutoRun = day
				if err := saveSettingsLocked(); err != nil {
					log.Printf("auto-update: LastAutoRun 落盘失败: %v", err)
				}
				setMu.Unlock()
			}
		}()
	}
}

// autoUpdateMissing：自动更新名单里已不存在的容器名
// （删除/改名），排序后返回。
func autoUpdateMissing(names []string, list []containerListItem) []string {
	seen := map[string]bool{}
	for _, c := range list {
		seen[containerName(c)] = true
	}
	var missing []string
	for _, n := range names {
		if !seen[n] {
			missing = append(missing, n)
		}
	}
	sort.Strings(missing)
	return missing
}

// runAutoUpdate returns true only when every target succeeded
// (or needed no update / was skipped). attempt is today's try
// number; failure notifications go out only on the first and the
// final attempt so retries never spam.
// runAutoUpdate：执行一轮自动更新，全部成功才算完成；
// 本地构建镜像（无 RepoDigests，如 tesea/tesen）与非运行容器
// 直接跳过——前者拉取必失败，后者重建会把已退役容器拉起。
func runAutoUpdate(s appSettings, attempt int) bool {
	ctx := context.Background()
	var list []containerListItem
	if err := dockerJSON(ctx, "GET", "/containers/json?all=1", nil, &list); err != nil {
		if attempt == 1 || attempt >= autoMaxAttempts {
			notify("Tesen 自动更新失败：容器列表读取失败")
		}
		return false
	}
	want := map[string]bool{}
	for _, n := range s.AutoUpdateNames {
		want[n] = true
	}
	// 名单里的容器已删除/改名：以前静默算成功，名单永远
	// 残留。现在计数、从名单清除并通知一次（C组）。
	missing := autoUpdateMissing(s.AutoUpdateNames, list)
	var done, failed, prune []string
	prune = append(prune, missing...)
	for _, c := range list {
		name := containerName(c)
		if !want[name] || name == selfName {
			continue
		}
		// 本地产品容器硬跳过并从名单清除（旧名单残留清零），
		// 不查镜像、不拉取、不算失败、不发通知。
		if strings.EqualFold(name, "tesea") || isLocalProductImage(c.Image) {
			log.Printf("auto-update: 跳过本地产品 %s（%s），从自动更新名单移除", name, c.Image)
			prune = append(prune, name)
			continue
		}
		if c.State != "running" {
			log.Printf("auto-update: 跳过非运行容器 %s（%s）", name, c.State)
			continue
		}
		var img struct {
			ID          string   `json:"Id"`
			RepoDigests []string `json:"RepoDigests"`
		}
		if err := dockerJSON(ctx, "GET", "/images/"+c.Image+"/json", nil, &img); err != nil {
			failed = append(failed, name+"（镜像查询失败）")
			continue
		}
		if len(img.RepoDigests) == 0 {
			log.Printf("auto-update: 跳过本地镜像 %s（%s，无远程 digest），从自动更新名单移除", name, c.Image)
			prune = append(prune, name)
			continue
		}
		before := c.ImageID
		if err := pullImage(ctx, c.Image); err != nil {
			log.Printf("auto-update: %s 拉取失败: %v", name, err)
			failed = append(failed, name+"（拉取失败）")
			continue
		}
		if err := dockerJSON(ctx, "GET", "/images/"+c.Image+"/json", nil, &img); err != nil {
			failed = append(failed, name+"（镜像查询失败）")
			continue
		}
		if img.ID == before {
			continue
		}
		rec := &fakeRW{header: http.Header{}}
		req, _ := http.NewRequest("POST", "/api/containers/"+shortID(c.ID)+"/recreate", nil)
		req.SetPathValue("id", shortID(c.ID))
		apiContainerRecreate(rec, req)
		if rec.code == 200 {
			done = append(done, name)
		} else {
			failed = append(failed, name+"（重建失败）")
		}
	}
	if len(prune) > 0 {
		setMu.Lock()
		kept := settings.AutoUpdateNames[:0]
		for _, n := range settings.AutoUpdateNames {
			skip := false
			for _, p := range prune {
				if n == p {
					skip = true
				}
			}
			if !skip {
				kept = append(kept, n)
			}
		}
		settings.AutoUpdateNames = kept
		if err := saveSettingsLocked(); err != nil {
			log.Printf("auto-update: 名单清理落盘失败: %v", err)
		}
		setMu.Unlock()
	}
	if s.CleanAfterUpdate && len(done) > 0 {
		filters := url.QueryEscape(`{"dangling":{"true":true}}`)
		_, _, _ = dockerDo(ctx, "POST", "/images/prune?filters="+filters, nil)
	}
	if len(missing) > 0 {
		log.Printf("auto-update: 名单容器不存在（已删除/改名），移除 %d 个: %s",
			len(missing), strings.Join(missing, ", "))
		notify(fmt.Sprintf("Tesen 自动更新名单清理：%d 个容器已不存在（删除/改名），已从名单移除: %s",
			len(missing), strings.Join(missing, ", ")))
	}
	if len(done) > 0 {
		notify("Tesen 自动更新完成: " + strings.Join(done, ", "))
	}
	if len(failed) > 0 {
		if attempt >= autoMaxAttempts {
			notify("Tesen 自动更新部分失败（今日已重试 " +
				fmt.Sprint(autoMaxAttempts) + " 次，不再重试）: " + strings.Join(failed, ", "))
		} else if attempt == 1 {
			notify("Tesen 自动更新部分失败（将重试）: " + strings.Join(failed, ", "))
		}
		return false
	}
	return true
}

// fakeRW：内部调用接口时用的假响应记录器
type fakeRW struct {
	header http.Header
	code   int
	body   bytes.Buffer
}

// Header：假响应头（实现 http.ResponseWriter）
func (f *fakeRW) Header() http.Header { return f.header }

// Write：假响应写入（实现 http.ResponseWriter）
func (f *fakeRW) Write(b []byte) (int, error) { return f.body.Write(b) }

// WriteHeader：假响应状态码（实现 http.ResponseWriter）
func (f *fakeRW) WriteHeader(code int) { f.code = code }

// ---------- system overview / traffic ----------
// apiSystem：接口：系统总览（负载/内存/磁盘/流量/版本）
func apiSystem(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var info struct {
		NCPU              int    `json:"NCPU"`
		MemTotal          int64  `json:"MemTotal"`
		Containers        int    `json:"Containers"`
		ContainersRunning int    `json:"ContainersRunning"`
		Images            int    `json:"Images"`
		ServerVersion     string `json:"ServerVersion"`
		OperatingSystem   string `json:"OperatingSystem"`
	}
	if err := dockerJSON(ctx, "GET", "/info", nil, &info); err != nil {
		writeJSON(w, 502, map[string]any{"error": "Docker 不可达: " + err.Error()})
		return
	}
	// 容器计数按列表实数：Docker /info 的 ContainersRunning
	// 在 fnOS 上与实际运行数不符（实测 4 运行报 2）。
	containers, running := info.Containers, info.ContainersRunning
	var list []containerListItem
	if err := dockerJSON(ctx, "GET", "/containers/json?all=1", nil, &list); err == nil {
		containers, running = len(list), 0
		for _, c := range list {
			if c.State == "running" {
				running++
			}
		}
	}
	out := map[string]any{
		"ncpu": info.NCPU, "mem_total": info.MemTotal,
		"containers": containers, "running": running,
		"images": info.Images, "docker_version": info.ServerVersion,
		"os": info.OperatingSystem, "version": version,
	}
	if load, ok := procLoadavg(); ok {
		out["loadavg"] = load
	}
	if _, avail, ok := procMem(); ok {
		out["mem_available"] = avail
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(stackDir, &st); err == nil {
		out["disk_total"] = st.Blocks * uint64(st.Bsize)
		out["disk_free"] = st.Bavail * uint64(st.Bsize)
	}
	// host network traffic (container netns view; bridge mode =
	// container-only, noted in UI) + local node billing meta
	if t := localTrafficOut(); t != nil {
		for k, v := range t {
			out[k] = v
		}
	}
	if pct, ok := cpuPct(); ok {
		out["cpu_pct"] = pct
	}
	out["local_meta"] = localMetaSnapshot().out()
	out["public_host"] = publicHostSetting()
	writeJSON(w, 200, out)
}

// ---------- compose projects ----------
// composeFiles：找目录下的 compose 文件
func composeFiles(dir string) string {
	for _, n := range []string{"docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"} {
		p := filepath.Join(dir, n)
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

// validProjectName rejects traversal and odd names (P1-3).
// validProjectName：校验 Compose 项目名（防路径穿越）
func validProjectName(name string) bool {
	if name == "" || name == "." || name == ".." || strings.Contains(name, "..") ||
		strings.ContainsAny(name, "/\\") || strings.HasPrefix(name, ".") {
		return false
	}
	for _, r := range name {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' ||
			r == '.' || r == '_' || r == '-') {
			return false
		}
	}
	return true
}

// stackRootReal resolves symlinks in the stack root itself.
// stackRootReal：解析栈根目录的真实路径（处理符号链接）
func stackRootReal() string {
	if r, err := filepath.EvalSymlinks(stackDir); err == nil {
		return r
	}
	if abs, err := filepath.Abs(stackDir); err == nil {
		return abs
	}
	return stackDir
}

// forbiddenStackRel: the file manager / compose must never reach
// Tesen's own data (auth/tg/nodes secrets) inside the stack (P1-3).
// forbiddenStackRel：禁止文件管理触及 Tesen 自身数据目录
func forbiddenStackRel(rel string) bool {
	parts := strings.Split(filepath.ToSlash(rel), "/")
	return len(parts) >= 2 && parts[0] == "tesen" && parts[1] == "data"
}

// safeStackPath confines rel to the stack dir, resolving symlinks
// on the deepest existing ancestor (new files check their parent),
// and refuses Tesen's own data subtree (P1-3).
// safeStackPath：把相对路径限制在栈目录内（防逃逸）
func safeStackPath(rel string) (string, error) {
	clean := filepath.Clean("/" + strings.TrimPrefix(rel, "/"))
	relClean := strings.TrimPrefix(clean, "/")
	if forbiddenStackRel(relClean) {
		return "", fmt.Errorf("禁止访问 tesen/data（自身密钥目录）")
	}
	p := filepath.Join(stackDir, clean)
	absStack, err := filepath.Abs(stackDir)
	if err != nil {
		return "", err
	}
	if p != absStack && !strings.HasPrefix(p, absStack+string(os.PathSeparator)) &&
		p != stackDir && !strings.HasPrefix(p, stackDir+string(os.PathSeparator)) {
		return "", fmt.Errorf("路径越界")
	}
	// Symlink check: resolve the deepest existing ancestor.
	root := stackRootReal()
	ancestor := p
	rest := ""
	for {
		if _, err := os.Lstat(ancestor); err == nil {
			break
		}
		parent := filepath.Dir(ancestor)
		if parent == ancestor {
			break
		}
		rest = filepath.Join(filepath.Base(ancestor), rest)
		ancestor = parent
	}
	resolved, err := filepath.EvalSymlinks(ancestor)
	if err != nil {
		// Dangling symlink ancestor: refuse rather than guess.
		if fi, lerr := os.Lstat(ancestor); lerr == nil && fi.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("路径含失效符号链接，拒绝访问")
		}
		resolved = ancestor
	}
	full := resolved
	if rest != "" {
		full = filepath.Join(resolved, rest)
	}
	if full != root && !strings.HasPrefix(full, root+string(os.PathSeparator)) {
		return "", fmt.Errorf("路径越界（符号链接指向 stack 之外）")
	}
	if relToRoot, err := filepath.Rel(root, full); err == nil && forbiddenStackRel(relToRoot) {
		return "", fmt.Errorf("禁止访问 tesen/data（自身密钥目录）")
	}
	return p, nil
}

// writeBackup writes a unique 0600 .bak copy (same-second safe, P2-11).
// writeBackup：写文件前生成 0600 权限的 .bak 备份
func writeBackup(path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	for i := 0; i < 10; i++ {
		bak := path + ".bak-" + time.Now().Format("20060102-150405") + "-" + randHex(3)
		f, err := os.OpenFile(bak, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			if os.IsExist(err) {
				continue
			}
			return err
		}
		if _, err := f.Write(raw); err != nil {
			f.Close()
			return err
		}
		return f.Close()
	}
	return fmt.Errorf("备份文件名冲突")
}

// composeCont：Compose 项目容器简要结构
type composeCont struct {
	ID, Name, State, Project string
}

// projectContainers matches by compose label, falling back to the
// normalized project name and container-name prefix when the
// directory name differs from the label (P3).
// projectContainers：按标签/名称匹配某 Compose 项目的容器
func projectContainers(list []composeCont, dir string) []composeCont {
	norm := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_' || r == '-' {
			return r
		}
		if r >= 'A' && r <= 'Z' {
			return r + 32
		}
		return -1
	}, dir)
	var out []composeCont
	seen := map[string]bool{}
	for _, c := range list {
		if c.Project == dir || (norm != "" && c.Project == norm) {
			if !seen[c.ID] {
				seen[c.ID] = true
				out = append(out, c)
			}
		}
	}
	if len(out) == 0 {
		for _, c := range list {
			if c.Name == dir || strings.HasPrefix(c.Name, dir+"-") || strings.HasPrefix(c.Name, dir+"_") {
				if !seen[c.ID] {
					seen[c.ID] = true
					out = append(out, c)
				}
			}
		}
	}
	return out
}

// listComposeContainers：列全部带 Compose 标签的容器
func listComposeContainers(ctx context.Context) ([]composeCont, error) {
	var list []struct {
		ID     string            `json:"Id"`
		Names  []string          `json:"Names"`
		State  string            `json:"State"`
		Labels map[string]string `json:"Labels"`
	}
	if err := dockerJSON(ctx, "GET", "/containers/json?all=1", nil, &list); err != nil {
		return nil, err
	}
	out := make([]composeCont, 0, len(list))
	for _, c := range list {
		name := ""
		if len(c.Names) > 0 {
			name = strings.TrimPrefix(c.Names[0], "/")
		}
		out = append(out, composeCont{c.ID, name, c.State, c.Labels["com.docker.compose.project"]})
	}
	return out, nil
}

// apiComposeList：接口：Compose 项目列表
func apiComposeList(w http.ResponseWriter, r *http.Request) {
	entries, err := os.ReadDir(stackDir)
	if err != nil {
		writeJSON(w, 502, map[string]any{"error": "stack 目录不可读: " + err.Error()})
		return
	}
	conts, dockerErr := listComposeContainers(r.Context())
	type proj struct {
		Name       string              `json:"name"`
		File       string              `json:"file"`
		Containers []map[string]string `json:"containers"`
	}
	out := []proj{}
	for _, e := range entries {
		fi, err := e.Info() // follows symlinks
		if err != nil || !fi.IsDir() {
			continue
		}
		if _, err := safeStackPath(e.Name()); err != nil {
			continue // symlink escaping the stack: not a project here
		}
		f := composeFiles(filepath.Join(stackDir, e.Name()))
		if f == "" {
			continue
		}
		cs := []map[string]string{}
		for _, c := range projectContainers(conts, e.Name()) {
			cs = append(cs, map[string]string{"name": c.Name, "state": c.State})
		}
		out = append(out, proj{e.Name(), filepath.Base(f), cs})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	resp := map[string]any{"projects": out}
	if dockerErr != nil {
		resp["docker_error"] = "Docker 不可达，容器状态未知: " + dockerErr.Error()
	}
	writeJSON(w, 200, resp)
}

// apiComposeFile：接口：读取/保存/新建 Compose 文件（保存自动备份）
func apiComposeFile(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !validProjectName(name) {
		writeJSON(w, 400, map[string]any{"error": "项目名不合法（字母/数字/._-，不含 ..）"})
		return
	}
	dir, err := safeStackPath(name)
	if err != nil {
		writeJSON(w, 400, map[string]any{"error": err.Error()})
		return
	}
	f := composeFiles(dir)
	if r.Method == "GET" {
		if f == "" {
			writeJSON(w, 404, map[string]any{"error": "无 compose 文件"})
			return
		}
		if _, err := safeStackPath(name + "/" + filepath.Base(f)); err != nil {
			writeJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		raw, err := os.ReadFile(f)
		if err != nil {
			writeJSON(w, 502, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]any{"name": name, "file": filepath.Base(f), "content": string(raw)})
		return
	}
	var body struct {
		Content string `json:"content"`
	}
	if !readJSONLimit(w, r, &body, 4<<20) {
		return
	}
	if strings.TrimSpace(body.Content) == "" {
		writeJSON(w, 400, map[string]any{"error": "内容为空，拒绝保存（防误清空）"})
		return
	}
	// C 组：保存前 YAML 结构校验，不过整份拒绝、不写盘不备份
	if err := validateComposeYAML(body.Content); err != nil {
		auditFail("compose.save", name, err)
		writeJSON(w, 400, map[string]any{"error": "YAML 校验失败，未保存: " + err.Error()})
		return
	}
	if f == "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			writeJSON(w, 502, map[string]any{"error": err.Error()})
			return
		}
		f = filepath.Join(dir, "docker-compose.yml")
	} else {
		if _, err := safeStackPath(name + "/" + filepath.Base(f)); err != nil {
			writeJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		if err := writeBackup(f); err != nil {
			writeJSON(w, 502, map[string]any{"error": "备份失败，未保存: " + err.Error()})
			return
		}
	}
	// 原子写 + 0600（compose 常含密钥；临时文件+fsync+rename）
	if err := writeFileSync(f, []byte(body.Content), 0o600); err != nil {
		auditFail("compose.save", name, err)
		writeJSON(w, 502, map[string]any{"error": err.Error()})
		return
	}
	auditOK("compose.save", name)
	writeJSON(w, 200, map[string]any{"ok": true, "note": "已保存（原文件已备份）；生效需重建对应容器"})
}

// project action: start/stop/restart all containers of project.
// Empty done / partial failures are reported, never fake-ok (P2-7).
// apiComposeAction：接口：Compose 项目整组启动/停止/重启
func apiComposeAction(w http.ResponseWriter, r *http.Request) {
	name, action := r.PathValue("name"), r.PathValue("action")
	if !validProjectName(name) {
		writeJSON(w, 400, map[string]any{"error": "项目名不合法"})
		return
	}
	if action != "start" && action != "stop" && action != "restart" {
		writeJSON(w, 400, map[string]any{"error": "未知操作"})
		return
	}
	ctx := r.Context()
	conts, err := listComposeContainers(ctx)
	if err != nil {
		writeJSON(w, 502, map[string]any{"error": err.Error()})
		return
	}
	targets := projectContainers(conts, name)
	if len(targets) == 0 {
		writeJSON(w, 404, map[string]any{"error": "项目 " + name + " 下无容器（可能尚未创建，Tesen 不代跑 compose up）"})
		return
	}
	done := []string{}
	failed := []map[string]string{}
	for _, c := range targets {
		path := "/containers/" + url.PathEscape(c.ID) + "/" + action
		if action != "start" {
			path += "?t=10"
		}
		code, raw, err := dockerDo(ctx, "POST", path, nil)
		if err != nil || (code >= 300 && code != 304) {
			failed = append(failed, map[string]string{"name": c.Name,
				"error": fmt.Sprintf("%d %s", code, strings.TrimSpace(string(raw)))})
			continue
		}
		done = append(done, c.Name)
	}
	if len(done) == 0 {
		auditFail("compose."+action, name, fmt.Errorf("全部失败"))
		writeJSON(w, 502, map[string]any{"error": "全部失败", "done": done, "failed": failed})
		return
	}
	if len(failed) > 0 {
		auditFail("compose."+action, name, fmt.Errorf("成功 %d 失败 %d", len(done), len(failed)))
	} else {
		auditOK("compose."+action, name)
	}
	writeJSON(w, 200, map[string]any{"ok": len(failed) == 0, "done": done, "failed": failed})
}

// ---------- file manager (stack dir only) ----------
// apiFiles：接口：文件管理列表/读取（限栈目录内）
func apiFiles(w http.ResponseWriter, r *http.Request) {
	rel := r.URL.Query().Get("path")
	p, err := safeStackPath(rel)
	if err != nil {
		writeJSON(w, 400, map[string]any{"error": err.Error()})
		return
	}
	entries, err := os.ReadDir(p)
	if err != nil {
		writeJSON(w, 502, map[string]any{"error": err.Error()})
		return
	}
	type item struct {
		Name  string `json:"name"`
		Dir   bool   `json:"dir"`
		Link  bool   `json:"link,omitempty"`
		Size  int64  `json:"size"`
		Mtime string `json:"mtime"`
	}
	out := []item{}
	for _, e := range entries {
		it := item{Name: e.Name(), Link: e.Type()&os.ModeSymlink != 0}
		if fi, err := e.Info(); err == nil {
			it.Dir = fi.IsDir()
			it.Size, it.Mtime = fi.Size(), fi.ModTime().Format("01-02 15:04:05")
		}
		out = append(out, it)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Dir != out[j].Dir {
			return out[i].Dir
		}
		return out[i].Name < out[j].Name
	})
	writeJSON(w, 200, map[string]any{"path": rel, "items": out})
}

// isBinary：判断文件是否为二进制（不可在线编辑）
func isBinary(raw []byte) bool {
	n := min(len(raw), 8192)
	return bytes.IndexByte(raw[:n], 0) >= 0 || !utf8.Valid(raw)
}

// countItems counts entries under p (bounded) for delete confirms.
// countItems：统计目录条目数与大小（删除确认用）
func countItems(p string) (count int, size int64) {
	_ = filepath.Walk(p, func(_ string, fi os.FileInfo, err error) error {
		if err != nil || fi == nil {
			return nil
		}
		count++
		if !fi.IsDir() {
			size += fi.Size()
		}
		if count > 100000 {
			return filepath.SkipAll
		}
		return nil
	})
	return
}

// apiFileOp：接口：文件新建/重命名/删除/保存
func apiFileOp(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Op        string `json:"op"` // read|write|mkdir|rename|delete|stat
		Path      string `json:"path"`
		To        string `json:"to"`
		Content   string `json:"content"`
		Overwrite bool   `json:"overwrite"`
	}
	if !readJSONLimit(w, r, &body, 4<<20) {
		return
	}
	relClean := strings.Trim(filepath.Clean("/"+body.Path), "/")
	if relClean == "" || relClean == "." {
		writeJSON(w, 400, map[string]any{"error": "路径不合法"})
		return
	}
	p, err := safeStackPath(body.Path)
	if err != nil {
		writeJSON(w, 400, map[string]any{"error": err.Error()})
		return
	}
	switch body.Op {
	case "stat":
		fi, err := os.Stat(p)
		if err != nil {
			writeJSON(w, 404, map[string]any{"error": "不存在"})
			return
		}
		count, size := 1, fi.Size()
		if fi.IsDir() {
			count, size = countItems(p)
		}
		writeJSON(w, 200, map[string]any{"dir": fi.IsDir(), "count": count, "size": size})
	case "read":
		fi, err := os.Stat(p)
		if err != nil {
			writeJSON(w, 404, map[string]any{"error": "不存在"})
			return
		}
		if fi.IsDir() {
			writeJSON(w, 400, map[string]any{"error": "是目录，不能编辑"})
			return
		}
		if fi.Size() > 4<<20 {
			writeJSON(w, 400, map[string]any{"error": "文件过大（>4MB），不能在线编辑"})
			return
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			writeJSON(w, 502, map[string]any{"error": err.Error()})
			return
		}
		if isBinary(raw) {
			writeJSON(w, 400, map[string]any{"error": "二进制文件，拒绝在线编辑"})
			return
		}
		writeJSON(w, 200, map[string]any{"content": string(raw)})
	case "write":
		parent := filepath.Dir(p)
		if fi, err := os.Stat(parent); err != nil || !fi.IsDir() {
			writeJSON(w, 400, map[string]any{"error": "父目录不存在"})
			return
		}
		perm := os.FileMode(0o600) // 新建文件默认 0600（可能含密钥的 compose/env）
		if fi, err := os.Stat(p); err == nil {
			if fi.IsDir() {
				writeJSON(w, 400, map[string]any{"error": "目标是目录"})
				return
			}
			perm = fi.Mode().Perm()
			if raw, err := os.ReadFile(p); err == nil && isBinary(raw) {
				writeJSON(w, 400, map[string]any{"error": "原文件是二进制，拒绝覆盖保存"})
				return
			}
			if err := writeBackup(p); err != nil {
				writeJSON(w, 502, map[string]any{"error": "备份失败，未保存: " + err.Error()})
				return
			}
		}
		if err := writeFileSync(p, []byte(body.Content), perm); err != nil { // 原子写：崩溃不留半截文件
			writeJSON(w, 502, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true})
	case "mkdir":
		if _, err := os.Stat(p); err == nil {
			writeJSON(w, 409, map[string]any{"error": "已存在同名文件/目录"})
			return
		}
		parent := filepath.Dir(p)
		if fi, err := os.Stat(parent); err != nil || !fi.IsDir() {
			writeJSON(w, 400, map[string]any{"error": "父目录不存在"})
			return
		}
		if err := os.Mkdir(p, 0o755); err != nil {
			writeJSON(w, 502, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true})
	case "rename":
		if _, err := os.Stat(p); err != nil {
			writeJSON(w, 404, map[string]any{"error": "源不存在"})
			return
		}
		toClean := strings.Trim(filepath.Clean("/"+body.To), "/")
		if filepath.Dir(relClean) != filepath.Dir(toClean) {
			writeJSON(w, 400, map[string]any{"error": "重命名只能改名，不能跨目录移动"})
			return
		}
		base := filepath.Base(toClean)
		if base == "" || base == "." || base == ".." {
			writeJSON(w, 400, map[string]any{"error": "新名称不合法"})
			return
		}
		to, err := safeStackPath(body.To)
		if err != nil {
			writeJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		if to == p {
			writeJSON(w, 400, map[string]any{"error": "新旧名称相同"})
			return
		}
		if _, err := os.Stat(to); err == nil && !body.Overwrite {
			writeJSON(w, 409, map[string]any{"error": "目标已存在，覆盖需确认", "code": "exists"})
			return
		}
		if err := os.Rename(p, to); err != nil {
			writeJSON(w, 502, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true})
	case "delete":
		fi, err := os.Stat(p)
		if err != nil {
			writeJSON(w, 404, map[string]any{"error": "不存在，无需删除"})
			return
		}
		count := 1
		if fi.IsDir() {
			count, _ = countItems(p)
		}
		if err := os.RemoveAll(p); err != nil {
			writeJSON(w, 502, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "count": count})
	default:
		writeJSON(w, 400, map[string]any{"error": "未知操作"})
	}
}

// ---------- volumes / networks ----------
// apiVolumesNetworks：接口：数据卷与网络列表
func apiVolumesNetworks(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var vols struct {
		Volumes []struct {
			Name       string `json:"Name"`
			Driver     string `json:"Driver"`
			Mountpoint string `json:"Mountpoint"`
		} `json:"Volumes"`
	}
	if err := dockerJSON(ctx, "GET", "/volumes", nil, &vols); err != nil {
		writeJSON(w, 502, map[string]any{"error": "Docker 不可达: " + err.Error()})
		return
	}
	var nets []struct {
		Name   string `json:"Name"`
		Driver string `json:"Driver"`
		Scope  string `json:"Scope"`
	}
	if err := dockerJSON(ctx, "GET", "/networks", nil, &nets); err != nil {
		writeJSON(w, 502, map[string]any{"error": "Docker 不可达: " + err.Error()})
		return
	}
	if vols.Volumes == nil {
		vols.Volumes = []struct {
			Name       string `json:"Name"`
			Driver     string `json:"Driver"`
			Mountpoint string `json:"Mountpoint"`
		}{}
	}
	if nets == nil {
		nets = []struct {
			Name   string `json:"Name"`
			Driver string `json:"Driver"`
			Scope  string `json:"Scope"`
		}{}
	}
	writeJSON(w, 200, map[string]any{"volumes": vols.Volumes, "networks": nets})
}

// container delete / inspect detail
// apiContainerDelete：接口：删除容器
func apiContainerDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	ctx := r.Context()
	ci, _, err := inspect(ctx, id)
	if err != nil {
		writeJSON(w, 502, map[string]any{"error": err.Error()})
		return
	}
	name := strings.TrimPrefix(ci.Name, "/")
	if name == selfName || name == "Tesea" {
		auditFail("container.delete", name, fmt.Errorf("拒绝删除受保护容器"))
		writeJSON(w, 400, map[string]any{"error": "拒绝删除 " + name})
		return
	}
	code, raw, err := dockerDo(ctx, "DELETE", "/containers/"+url.PathEscape(id)+"?force=1", nil)
	if err != nil || code >= 300 {
		auditFail("container.delete", name, fmt.Errorf("删除失败 %d %s", code, strings.TrimSpace(string(raw))))
		writeJSON(w, 502, map[string]any{"error": fmt.Sprintf("删除失败 %d %s", code, strings.TrimSpace(string(raw)))})
		return
	}
	auditOK("container.delete", name)
	clearPerfCaches()
	writeJSON(w, 200, map[string]any{"ok": true, "name": name})
}

// apiContainerInspect：接口：容器详情（密钥脱敏）
func apiContainerInspect(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	_, full, err := inspect(r.Context(), id)
	if err != nil {
		writeJSON(w, 502, map[string]any{"error": err.Error()})
		return
	}
	// Redact env values that look secret (P2-11): broad key match
	// plus any URL embedding user:password@ credentials.
	secretKey := func(k string) bool {
		ku := strings.ToUpper(k)
		for _, frag := range []string{"KEY", "TOKEN", "SECRET", "PASS", "AUTH",
			"CREDENTIAL", "PRIVATE", "DSN", "LICENSE", "CERT", "COOKIE", "SESSION"} {
			if strings.Contains(ku, frag) {
				return true
			}
		}
		return false
	}
	urlCredRe := regexp.MustCompile(`(://[^:/@\s]+:)[^@\s]+(@)`)
	if cfg, ok := full["Config"].(map[string]any); ok {
		if envs, ok := cfg["Env"].([]any); ok {
			for i, e := range envs {
				s, _ := e.(string)
				k, v, _ := strings.Cut(s, "=")
				if secretKey(k) {
					envs[i] = k + "=***"
				} else if urlCredRe.MatchString(v) {
					envs[i] = k + "=" + urlCredRe.ReplaceAllString(v, "${1}***${2}")
				}
			}
		}
		if labels, ok := cfg["Labels"].(map[string]any); ok {
			for k, v := range labels {
				if vs, ok := v.(string); ok && (secretKey(k) || urlCredRe.MatchString(vs)) {
					labels[k] = "***"
				}
			}
		}
	}
	raw, _ := json.MarshalIndent(full, "", "  ")
	writeJSON(w, 200, map[string]any{"json": string(raw)})
}
