package main

// Dockter-parity additions: navigation cards, compose projects,
// file manager (confined to stack dir), volumes/networks, system
// overview, settings (auto-update schedule, notify webhook,
// custom links), config backup export.

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"
)

var stackDir = env("STACK_DIR", "/stack")

// ---------- settings ----------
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
	LastAutoRun  string  `json:"last_auto_run,omitempty"`
	AlertEnabled bool    `json:"alert_enabled"`
	AlertCPUPct  float64 `json:"alert_cpu_pct"`
	AlertMemPct  float64 `json:"alert_mem_pct"`
}

var (
	setMu    sync.Mutex
	settings = appSettings{Theme: "auto", AutoUpdateTime: "03:30", AlertCPUPct: 90, AlertMemPct: 90}
)

func settingsFile() string { return filepath.Join(dataDir, "settings.json") }

func loadSettings() {
	raw, err := os.ReadFile(settingsFile())
	if err == nil {
		_ = json.Unmarshal(raw, &settings)
	}
}

func saveSettingsLocked() error {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return err
	}
	raw, _ := json.MarshalIndent(settings, "", "  ")
	return os.WriteFile(settingsFile(), raw, 0o600)
}

var hhmmRe = regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9]$`)

// validHTTPURL: custom links / webhooks are http(s) only (P1-1/P2-9).
func validHTTPURL(u string) bool {
	parsed, err := url.Parse(strings.TrimSpace(u))
	return err == nil && (parsed.Scheme == "http" || parsed.Scheme == "https") && parsed.Host != ""
}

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
	if s.AlertMemPct < 0 || s.AlertMemPct > 100 {
		return fmt.Errorf("内存告警阈值应在 0-100（0=该项不告警）")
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
		if n != "" && !seen[n] {
			seen[n] = true
			names = append(names, n)
		}
	}
	s.AutoUpdateNames = names
	return nil
}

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
		prev := settings
		settings = s
		if err := saveSettingsLocked(); err != nil {
			settings = prev
			writeJSON(w, 500, map[string]any{"error": "设置落盘失败: " + err.Error()})
			return
		}
		writeJSON(w, 200, settings)
		return
	}
	setMu.Lock()
	defer setMu.Unlock()
	writeJSON(w, 200, settings)
}

// apiSettingsTheme updates only the theme (topbar toggle must not
// overwrite unsaved settings-form values, P2-9).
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
func notify(text string) { notifyKind(text, false) }

// alertNotify: resource/health alerts. The webhook fires whenever
// one is configured — update_notify does not gate alerts (P2-9).
func alertNotify(text string) { notifyKind(text, true) }

func notifyKind(text string, isAlert bool) {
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
// Default off; host-side update scripts are untouched.
var (
	autoMu          sync.Mutex
	autoLastAttempt time.Time
	autoRunning     bool
)

// autoUpdateLoop: daily at the configured time; a missed minute
// still runs within a 4h catch-up window. LastAutoRun is written
// only after a fully successful run, so failures retry (15min
// backoff) instead of being marked done (P2-9).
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
		if autoRunning || time.Since(autoLastAttempt) < 15*time.Minute {
			autoMu.Unlock()
			continue
		}
		autoRunning = true
		autoLastAttempt = now
		autoMu.Unlock()
		go func() {
			defer func() {
				autoMu.Lock()
				autoRunning = false
				autoMu.Unlock()
			}()
			if runAutoUpdate(s) {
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

// runAutoUpdate returns true only when every target succeeded
// (or needed no update).
func runAutoUpdate(s appSettings) bool {
	ctx := context.Background()
	var list []containerListItem
	if err := dockerJSON(ctx, "GET", "/containers/json?all=1", nil, &list); err != nil {
		notify("Tesen 自动更新失败：容器列表读取失败，将重试")
		return false
	}
	want := map[string]bool{}
	for _, n := range s.AutoUpdateNames {
		want[n] = true
	}
	var done, failed []string
	for _, c := range list {
		name := containerName(c)
		if !want[name] || name == selfName {
			continue
		}
		before := c.ImageID
		if err := pullImage(ctx, c.Image); err != nil {
			failed = append(failed, name+"（拉取失败）")
			continue
		}
		var img struct {
			ID string `json:"Id"`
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
	if s.CleanAfterUpdate && len(done) > 0 {
		filters := url.QueryEscape(`{"dangling":{"true":true}}`)
		_, _, _ = dockerDo(ctx, "POST", "/images/prune?filters="+filters, nil)
	}
	if len(done) > 0 {
		notify("Tesen 自动更新完成: " + strings.Join(done, ", "))
	}
	if len(failed) > 0 {
		notify("Tesen 自动更新部分失败（将重试）: " + strings.Join(failed, ", "))
		return false
	}
	return true
}

type fakeRW struct {
	header http.Header
	code   int
	body   bytes.Buffer
}

func (f *fakeRW) Header() http.Header         { return f.header }
func (f *fakeRW) Write(b []byte) (int, error) { return f.body.Write(b) }
func (f *fakeRW) WriteHeader(code int)        { f.code = code }

// ---------- system overview / traffic ----------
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
	out := map[string]any{
		"ncpu": info.NCPU, "mem_total": info.MemTotal,
		"containers": info.Containers, "running": info.ContainersRunning,
		"images": info.Images, "docker_version": info.ServerVersion,
		"os": info.OperatingSystem, "version": version,
	}
	if raw, err := os.ReadFile("/proc/loadavg"); err == nil {
		if f := strings.Fields(string(raw)); len(f) >= 3 {
			out["loadavg"] = strings.Join(f[:3], " ")
		}
	}
	if raw, err := os.ReadFile("/proc/meminfo"); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			if strings.HasPrefix(line, "MemAvailable:") {
				f := strings.Fields(line)
				if len(f) >= 2 {
					kb, _ := strconv.ParseInt(f[1], 10, 64)
					out["mem_available"] = kb * 1024
				}
			}
		}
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
	out["local_meta"] = localMetaSnapshot().out()
	writeJSON(w, 200, out)
}

// ---------- compose projects ----------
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
func forbiddenStackRel(rel string) bool {
	parts := strings.Split(filepath.ToSlash(rel), "/")
	return len(parts) >= 2 && parts[0] == "tesen" && parts[1] == "data"
}

// safeStackPath confines rel to the stack dir, resolving symlinks
// on the deepest existing ancestor (new files check their parent),
// and refuses Tesen's own data subtree (P1-3).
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

type composeCont struct {
	ID, Name, State, Project string
}

// projectContainers matches by compose label, falling back to the
// normalized project name and container-name prefix when the
// directory name differs from the label (P3).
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
	if err := os.WriteFile(f, []byte(body.Content), 0o644); err != nil {
		writeJSON(w, 502, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "note": "已保存（原文件已备份）；生效需重建对应容器"})
}

// project action: start/stop/restart all containers of project.
// Empty done / partial failures are reported, never fake-ok (P2-7).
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
		writeJSON(w, 502, map[string]any{"error": "全部失败", "done": done, "failed": failed})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": len(failed) == 0, "done": done, "failed": failed})
}

// ---------- file manager (stack dir only) ----------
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

func isBinary(raw []byte) bool {
	n := min(len(raw), 8192)
	return bytes.IndexByte(raw[:n], 0) >= 0 || !utf8.Valid(raw)
}

// countItems counts entries under p (bounded) for delete confirms.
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
		perm := os.FileMode(0o644)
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
		if err := os.WriteFile(p, []byte(body.Content), perm); err != nil {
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
		writeJSON(w, 400, map[string]any{"error": "拒绝删除 " + name})
		return
	}
	code, raw, err := dockerDo(ctx, "DELETE", "/containers/"+url.PathEscape(id)+"?force=1", nil)
	if err != nil || code >= 300 {
		writeJSON(w, 502, map[string]any{"error": fmt.Sprintf("删除失败 %d %s", code, strings.TrimSpace(string(raw)))})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "name": name})
}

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

// ---------- backup export ----------
func apiBackup(w http.ResponseWriter, r *http.Request) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	// The export can contain secrets (webhook, compose env) — say
	// so inside the archive as well as in the UI confirm (P2-11).
	if fw, err := zw.Create("_警告-含敏感信息.txt"); err == nil {
		_, _ = fw.Write([]byte("本备份含 settings.json 与各 compose 文件，可能包含 webhook 地址、" +
			"环境变量密码等敏感信息。请妥善保管，不要外传。\n"))
	}
	if raw, err := os.ReadFile(settingsFile()); err == nil {
		fw, _ := zw.Create("settings.json")
		_, _ = fw.Write(raw)
	}
	entries, _ := os.ReadDir(stackDir)
	for _, e := range entries {
		if fi, err := e.Info(); err != nil || !fi.IsDir() {
			continue
		}
		if _, err := safeStackPath(e.Name()); err != nil {
			continue
		}
		if f := composeFiles(filepath.Join(stackDir, e.Name())); f != "" {
			if raw, err := os.ReadFile(f); err == nil {
				fw, _ := zw.Create(e.Name() + "/" + filepath.Base(f))
				_, _ = fw.Write(raw)
			}
		}
	}
	_ = zw.Close()
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", "attachment; filename=tesen-backup-"+time.Now().Format("20060102")+".zip")
	_, _ = io.Copy(w, &buf)
}
