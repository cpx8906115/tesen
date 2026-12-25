package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// B1：观察期内超阈值不发常规告警，期满回落发一条汇总
func TestEpisodeGraceSummaryRecovered(t *testing.T) {
	episodes = map[string]*alertEpisode{}
	start := time.Now().Add(-10 * time.Minute)
	r := episodeObserve("fbz", start, time.Now(), 99, 50, 27, 85, 90, true, false)
	if !r.InGrace || !r.SuppressCPU || len(r.Msgs) != 0 {
		t.Fatalf("grace should suppress: %+v", r)
	}
	// 期满已回落 -> 一条汇总，含峰值
	r = episodeObserve("fbz", start, start.Add(31*time.Minute), 10, 40, 12, 85, 90, false, false)
	if len(r.Msgs) != 1 || !strings.Contains(r.Msgs[0], "观察汇总") ||
		!strings.Contains(r.Msgs[0], "99.0%") || !strings.Contains(r.Msgs[0], "已回落") {
		t.Fatalf("summary msg: %+v", r.Msgs)
	}
	// 汇总只发一次
	r = episodeObserve("fbz", start, start.Add(32*time.Minute), 10, 40, 12, 85, 90, false, false)
	if len(r.Msgs) != 0 {
		t.Fatalf("summary repeated: %+v", r.Msgs)
	}
}

// B1：期满仍超 -> 汇总即告警；随后回落发恢复通知
func TestEpisodeGraceStillOverThenRecovery(t *testing.T) {
	episodes = map[string]*alertEpisode{}
	start := time.Now().Add(-5 * time.Minute)
	episodeObserve("fbz", start, time.Now(), 99, 50, 27, 85, 90, true, false)
	r := episodeObserve("fbz", start, start.Add(31*time.Minute), 95, 50, 26, 85, 90, true, false)
	if len(r.Msgs) != 1 || !strings.Contains(r.Msgs[0], "仍超阈值") || !r.SuppressCPU {
		t.Fatalf("still-over summary: %+v", r)
	}
	r = episodeObserve("fbz", start, start.Add(40*time.Minute), 20, 40, 10, 85, 90, false, false)
	if len(r.Msgs) != 1 || !strings.Contains(r.Msgs[0], "告警恢复") {
		t.Fatalf("recovery msg: %+v", r.Msgs)
	}
}

// B1：无观察期（久运行）常规告警后回落发恢复；上下文含峰值/整机
func TestEpisodeNormalAlertRecovery(t *testing.T) {
	episodes = map[string]*alertEpisode{}
	start := time.Now().Add(-3 * time.Hour)
	r := episodeObserve("qB", start, time.Now(), 95, 50, 20, 85, 90, true, false)
	if r.SuppressCPU || len(r.Msgs) != 0 {
		t.Fatalf("normal alert path: %+v", r)
	}
	ctx := alertContextText(r, 20)
	if !strings.Contains(ctx, "已运行 3 小时") || !strings.Contains(ctx, "峰值") || !strings.Contains(ctx, "整机 CPU 20.0%") {
		t.Fatalf("context: %s", ctx)
	}
	r = episodeObserve("qB", start, time.Now().Add(time.Minute), 10, 40, 9, 85, 90, false, false)
	if len(r.Msgs) != 1 || !strings.Contains(r.Msgs[0], "恢复") {
		t.Fatalf("recovery: %+v", r.Msgs)
	}
}

// B1：开关拆分默认值与校验同步
func TestAlertSwitchSplit(t *testing.T) {
	old := appSettings{AlertEnabled: true}
	if !hostAlertOn(old) || !containerAlertOn(old) {
		t.Fatal("old settings should follow master switch")
	}
	off := false
	s := appSettings{AlertEnabled: true, HostAlertEnabled: &off}
	if hostAlertOn(s) || !containerAlertOn(s) {
		t.Fatal("host off, container follows master")
	}
	s2 := appSettings{HostAlertEnabled: &off, ContainerAlertEnabled: &off}
	if err := validateSettings(&s2); err != nil || s2.AlertEnabled {
		t.Fatalf("validate sync: err=%v enabled=%v", err, s2.AlertEnabled)
	}
	bad := 101.0
	s3 := appSettings{AlertDiskPct: &bad}
	if err := validateSettings(&s3); err == nil {
		t.Fatal("disk pct 101 should fail")
	}
	if alertDiskPctOf(appSettings{}) != 90 {
		t.Fatal("disk default 90")
	}
}

// B1：Docker 健康状态机（无渠道时不发送但状态正确）
func TestDockerHealthNoteState(t *testing.T) {
	dockerFails, dockerAlerted = 0, false
	dockerHealthNote(fmt.Errorf("boom"))
	if dockerAlerted {
		t.Fatal("1 fail should not alert")
	}
	dockerHealthNote(fmt.Errorf("boom"))
	if !dockerAlerted {
		t.Fatal("2 fails should alert")
	}
	dockerHealthNote(nil)
	if dockerAlerted || dockerFails != 0 {
		t.Fatal("recovery should reset")
	}
}

// B10：会话过期（新令牌有效、过期失效、旧格式失效）
func TestSessionExpiry(t *testing.T) {
	authSecret.Store("test-secret")
	sessionEpoch.Store(3)
	mk := func(v string) *http.Request {
		r := httptest.NewRequest("GET", "/", nil)
		r.AddCookie(&http.Cookie{Name: "td_session", Value: v})
		return r
	}
	if _, ok := sessionExpiry(mk(sessionToken())); !ok {
		t.Fatal("fresh token should be valid")
	}
	if _, ok := sessionExpiry(mk(sessionTokenAt(time.Now().Add(-time.Hour)))); ok {
		t.Fatal("expired token should be invalid")
	}
	// 旧版无过期令牌
	if _, ok := sessionExpiry(mk(strings.Repeat("ab", 32))); ok {
		t.Fatal("legacy token should be invalid")
	}
	// 篡改过期时间
	tok := sessionToken()
	parts := strings.Split(tok, ".")
	parts[1] = fmt.Sprint(time.Now().Add(24 * time.Hour).Unix())
	if _, ok := sessionExpiry(mk(strings.Join(parts, "."))); ok {
		t.Fatal("tampered exp should be invalid")
	}
}

// B10：CSRF 头 + 安全响应头
func TestSecureHandlerCSRF(t *testing.T) {
	h := secureHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	// POST 无自定义头 -> 403
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/api/settings", nil))
	if rec.Code != 403 {
		t.Fatalf("no csrf header: %d", rec.Code)
	}
	// 带头 -> 200 且安全头齐全
	rec = httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/api/settings", nil)
	req.Header.Set("X-Tesen-Request", "1")
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("with csrf header: %d", rec.Code)
	}
	for _, k := range []string{"X-Content-Type-Options", "X-Frame-Options", "Content-Security-Policy", "Referrer-Policy"} {
		if rec.Header().Get(k) == "" {
			t.Fatalf("missing header %s", k)
		}
	}
	// 跨站 Origin 即使带头也拒
	rec = httptest.NewRecorder()
	req = httptest.NewRequest("POST", "/api/settings", nil)
	req.Header.Set("X-Tesen-Request", "1")
	req.Header.Set("Origin", "http://evil.example")
	h.ServeHTTP(rec, req)
	if rec.Code != 403 {
		t.Fatalf("cross origin: %d", rec.Code)
	}
	// GET 不受 CSRF 限制；Agent Bearer 接口不受影响
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/api/containers", nil))
	if rec.Code != 200 {
		t.Fatalf("GET: %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/agent/files/upload", nil))
	if rec.Code != 200 {
		t.Fatalf("agent POST: %d", rec.Code)
	}
}

// B9：index 预压缩 + ETag 304
func TestServeIndexGzipETag(t *testing.T) {
	if len(indexGzip) >= len(indexHTML) {
		t.Fatalf("gzip %d should be < html %d", len(indexGzip), len(indexHTML))
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	serveIndex(rec, req)
	if rec.Header().Get("Content-Encoding") != "gzip" {
		t.Fatal("expected gzip encoding")
	}
	zr, err := gzip.NewReader(bytes.NewReader(rec.Body.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(zr)
	if string(raw) != indexHTML {
		t.Fatal("gunzipped != indexHTML")
	}
	rec = httptest.NewRecorder()
	req = httptest.NewRequest("GET", "/", nil)
	req.Header.Set("If-None-Match", indexETag)
	serveIndex(rec, req)
	if rec.Code != 304 || rec.Body.Len() != 0 {
		t.Fatalf("etag 304: code=%d body=%d", rec.Code, rec.Body.Len())
	}
}

// B9：更新检查缓存命中不发网络请求
func TestDigestAndGHCRCache(t *testing.T) {
	e := &digestEntry{done: make(chan struct{}), digest: "sha256:abc", at: time.Now()}
	close(e.done)
	digestMu.Lock()
	digestCache["example/app:latest"] = e
	digestMu.Unlock()
	d, err := remoteDigest(context.Background(), "example/app:latest")
	if err != nil || d != "sha256:abc" {
		t.Fatalf("digest cache: %s %v", d, err)
	}
	ghcrMu.Lock()
	ghcrVer, ghcrErr, ghcrAt = "9.9.9", nil, time.Now()
	ghcrMu.Unlock()
	v, err := ghcrLatestVersion(context.Background())
	if err != nil || v != "9.9.9" {
		t.Fatalf("ghcr cache: %s %v", v, err)
	}
	ghcrMu.Lock()
	ghcrVer, ghcrAt = "", time.Time{}
	ghcrMu.Unlock()
}

// B9：日志倒读尾段正确
func TestReadJSONLogTailBackward(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "x-json.log")
	var b strings.Builder
	for i := 0; i < 10000; i++ {
		fmt.Fprintf(&b, "{\"log\":\"line-%d\\n\",\"stream\":\"stdout\",\"time\":\"2026-12-25T00:00:00Z\"}\n", i)
	}
	if err := os.WriteFile(path, []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	out := readJSONLogTail(path, 5)
	if len(out) != 5 || !strings.Contains(out[0].Text, "line-9995") || !strings.Contains(out[4].Text, "line-9999") {
		t.Fatalf("tail: %+v", out)
	}
	out = readJSONLogTail(path, 20000)
	if len(out) != 10000 {
		t.Fatalf("all: %d", len(out))
	}
}

// B10：远程文件符号链接绕过被拒；删链接不伤目标；失效链接可删
func TestNodeFileSymlinkBypass(t *testing.T) {
	dir := t.TempDir()
	if err := os.Symlink("/proc", filepath.Join(dir, "evil")); err != nil {
		t.Skip("symlink not allowed")
	}
	if _, _, err := cleanAndResolveNodePath(filepath.Join(dir, "evil", "self", "environ")); err == nil {
		t.Fatal("symlink to /proc should be rejected")
	}
	if _, _, err := cleanAndResolveNodePath(filepath.Join(dir, "evil")); err == nil {
		t.Fatal("symlink to /proc itself should be rejected for access")
	}
	// 正常链接可访问
	real := filepath.Join(dir, "real")
	_ = os.Mkdir(real, 0o755)
	_ = os.WriteFile(filepath.Join(real, "a.txt"), []byte("hi"), 0o644)
	_ = os.Symlink(real, filepath.Join(dir, "link"))
	if _, resolved, err := cleanAndResolveNodePath(filepath.Join(dir, "link", "a.txt")); err != nil || !strings.HasSuffix(resolved, "a.txt") {
		t.Fatalf("normal symlink: %s %v", resolved, err)
	}
	// 删链接不伤目标
	body := strings.NewReader(fmt.Sprintf(`{"path":%q}`, filepath.Join(dir, "link")))
	rec := httptest.NewRecorder()
	agentFilesDelete(rec, httptest.NewRequest("POST", "/agent/files/delete", body))
	if rec.Code != 200 {
		t.Fatalf("delete link: %d %s", rec.Code, rec.Body.String())
	}
	if _, err := os.Stat(filepath.Join(real, "a.txt")); err != nil {
		t.Fatal("target should survive link deletion")
	}
	// 失效链接可删
	_ = os.Symlink(filepath.Join(dir, "nope"), filepath.Join(dir, "dangling"))
	body = strings.NewReader(fmt.Sprintf(`{"path":%q}`, filepath.Join(dir, "dangling")))
	rec = httptest.NewRecorder()
	agentFilesDelete(rec, httptest.NewRequest("POST", "/agent/files/delete", body))
	if rec.Code != 200 {
		t.Fatalf("delete dangling: %d %s", rec.Code, rec.Body.String())
	}
}

// B10：流式上传落盘且无临时文件泄漏；同名拒绝也不泄漏
func TestAgentUploadNoTempLeak(t *testing.T) {
	dir := t.TempDir()
	upload := func() *httptest.ResponseRecorder {
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		fw, _ := mw.CreateFormFile("file", "hello.txt")
		_, _ = fw.Write([]byte("hello tesen"))
		_ = mw.Close()
		req := httptest.NewRequest("POST", "/agent/files/upload?path="+dir, &buf)
		req.Header.Set("Content-Type", mw.FormDataContentType())
		rec := httptest.NewRecorder()
		agentFilesUpload(rec, req)
		return rec
	}
	rec := upload()
	if rec.Code != 200 {
		t.Fatalf("upload: %d %s", rec.Code, rec.Body.String())
	}
	raw, err := os.ReadFile(filepath.Join(dir, "hello.txt"))
	if err != nil || string(raw) != "hello tesen" {
		t.Fatalf("uploaded content: %s %v", raw, err)
	}
	rec = upload() // 同名 -> 409
	if rec.Code != 409 {
		t.Fatalf("exists: %d", rec.Code)
	}
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".tesen-upload-") {
			t.Fatalf("temp leak: %s", e.Name())
		}
	}
	// 经符号链接上传到 /proc 被拒
	_ = os.Symlink("/proc", filepath.Join(dir, "evil"))
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, _ := mw.CreateFormFile("file", "x.txt")
	_, _ = fw.Write([]byte("x"))
	_ = mw.Close()
	req := httptest.NewRequest("POST", "/agent/files/upload?path="+filepath.Join(dir, "evil"), &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	rec = httptest.NewRecorder()
	agentFilesUpload(rec, req)
	if rec.Code != 403 {
		t.Fatalf("upload via /proc symlink: %d %s", rec.Code, rec.Body.String())
	}
}

// B1：测试告警无渠道时明确报错
func TestAlertTestNoChannel(t *testing.T) {
	tgMu.Lock()
	oldTok, oldChat := tgToken, tgCfg.ChatID
	tgToken, tgCfg.ChatID = "", 0
	tgMu.Unlock()
	setMu.Lock()
	oldHook := settings.NotifyWebhook
	settings.NotifyWebhook = ""
	setMu.Unlock()
	defer func() {
		tgMu.Lock()
		tgToken, tgCfg.ChatID = oldTok, oldChat
		tgMu.Unlock()
		setMu.Lock()
		settings.NotifyWebhook = oldHook
		setMu.Unlock()
	}()
	rec := httptest.NewRecorder()
	apiAlertTest(rec, httptest.NewRequest("POST", "/api/alerts/test", nil))
	if rec.Code != 400 {
		t.Fatalf("no channel: %d %s", rec.Code, rec.Body.String())
	}
}
