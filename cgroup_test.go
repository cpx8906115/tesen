package main

// C 组测试：YAML 校验、审计日志、备份导入导出、公开地址、
// compose 保存权限。全部在临时目录跑，不碰真实数据。

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateComposeYAML(t *testing.T) {
	valid := []string{
		"services:\n  web:\n    image: nginx:latest\n    ports:\n      - \"8080:80\"\n    environment:\n      - TZ=Asia/Shanghai\n      - EMPTY=\n",
		"# comment\nname: demo\nservices:\n  app:\n    build: .\n    command: [\"sh\", \"-c\", \"echo hi\"]\n    labels:\n      com.example.team: core\n    healthcheck:\n      test: [\"CMD\", \"curl\", \"-f\", \"http://localhost\"]\nvolumes:\n  data:\n",
		"x-common: &common\n  restart: unless-stopped\nservices:\n  a:\n    <<: *common\n    image: redis:7\n    command: |\n      echo one\n        indented literal # not comment\n      echo two\n",
		"services:\n  db:\n    image: postgres:16\n    ports:\n    - \"5432:5432\"\n    environment:\n      POSTGRES_PASSWORD: 'p@ss:word'\n",
		"services:\n  a:\n    image: busybox\n    entrypoint: >\n      sh -c 'echo a:b'\n",
	}
	for i, v := range valid {
		if err := validateComposeYAML(v); err != nil {
			t.Fatalf("valid[%d] rejected: %v\n%s", i, err, v)
		}
	}
	invalid := map[string]string{
		"empty":          "",
		"no services":    "volumes:\n  data:\n",
		"empty services": "services:\nvolumes:\n  data:\n",
		"tab indent":     "services:\n\tweb:\n    image: nginx\n",
		"unclosed quote": "services:\n  web:\n    image: \"nginx\n",
		"unclosed flow":  "services:\n  web:\n    ports: [\"8080:80\"\n",
		"bad dedent":     "services:\n  web:\n     image: nginx\n   ports:\n      - \"80:80\"\n",
		"missing colon":  "services:\n  web\n    image: nginx\n",
		"dup top key":    "services:\n  a:\n    image: x\nservices:\n  b:\n    image: y\n",
		"top list":       "- just\n- a\n- list\n",
		"inline svc":     "services: web\n",
	}
	for name, v := range invalid {
		if err := validateComposeYAML(v); err == nil {
			t.Fatalf("invalid %q accepted:\n%s", name, v)
		}
	}
}

func TestAuditLogAppendRotateRead(t *testing.T) {
	old := dataDir
	dataDir = t.TempDir()
	defer func() { dataDir = old }()
	auditOK("container.start", "web")
	auditFail("container.stop", "db", errString("boom"))
	entries := readAudit(10)
	if len(entries) != 2 || entries[0].Action != "container.stop" || entries[0].Result != "fail" ||
		entries[1].Action != "container.start" || entries[1].Time == "" {
		t.Fatalf("entries=%+v", entries)
	}
	st, err := os.Stat(auditFile())
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("audit perm=%v err=%v", st.Mode().Perm(), err)
	}
	// 超上限轮转
	big := bytes.Repeat([]byte("x"), auditMaxBytes+10)
	if err := os.WriteFile(auditFile(), big, 0o600); err != nil {
		t.Fatal(err)
	}
	auditOK("settings.save", "")
	if _, err := os.Stat(auditFile() + ".1"); err != nil {
		t.Fatalf("rotated file missing: %v", err)
	}
	entries = readAudit(5)
	if len(entries) != 1 || entries[0].Action != "settings.save" {
		t.Fatalf("after rotate entries=%+v", entries)
	}
}

type errString string

func (e errString) Error() string { return string(e) }

func TestPublicHostValidateAndBase(t *testing.T) {
	for _, ok := range []string{"", "example.com", "example.com:8420", "https://example.com:8420", "192.0.2.1:8420", "[::1]:8420"} {
		if err := validatePublicHost(ok); err != nil {
			t.Fatalf("%q rejected: %v", ok, err)
		}
	}
	for _, bad := range []string{"example.com/path", "http://a b", "example.com:99999", "user@example.com", "ftp://example.com"} {
		if err := validatePublicHost(bad); err == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
	oldSet := settings
	defer func() { settings = oldSet }()
	t.Setenv("AGENT_UPDATE_BASE", "")
	settings.PublicHost = "example.com:8420"
	if got := publicBaseURL(nil); got != "http://example.com:8420" {
		t.Fatalf("base=%q", got)
	}
	settings.PublicHost = ""
	req := httptest.NewRequest("GET", "http://host.test:8420/", nil)
	if got := publicBaseURL(req); got != "http://host.test:8420" {
		t.Fatalf("host base=%q", got)
	}
	if got := publicBaseURL(nil); got != "" {
		t.Fatalf("empty base=%q", got)
	}
}

// setupBackupFixture：临时 data/stack + 一套完整状态
func setupBackupFixture(t *testing.T) (restore func()) {
	t.Helper()
	oldData, oldStack := dataDir, stackDir
	oldSettings, oldNodes, oldLocal := settings, nodes, localMeta
	authMu.Lock()
	oldAuth := auth
	authMu.Unlock()
	dataDir = t.TempDir()
	stackDir = t.TempDir()
	a := &authState{Username: "admin", Salt: randHex(16), Secret: randHex(32)}
	a.Hash = hashPw(a.Salt, "password123")
	authMu.Lock()
	auth = a
	authMu.Unlock()
	authSecret.Store(a.Secret)
	sessionEpoch.Store(0)
	if err := saveAuth(a); err != nil {
		t.Fatal(err)
	}
	settings = appSettings{Theme: "dark", AutoUpdateTime: "03:30", AlertCPUPct: 85, AlertMemPct: 90,
		CPULimitGuardPct: 26, PublicHost: "example.com:8420"}
	setMu.Lock()
	if err := saveSettingsLocked(); err != nil {
		t.Fatal(err)
	}
	setMu.Unlock()
	enc, err := tgEncrypt("node-token-123456")
	if err != nil {
		t.Fatal(err)
	}
	nodes = []node{{ID: "n1", Name: "remote1", Addr: "http://192.0.2.9:8420", TokenEnc: enc}}
	nodesMu.Lock()
	if err := saveNodesLocked(); err != nil {
		t.Fatal(err)
	}
	nodesMu.Unlock()
	localMeta = nodeMeta{Name: "本机节点"}
	localMetaMu.Lock()
	if err := saveLocalMetaLocked(); err != nil {
		t.Fatal(err)
	}
	localMetaMu.Unlock()
	proj := filepath.Join(stackDir, "web")
	if err := os.MkdirAll(proj, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(proj, "docker-compose.yml"),
		[]byte("services:\n  web:\n    image: nginx:latest\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return func() {
		dataDir, stackDir = oldData, oldStack
		settings, nodes, localMeta = oldSettings, oldNodes, oldLocal
		authMu.Lock()
		auth = oldAuth
		authMu.Unlock()
		if oldAuth != nil {
			authSecret.Store(oldAuth.Secret)
			sessionEpoch.Store(oldAuth.Epoch)
		}
	}
}

func exportZip(t *testing.T, includeAuth bool) []byte {
	t.Helper()
	url := "/api/backup"
	if includeAuth {
		url += "?include_auth=1"
	}
	rec := httptest.NewRecorder()
	apiBackup(rec, httptest.NewRequest("GET", url, nil))
	if rec.Code != 200 {
		t.Fatalf("export code=%d body=%s", rec.Code, rec.Body.String())
	}
	return rec.Body.Bytes()
}

func zipNames(t *testing.T, raw []byte) map[string]bool {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	for _, f := range zr.File {
		out[f.Name] = true
	}
	return out
}

func importReq(t *testing.T, raw []byte, confirm, restoreAuth bool) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, _ := mw.CreateFormFile("file", "tesen-backup.zip")
	_, _ = fw.Write(raw)
	if confirm {
		_ = mw.WriteField("confirm", "1")
	}
	if restoreAuth {
		_ = mw.WriteField("restore_auth", "1")
	}
	_ = mw.Close()
	req := httptest.NewRequest("POST", "/api/backup/import", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	rec := httptest.NewRecorder()
	apiBackupImport(rec, req)
	return rec
}

func TestBackupExportImportRoundtrip(t *testing.T) {
	defer setupBackupFixture(t)()

	// 默认导出不含 auth，含 settings/nodes/local/compose/manifest
	names := zipNames(t, exportZip(t, false))
	for _, want := range []string{"manifest.json", "settings.json", "nodes.json", "local-node.json", "web/docker-compose.yml"} {
		if !names[want] {
			t.Fatalf("export missing %s: %v", want, names)
		}
	}
	if names["auth.json"] {
		t.Fatal("default export must not contain auth.json")
	}
	full := exportZip(t, true)
	if !zipNames(t, full)["auth.json"] {
		t.Fatal("include_auth export missing auth.json")
	}

	// 篡改当前状态后导入（不恢复 auth）：settings/nodes/compose 回滚，auth 不动
	authMu.Lock()
	origHash := auth.Hash
	authMu.Unlock()
	settings.Theme = "light"
	nodes = nil
	_ = os.WriteFile(filepath.Join(stackDir, "web", "docker-compose.yml"),
		[]byte("services:\n  web:\n    image: changed:latest\n"), 0o644)
	rec := importReq(t, full, true, false)
	if rec.Code != 200 {
		t.Fatalf("import code=%d body=%s", rec.Code, rec.Body.String())
	}
	if settings.Theme != "dark" || len(nodes) != 1 || nodes[0].Name != "remote1" {
		t.Fatalf("restored settings=%+v nodes=%+v", settings, nodes)
	}
	raw, _ := os.ReadFile(filepath.Join(stackDir, "web", "docker-compose.yml"))
	if !strings.Contains(string(raw), "nginx:latest") {
		t.Fatalf("compose not restored: %s", raw)
	}
	if st, _ := os.Stat(filepath.Join(stackDir, "web", "docker-compose.yml")); st.Mode().Perm() != 0o600 {
		t.Fatalf("compose perm=%v want 0600", st.Mode().Perm())
	}
	authMu.Lock()
	if auth.Hash != origHash {
		t.Fatal("auth overwritten without restore_auth")
	}
	authMu.Unlock()

	// 恢复 auth：epoch 轮换、relogin 标记
	authMu.Lock()
	epochBefore := auth.Epoch
	authMu.Unlock()
	rec = importReq(t, full, true, true)
	if rec.Code != 200 {
		t.Fatalf("import auth code=%d body=%s", rec.Code, rec.Body.String())
	}
	var resp map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	if resp["auth_restored"] != true || resp["relogin"] != true {
		t.Fatalf("resp=%v", resp)
	}
	authMu.Lock()
	if auth.Epoch != epochBefore+1 {
		t.Fatalf("epoch=%d want %d", auth.Epoch, epochBefore+1)
	}
	authMu.Unlock()

	// 无 confirm 拒绝
	if rec := importReq(t, full, false, false); rec.Code != 400 {
		t.Fatalf("no-confirm code=%d", rec.Code)
	}
	// 非 zip 拒绝且不写盘
	if rec := importReq(t, []byte("not a zip"), true, false); rec.Code != 400 {
		t.Fatalf("bad zip code=%d", rec.Code)
	}
}

func TestBackupImportRejectsBadEntries(t *testing.T) {
	defer setupBackupFixture(t)()
	mk := func(entries map[string]string) []byte {
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		for n, c := range entries {
			fw, _ := zw.Create(n)
			_, _ = fw.Write([]byte(c))
		}
		_ = zw.Close()
		return buf.Bytes()
	}
	cases := map[string][]byte{
		"zip slip":      mk(map[string]string{"../evil.txt": "x", "settings.json": `{"theme":"dark","auto_update_time":"03:30"}`}),
		"unknown entry": mk(map[string]string{"etc/passwd": "x"}),
		"bad settings":  mk(map[string]string{"settings.json": `{bad json`}),
		"bad yaml":      mk(map[string]string{"web/docker-compose.yml": "services:\n\tweb:\n"}),
		"bad auth":      mk(map[string]string{"auth.json": `{"hash":"zz","salt":"s","secret":"0123456789abcdef"}`}),
		"empty":         mk(map[string]string{"manifest.json": `{"format":"tesen-backup","version":2}`}),
	}
	for name, raw := range cases {
		if rec := importReq(t, raw, true, false); rec.Code != 400 {
			t.Fatalf("%s: code=%d body=%s", name, rec.Code, rec.Body.String())
		}
	}
	// 节点令牌用别的 secret 加密 -> 整包拒绝
	other := &authState{Username: "x", Salt: randHex(16), Secret: randHex(32)}
	other.Hash = hashPw(other.Salt, "password123")
	authMu.Lock()
	keep := auth
	auth = other
	authMu.Unlock()
	enc, _ := tgEncrypt("foreign-token-123")
	authMu.Lock()
	auth = keep
	authMu.Unlock()
	nodesJSON, _ := json.Marshal([]node{{ID: "n9", Name: "foreign", Addr: "http://192.0.2.1:8420", TokenEnc: enc}})
	raw := mk(map[string]string{"nodes.json": string(nodesJSON)})
	if rec := importReq(t, raw, true, false); rec.Code != 400 {
		t.Fatalf("foreign token code=%d body=%s", rec.Code, rec.Body.String())
	}
	if len(nodes) != 1 || nodes[0].ID != "n1" {
		t.Fatalf("nodes changed by rejected import: %+v", nodes)
	}
}

func TestComposeSaveValidatesAndPerm0600(t *testing.T) {
	defer setupBackupFixture(t)()
	target := filepath.Join(stackDir, "web", "docker-compose.yml")
	before, _ := os.ReadFile(target)
	post := func(content string) *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]string{"content": content})
		req := httptest.NewRequest("POST", "/api/compose/web", bytes.NewReader(body))
		req.SetPathValue("name", "web")
		rec := httptest.NewRecorder()
		apiComposeFile(rec, req)
		return rec
	}
	// 非法 YAML：400 且文件不变
	if rec := post("services:\n\tweb:\n    image: x\n"); rec.Code != 400 {
		t.Fatalf("invalid yaml code=%d body=%s", rec.Code, rec.Body.String())
	}
	after, _ := os.ReadFile(target)
	if !bytes.Equal(before, after) {
		t.Fatal("file changed on rejected save")
	}
	// 合法：200、0600、有 .bak-* 备份
	if rec := post("services:\n  web:\n    image: nginx:1.27\n"); rec.Code != 200 {
		t.Fatalf("valid save code=%d body=%s", rec.Code, rec.Body.String())
	}
	st, _ := os.Stat(target)
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("perm=%v want 0600", st.Mode().Perm())
	}
	baks, _ := filepath.Glob(target + ".bak-*")
	if len(baks) == 0 {
		t.Fatal("no timestamped backup")
	}
	// 审计已记 compose.save
	found := false
	for _, e := range readAudit(20) {
		if e.Action == "compose.save" && e.Target == "web" && e.Result == "ok" {
			found = true
		}
	}
	if !found {
		t.Fatal("compose.save audit missing")
	}
	_ = http.MethodPost
}
