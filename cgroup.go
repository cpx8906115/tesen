package main

// C 组（0.7.47）：操作审计日志、Compose YAML 校验、
// 备份导入/导出 v2、公开访问地址（替代硬编码域名）。

import (
	"archive/zip"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ---------- 操作审计日志 ----------
// append-only JSON lines 于 dataDir/audit.log（0600），
// 超过上限轮转为 audit.log.1（只保留一份旧档）。
// 只记动作/目标/结果，绝不记令牌、密码、webhook 等密钥。

const auditMaxBytes = 1 << 20 // 1 MiB

var auditMu sync.Mutex

type auditEntry struct {
	Time   string `json:"time"`
	Action string `json:"action"`
	Target string `json:"target,omitempty"`
	Result string `json:"result"` // ok | fail
	Detail string `json:"detail,omitempty"`
}

func auditFile() string { return filepath.Join(dataDir, "audit.log") }

func auditSanitize(s string) string {
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' {
			return ' '
		}
		return r
	}, s)
	if len(s) > 300 {
		s = s[:300]
	}
	return strings.TrimSpace(s)
}

// audit：追加一条操作审计（失败不影响主操作，仅静默丢弃）
func audit(action, target, result, detail string) {
	e := auditEntry{
		Time:   time.Now().Format("2006-01-02 15:04:05"),
		Action: auditSanitize(action),
		Target: auditSanitize(target),
		Result: result,
		Detail: auditSanitize(detail),
	}
	raw, err := json.Marshal(e)
	if err != nil {
		return
	}
	auditMu.Lock()
	defer auditMu.Unlock()
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return
	}
	if st, err := os.Stat(auditFile()); err == nil && st.Size() > auditMaxBytes {
		_ = os.Rename(auditFile(), auditFile()+".1")
	}
	f, err := os.OpenFile(auditFile(), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_ = f.Chmod(0o600) // 旧文件权限过宽时收紧
	_, _ = f.Write(append(raw, '\n'))
}

// auditOK / auditFail：便捷封装
func auditOK(action, target string) { audit(action, target, "ok", "") }
func auditFail(action, target string, err error) {
	d := ""
	if err != nil {
		d = err.Error()
	}
	audit(action, target, "fail", d)
}

// readAudit：最近 limit 条（新→旧），含轮转档补齐
func readAudit(limit int) []auditEntry {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	var lines []string
	for _, p := range []string{auditFile() + ".1", auditFile()} {
		raw, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		// 只看尾部，避免大文件全读（轮转已限 1MiB，仍保守）
		if len(raw) > 512<<10 {
			raw = raw[len(raw)-(512<<10):]
			if i := bytes.IndexByte(raw, '\n'); i >= 0 {
				raw = raw[i+1:]
			}
		}
		for _, ln := range strings.Split(strings.TrimRight(string(raw), "\n"), "\n") {
			if strings.TrimSpace(ln) != "" {
				lines = append(lines, ln)
			}
		}
	}
	out := []auditEntry{}
	for i := len(lines) - 1; i >= 0 && len(out) < limit; i-- {
		var e auditEntry
		if json.Unmarshal([]byte(lines[i]), &e) == nil && e.Action != "" {
			out = append(out, e)
		}
	}
	return out
}

// apiAudit：接口：操作审计（最近条目）
func apiAudit(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	writeJSON(w, 200, map[string]any{"entries": readAudit(limit)})
}

// ---------- 公开访问地址 ----------
// settings.public_host：安装命令与 Agent 更新回连用的对外地址
// （host[:port] 或 http(s)://host[:port]）。留空则用请求 Host；
// 后台自动更新无请求上下文，留空时跳过推送（不误报失败）。

var publicHostRe = regexp.MustCompile(`^(https?://)?(\[[0-9a-fA-F:]+\]|[A-Za-z0-9]([A-Za-z0-9.\-]*[A-Za-z0-9])?)(:([0-9]{1,5}))?$`)

func validatePublicHost(s string) error {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	m := publicHostRe.FindStringSubmatch(s)
	if m == nil {
		return fmt.Errorf("公开地址格式应为 域名[:端口] 或 http(s)://域名[:端口]（不带路径）")
	}
	if m[5] != "" {
		p, _ := strconv.Atoi(m[5])
		if p < 1 || p > 65535 {
			return fmt.Errorf("公开地址端口应在 1-65535")
		}
	}
	return nil
}

// publicHostSetting：当前设置的公开地址（原始值）
func publicHostSetting() string {
	setMu.Lock()
	defer setMu.Unlock()
	return strings.TrimSpace(settings.PublicHost)
}

// withScheme：host[:port] 补 http://，已有 scheme 原样
func withScheme(host string) string {
	host = strings.TrimRight(strings.TrimSpace(host), "/")
	if host == "" {
		return ""
	}
	if strings.Contains(host, "://") {
		return host
	}
	return "http://" + host
}

// publicBaseURL：对外基地址。优先级：AGENT_UPDATE_BASE 环境变量
// > settings.public_host > 请求 Host。无请求且未设置返回 ""。
func publicBaseURL(r *http.Request) string {
	if v := strings.TrimRight(os.Getenv("AGENT_UPDATE_BASE"), "/"); v != "" {
		return v
	}
	if h := publicHostSetting(); h != "" {
		return withScheme(h)
	}
	if r != nil && r.Host != "" {
		return "http://" + r.Host
	}
	return ""
}

// ---------- Compose YAML 校验 ----------
// 无第三方依赖的结构校验：抓常见语法错误（Tab 缩进、引号/流式
// 括号未闭合、缩进跳级回退到不存在的层级、顶层非映射、缺
// services 或 services 下无服务、顶层键重复）。不是完整 YAML
// 解析器：锚点/别名/块标量/流式映射等合法写法放行。

var (
	yamlKeyRe       = regexp.MustCompile(`^("(?:[^"\\]|\\.)*"|'(?:[^']|'')*'|<<|[^\s:#][^:#]*?)\s*:(?:\s+(.*))?$`)
	yamlBlockScalar = regexp.MustCompile(`[|>][+-]?[0-9]*\s*(#.*)?$`)
	yamlAnchorOnly  = regexp.MustCompile(`^(&\S+|!\S+)(\s+(&\S+|!\S+))*$`)
)

// stripYAMLComment：去掉行尾注释（引号内的 # 不算）
func stripYAMLComment(s string) string {
	inS, inD := false, false
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\'':
			if !inD {
				if inS && i+1 < len(s) && s[i+1] == '\'' {
					i++
				} else {
					inS = !inS
				}
			}
		case '"':
			if !inS && (i == 0 || s[i-1] != '\\') {
				inD = !inD
			}
		case '#':
			if !inS && !inD && (i == 0 || s[i-1] == ' ' || s[i-1] == '\t') {
				return strings.TrimRight(s[:i], " \t")
			}
		}
	}
	return s
}

// yamlQuoteClosed：值以引号开头时引号是否在本行闭合
func yamlQuoteClosed(v string) bool {
	if v == "" {
		return true
	}
	if v[0] == '\'' {
		for i := 1; i < len(v); i++ {
			if v[i] == '\'' {
				if i+1 < len(v) && v[i+1] == '\'' {
					i++
					continue
				}
				return true
			}
		}
		return false
	}
	if v[0] == '"' {
		for i := 1; i < len(v); i++ {
			if v[i] == '\\' {
				i++
				continue
			}
			if v[i] == '"' {
				return true
			}
		}
		return false
	}
	return true
}

// flowDelta：流式集合括号净增减（引号外）
func flowDelta(s string) int {
	inS, inD, d := false, false, 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\'':
			if !inD {
				inS = !inS
			}
		case '"':
			if !inS && (i == 0 || s[i-1] != '\\') {
				inD = !inD
			}
		case '[', '{':
			if !inS && !inD {
				d++
			}
		case ']', '}':
			if !inS && !inD {
				d--
			}
		}
	}
	return d
}

// validateComposeYAML：校验 compose 内容，错误带行号
func validateComposeYAML(content string) error {
	if strings.ContainsRune(content, '\x00') {
		return fmt.Errorf("内容含非法字符（NUL）")
	}
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	topKeys := map[string]int{}
	seenServices, serviceChild := false, false
	inServices := false
	levels := map[int]bool{0: true}
	prevIndent, prevLine := 0, 0
	prevParent := false  // 上一行是空值映射键（可跟子级/同级列表）
	prevScalar := false  // 上一行带标量值（可跟续行）
	prevListMap := false // 上一行是 "- key: ..."（可跟对齐续行）
	flowDepth := 0
	blockIndent := -1 // >=0：块标量父级缩进，内容行跳过结构检查
	anyContent := false

	for idx, rawLine := range lines {
		ln := idx + 1
		if strings.TrimSpace(rawLine) == "" {
			continue
		}
		indent := 0
		for indent < len(rawLine) && rawLine[indent] == ' ' {
			indent++
		}
		if indent < len(rawLine) && rawLine[indent] == '\t' && blockIndent < 0 {
			return fmt.Errorf("第 %d 行：缩进不能用 Tab，请用空格", ln)
		}
		if blockIndent >= 0 {
			if indent > blockIndent {
				continue // 块标量内容，原样放行
			}
			blockIndent = -1
		}
		line := strings.TrimRight(stripYAMLComment(rawLine[indent:]), " \t")
		if line == "" {
			continue
		}
		if flowDepth > 0 {
			flowDepth += flowDelta(line)
			if flowDepth < 0 {
				return fmt.Errorf("第 %d 行：流式括号 ]/} 多余", ln)
			}
			prevIndent, prevLine = indent, ln
			prevParent, prevScalar, prevListMap = false, true, false
			continue
		}
		if indent == 0 && (line == "---" || line == "...") {
			continue
		}
		anyContent = true

		// 缩进层级校验
		switch {
		case indent > prevIndent:
			if !prevParent && !prevListMap && !prevScalar {
				return fmt.Errorf("第 %d 行：缩进跳级（上一行第 %d 行不是父级键）", ln, prevLine)
			}
			if prevScalar && !prevParent && !prevListMap {
				// 标量续行：只允许纯文本，不允许冒充映射键抢层级
				if yamlKeyRe.MatchString(line) && !strings.HasPrefix(line, "- ") {
					return fmt.Errorf("第 %d 行：缩进不一致（标量值下不能直接跟映射键）", ln)
				}
				prevIndent, prevLine = indent, ln
				continue
			}
			levels[indent] = true
		case indent < prevIndent:
			if !levels[indent] {
				return fmt.Errorf("第 %d 行：缩进 %d 与上文层级对不齐", ln, indent)
			}
			for lv := range levels {
				if lv > indent {
					delete(levels, lv)
				}
			}
		}

		isList := line == "-" || strings.HasPrefix(line, "- ")
		rest := line
		if isList {
			rest = strings.TrimSpace(strings.TrimPrefix(line, "-"))
			if indent == 0 {
				return fmt.Errorf("第 %d 行：顶层必须是映射（services: 等），不能是列表", ln)
			}
			// 列表项与父键同缩进合法（ports:\n- "80:80"）
			if rest == "" {
				prevParent, prevScalar, prevListMap = true, false, false
				prevIndent, prevLine = indent, ln
				continue
			}
			if !yamlQuoteClosed(rest) {
				return fmt.Errorf("第 %d 行：引号未闭合", ln)
			}
			if strings.HasPrefix(rest, "[") || strings.HasPrefix(rest, "{") {
				flowDepth += flowDelta(rest)
				if flowDepth < 0 {
					return fmt.Errorf("第 %d 行：流式括号 ]/} 多余", ln)
				}
			}
			if yamlBlockScalar.MatchString(rest) {
				blockIndent = indent
			}
			prevListMap = yamlKeyRe.MatchString(rest)
			prevParent = prevListMap && strings.HasSuffix(rest, ":")
			prevScalar = !prevParent
			prevIndent, prevLine = indent, ln
			continue
		}

		m := yamlKeyRe.FindStringSubmatch(line)
		if m == nil {
			if indent == 0 {
				return fmt.Errorf("第 %d 行：顶层应为 key: value 形式", ln)
			}
			return fmt.Errorf("第 %d 行：不是 key: value 或列表项（缺冒号？）", ln)
		}
		key := strings.Trim(m[1], `"'`)
		val := strings.TrimSpace(m[2])
		if indent == 0 {
			if prev, dup := topKeys[key]; dup {
				return fmt.Errorf("第 %d 行：顶层键 %q 与第 %d 行重复", ln, key, prev)
			}
			topKeys[key] = ln
			inServices = key == "services"
			if inServices {
				seenServices = true
				if val != "" && val != "{}" {
					return fmt.Errorf("第 %d 行：services 下应逐行列服务，不能写内联值", ln)
				}
			}
		} else if inServices && indent > 0 {
			// services 的直接子级即服务名（更深层级也计入已见子级，
			// 但首个子级必然是服务名本身）
			serviceChild = true
		}
		if val != "" && !yamlQuoteClosed(val) {
			return fmt.Errorf("第 %d 行：引号未闭合", ln)
		}
		if strings.HasPrefix(val, "[") || strings.HasPrefix(val, "{") {
			flowDepth += flowDelta(val)
			if flowDepth < 0 {
				return fmt.Errorf("第 %d 行：流式括号 ]/} 多余", ln)
			}
		}
		if yamlBlockScalar.MatchString(val) {
			blockIndent = indent
		}
		// 纯锚点/标签值（x: &a 后跟子映射）同样是父级
		prevParent = val == "" || yamlAnchorOnly.MatchString(val)
		prevScalar = !prevParent
		prevListMap = false
		prevIndent, prevLine = indent, ln
	}
	if flowDepth > 0 {
		return fmt.Errorf("流式括号 [/ { 未闭合（共差 %d 个）", flowDepth)
	}
	if !anyContent {
		return fmt.Errorf("内容为空")
	}
	if !seenServices {
		return fmt.Errorf("缺少顶层 services:（compose 文件必须定义服务）")
	}
	if !serviceChild {
		return fmt.Errorf("services: 下没有任何服务")
	}
	return nil
}

// ---------- 备份导出/导入 v2 ----------
// 导出 zip：manifest.json + settings.json + nodes.json +
// local-node.json + 各项目 compose；auth.json 仅显式
// include_auth=1 时包含（含密码哈希与会话密钥，最高敏感）。
// 导入：先全量校验（条目白名单/防 zip-slip/JSON 合法/YAML
// 合法/节点令牌可解密），任一不过整包拒绝、不写任何文件；
// 校验过后逐项原子写（旧文件留 .bak）。auth 仅当备份含
// auth 且请求 restore_auth=1 才覆盖，并轮换 epoch 使旧
// 会话失效（导入后需重新登录）。

type backupManifest struct {
	Format     string   `json:"format"`
	Version    int      `json:"version"`
	AppVersion string   `json:"app_version"`
	CreatedAt  string   `json:"created_at"`
	Includes   []string `json:"includes"`
}

var composeFileNames = map[string]bool{
	"docker-compose.yml": true, "docker-compose.yaml": true,
	"compose.yml": true, "compose.yaml": true,
}

// apiBackup：接口：导出备份 zip（?include_auth=1 才含 auth）
func apiBackup(w http.ResponseWriter, r *http.Request) {
	includeAuth := r.URL.Query().Get("include_auth") == "1"
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	includes := []string{}
	add := func(name string, raw []byte) {
		if fw, err := zw.Create(name); err == nil {
			_, _ = fw.Write(raw)
			includes = append(includes, name)
		}
	}
	if fw, err := zw.Create("_警告-含敏感信息.txt"); err == nil {
		_, _ = fw.Write([]byte("本备份含 settings.json、nodes.json（节点令牌密文）与各 compose 文件，" +
			"可能包含 webhook 地址、环境变量密码等敏感信息" +
			map[bool]string{true: "，且含 auth.json（管理员密码哈希与会话密钥）", false: ""}[includeAuth] +
			"。请妥善保管，不要外传。\n"))
	}
	if raw, err := os.ReadFile(settingsFile()); err == nil {
		add("settings.json", raw)
	}
	if raw, err := os.ReadFile(nodesFile()); err == nil {
		add("nodes.json", raw)
	}
	if raw, err := os.ReadFile(localMetaFile()); err == nil {
		add("local-node.json", raw)
	}
	if includeAuth {
		if raw, err := os.ReadFile(authFile()); err == nil {
			add("auth.json", raw)
		}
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
				add(e.Name()+"/"+filepath.Base(f), raw)
			}
		}
	}
	man, _ := json.MarshalIndent(backupManifest{
		Format: "tesen-backup", Version: 2, AppVersion: version,
		CreatedAt: time.Now().Format("2006-01-02 15:04:05"), Includes: includes,
	}, "", "  ")
	if fw, err := zw.Create("manifest.json"); err == nil {
		_, _ = fw.Write(man)
	}
	_ = zw.Close()
	auditOK("backup.export", map[bool]string{true: "含auth", false: "不含auth"}[includeAuth])
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", "attachment; filename=tesen-backup-"+time.Now().Format("20060102")+".zip")
	_, _ = io.Copy(w, &buf)
}

type backupData struct {
	Settings  *appSettings
	Nodes     *[]node
	LocalMeta *nodeMeta
	Auth      *authState
	Compose   map[string]backupCompose // project -> file
}

type backupCompose struct {
	File    string
	Content []byte
}

// parseBackupZip：全量校验备份包（不写盘）。旧版备份（无
// manifest、仅 settings+compose）同样接受。
func parseBackupZip(raw []byte) (*backupData, error) {
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return nil, fmt.Errorf("不是有效的 zip 备份包: %v", err)
	}
	if len(zr.File) > 500 {
		return nil, fmt.Errorf("备份包条目过多（%d > 500）", len(zr.File))
	}
	bd := &backupData{Compose: map[string]backupCompose{}}
	seen := map[string]bool{}
	var total uint64
	for _, f := range zr.File {
		name := f.Name
		if name == "" || strings.HasPrefix(name, "/") || strings.Contains(name, "\\") {
			return nil, fmt.Errorf("备份包含非法路径 %q", name)
		}
		clean := filepath.ToSlash(filepath.Clean(name))
		if clean != name || clean == ".." || strings.HasPrefix(clean, "../") {
			return nil, fmt.Errorf("备份包含非法路径 %q", name)
		}
		if f.FileInfo().IsDir() {
			continue
		}
		if f.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("备份包含符号链接 %q，拒绝", name)
		}
		if seen[name] {
			return nil, fmt.Errorf("备份包含重复条目 %q", name)
		}
		seen[name] = true
		if f.UncompressedSize64 > 8<<20 {
			return nil, fmt.Errorf("条目 %q 过大（>8MiB）", name)
		}
		total += f.UncompressedSize64
		if total > 64<<20 {
			return nil, fmt.Errorf("备份包解压后过大（>64MiB）")
		}
		rc, err := f.Open()
		if err != nil {
			return nil, fmt.Errorf("读取条目 %q 失败: %v", name, err)
		}
		content, err := io.ReadAll(io.LimitReader(rc, (8<<20)+1))
		rc.Close()
		if err != nil || len(content) > 8<<20 {
			return nil, fmt.Errorf("读取条目 %q 失败或过大", name)
		}
		switch {
		case name == "manifest.json":
			var man backupManifest
			if json.Unmarshal(content, &man) != nil || man.Format != "tesen-backup" || man.Version < 1 || man.Version > 2 {
				return nil, fmt.Errorf("manifest.json 无效（不是 Tesen 备份或版本不支持）")
			}
		case strings.HasPrefix(name, "_") && strings.HasSuffix(name, ".txt"):
			// 警告说明文件，忽略
		case name == "settings.json":
			var s appSettings
			if err := json.Unmarshal(content, &s); err != nil {
				return nil, fmt.Errorf("settings.json 不是合法 JSON: %v", err)
			}
			if err := validateSettings(&s); err != nil {
				return nil, fmt.Errorf("settings.json 校验失败: %v", err)
			}
			bd.Settings = &s
		case name == "nodes.json":
			var ns []node
			if err := json.Unmarshal(content, &ns); err != nil {
				return nil, fmt.Errorf("nodes.json 不是合法 JSON: %v", err)
			}
			ids := map[string]bool{}
			for i := range ns {
				n := &ns[i]
				n.Name = strings.TrimSpace(n.Name)
				n.Addr = strings.TrimRight(strings.TrimSpace(n.Addr), "/")
				if n.ID == "" || ids[n.ID] {
					return nil, fmt.Errorf("nodes.json 节点 ID 为空或重复")
				}
				ids[n.ID] = true
				if n.Name == "" || (!strings.HasPrefix(n.Addr, "http://") && !strings.HasPrefix(n.Addr, "https://")) {
					return nil, fmt.Errorf("nodes.json 节点 %q 名称/地址不合法", n.Name)
				}
				if n.TokenEnc == "" {
					return nil, fmt.Errorf("nodes.json 节点 %q 缺令牌密文", n.Name)
				}
				if err := validateNodeMeta(&n.nodeMeta); err != nil {
					return nil, fmt.Errorf("nodes.json 节点 %q: %v", n.Name, err)
				}
			}
			bd.Nodes = &ns
		case name == "local-node.json":
			var m nodeMeta
			if err := json.Unmarshal(content, &m); err != nil {
				return nil, fmt.Errorf("local-node.json 不是合法 JSON: %v", err)
			}
			if err := validateNodeMeta(&m); err != nil {
				return nil, fmt.Errorf("local-node.json 校验失败: %v", err)
			}
			bd.LocalMeta = &m
		case name == "auth.json":
			var a authState
			if err := json.Unmarshal(content, &a); err != nil {
				return nil, fmt.Errorf("auth.json 不是合法 JSON: %v", err)
			}
			if a.Hash == "" || a.Salt == "" || len(a.Secret) < 16 {
				return nil, fmt.Errorf("auth.json 缺 hash/salt/secret，拒绝恢复")
			}
			if hb, err := hex.DecodeString(a.Hash); err != nil || len(hb) != 32 {
				return nil, fmt.Errorf("auth.json 密码哈希格式不合法，拒绝恢复")
			}
			bd.Auth = &a
		default:
			parts := strings.Split(name, "/")
			if len(parts) != 2 || !validProjectName(parts[0]) || !composeFileNames[parts[1]] {
				return nil, fmt.Errorf("备份包含未知条目 %q，拒绝导入（只接受 Tesen 导出的备份）", name)
			}
			if _, dup := bd.Compose[parts[0]]; dup {
				return nil, fmt.Errorf("项目 %q 有多个 compose 条目", parts[0])
			}
			if len(content) > 4<<20 {
				return nil, fmt.Errorf("compose %q 过大（>4MiB）", name)
			}
			if err := validateComposeYAML(string(content)); err != nil {
				return nil, fmt.Errorf("compose %q YAML 校验失败: %v", name, err)
			}
			bd.Compose[parts[0]] = backupCompose{File: parts[1], Content: content}
		}
	}
	if bd.Settings == nil && bd.Nodes == nil && bd.LocalMeta == nil && bd.Auth == nil && len(bd.Compose) == 0 {
		return nil, fmt.Errorf("备份包里没有可恢复的内容")
	}
	return bd, nil
}

// tokenDecryptable：节点令牌密文能否用给定 auth secret 解开
// （密钥派生与 tgKey 一致，含历史标签）
func tokenDecryptable(enc, secret string) bool {
	if secret == "" {
		return false
	}
	k := sha256.Sum256([]byte("tesea-docker-tg\x00" + secret))
	block, err := aes.NewCipher(k[:])
	if err != nil {
		return false
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return false
	}
	raw, err := base64.StdEncoding.DecodeString(enc)
	if err != nil || len(raw) < gcm.NonceSize() {
		return false
	}
	_, err = gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], nil)
	return err == nil
}

// applyBackup：校验后落盘（调用方已做令牌可解密预检）。
// 返回已恢复项列表。auth 仅 restoreAuth 且备份含 auth 时覆盖。
func applyBackup(bd *backupData, restoreAuth bool) ([]string, error) {
	restored := []string{}
	// compose 先行（目录预检已在 parse 后由调用方完成路径校验）
	projects := make([]string, 0, len(bd.Compose))
	for p := range bd.Compose {
		projects = append(projects, p)
	}
	sort.Strings(projects)
	for _, proj := range projects {
		bc := bd.Compose[proj]
		dir, err := safeStackPath(proj)
		if err != nil {
			return restored, fmt.Errorf("项目 %s 路径不合法: %v", proj, err)
		}
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return restored, err
		}
		target := filepath.Join(dir, bc.File)
		if _, err := safeStackPath(proj + "/" + bc.File); err != nil {
			return restored, fmt.Errorf("项目 %s 路径不合法: %v", proj, err)
		}
		if _, err := os.Stat(target); err == nil {
			if err := writeBackup(target); err != nil {
				return restored, fmt.Errorf("备份现有 %s 失败，未覆盖: %v", proj, err)
			}
		}
		if err := writeFileSync(target, bc.Content, 0o600); err != nil {
			return restored, fmt.Errorf("写入 %s 失败: %v", proj, err)
		}
		restored = append(restored, "compose:"+proj)
	}
	if bd.Settings != nil {
		setMu.Lock()
		prev := settings
		s := *bd.Settings
		// 运行时状态不随备份回滚
		s.LastAutoRun = prev.LastAutoRun
		s.AutoAttemptDay = prev.AutoAttemptDay
		s.AutoAttempts = prev.AutoAttempts
		s.AutoLastAttemptUnix = prev.AutoLastAttemptUnix
		s.SelfLastAttemptUnix = prev.SelfLastAttemptUnix
		settings = s
		if err := saveSettingsLocked(); err != nil {
			settings = prev
			setMu.Unlock()
			return restored, fmt.Errorf("settings 落盘失败: %v", err)
		}
		setMu.Unlock()
		restored = append(restored, "settings")
	}
	if bd.Nodes != nil {
		nodesMu.Lock()
		prev := nodes
		nodes = *bd.Nodes
		if err := saveNodesLocked(); err != nil {
			nodes = prev
			nodesMu.Unlock()
			return restored, fmt.Errorf("nodes 落盘失败: %v", err)
		}
		nodesMu.Unlock()
		restored = append(restored, "nodes")
	}
	if bd.LocalMeta != nil {
		localMetaMu.Lock()
		prev := localMeta
		localMeta = *bd.LocalMeta
		if err := saveLocalMetaLocked(); err != nil {
			localMeta = prev
			localMetaMu.Unlock()
			return restored, fmt.Errorf("local-node 落盘失败: %v", err)
		}
		localMetaMu.Unlock()
		restored = append(restored, "local-node")
	}
	if restoreAuth && bd.Auth != nil {
		authMu.Lock()
		a := *bd.Auth
		a.Epoch++ // 旧会话全部失效，导入后重新登录
		if err := saveAuth(&a); err != nil {
			authMu.Unlock()
			return restored, fmt.Errorf("auth 落盘失败: %v", err)
		}
		auth = &a
		authCorrupt = false
		sessionEpoch.Store(a.Epoch)
		authSecret.Store(a.Secret)
		authMu.Unlock()
		restored = append(restored, "auth")
	}
	return restored, nil
}

// apiBackupImport：接口：导入备份（multipart file + confirm=1
// + 可选 restore_auth=1）。需管理员登录（路由 requireAuth）。
func apiBackupImport(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 32<<20)
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		auditFail("backup.import", "", fmt.Errorf("表单解析失败"))
		writeJSON(w, 400, map[string]any{"error": "上传解析失败（文件上限 32MiB）: " + err.Error()})
		return
	}
	if r.FormValue("confirm") != "1" {
		writeJSON(w, 400, map[string]any{"error": "未确认导入（confirm=1）"})
		return
	}
	restoreAuth := r.FormValue("restore_auth") == "1"
	f, _, err := r.FormFile("file")
	if err != nil {
		writeJSON(w, 400, map[string]any{"error": "未收到备份文件"})
		return
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, (32<<20)+1))
	if err != nil || len(raw) > 32<<20 {
		writeJSON(w, 400, map[string]any{"error": "备份文件读取失败或过大"})
		return
	}
	bd, err := parseBackupZip(raw)
	if err != nil {
		auditFail("backup.import", "", err)
		writeJSON(w, 400, map[string]any{"error": err.Error()})
		return
	}
	if restoreAuth && bd.Auth == nil {
		writeJSON(w, 400, map[string]any{"error": "勾选了恢复管理员账号，但备份里没有 auth.json（导出时需勾选含 auth）"})
		return
	}
	// 节点令牌可解密预检：恢复后用的 secret 必须能解开全部令牌，
	// 否则整包拒绝，避免导入一堆用不了的节点。
	if bd.Nodes != nil {
		secret := ""
		if restoreAuth && bd.Auth != nil {
			secret = bd.Auth.Secret
		} else {
			authMu.Lock()
			if auth != nil {
				secret = auth.Secret
			}
			authMu.Unlock()
		}
		for _, n := range *bd.Nodes {
			if !tokenDecryptable(n.TokenEnc, secret) {
				err := fmt.Errorf("节点 %q 的令牌无法用%s解密（备份来自另一实例的管理员密钥），整包未导入；如备份含 auth 可勾选「同时恢复管理员账号」再试", n.Name,
					map[bool]string{true: "备份中的 auth", false: "当前管理员密钥"}[restoreAuth && bd.Auth != nil])
				auditFail("backup.import", "", err)
				writeJSON(w, 400, map[string]any{"error": err.Error()})
				return
			}
		}
	}
	// compose 路径预检（写前全过，避免半导入）
	for proj, bc := range bd.Compose {
		if _, err := safeStackPath(proj + "/" + bc.File); err != nil {
			auditFail("backup.import", "", err)
			writeJSON(w, 400, map[string]any{"error": "项目 " + proj + " 路径不合法: " + err.Error()})
			return
		}
	}
	restored, err := applyBackup(bd, restoreAuth)
	if err != nil {
		auditFail("backup.import", strings.Join(restored, ","), err)
		writeJSON(w, 500, map[string]any{"error": "导入中途失败（已恢复: " + strings.Join(restored, ", ") + "；旧文件留有 .bak）: " + err.Error(), "restored": restored})
		return
	}
	auditOK("backup.import", strings.Join(restored, ","))
	writeJSON(w, 200, map[string]any{"ok": true, "restored": restored,
		"auth_restored": restoreAuth && bd.Auth != nil,
		"relogin":       restoreAuth && bd.Auth != nil})
}
