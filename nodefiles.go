// 本文件：远程节点文件管理。Agent 侧 /agent/files* 接口（令牌鉴权）：
// 浏览/下载/上传/删除/新建目录；主节点 /api/nodes/{id}/files* 代理转发
// （管理员登录鉴权，流式传输不落盘）。路径安全：必须绝对路径并 Clean，
// 伪文件系统（/proc /sys /dev）禁止访问，系统关键目录禁止删除/覆盖，
// 上传文件名禁止路径分隔符，单文件上限 512MB。
package main

import (
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ---------- 路径安全 ----------

// fileBlockedRoots：禁止访问的伪文件系统
var fileBlockedRoots = []string{"/proc", "/sys", "/dev"}

// fileProtectedRoots：禁止删除/覆盖的系统关键路径（其子文件可删，目录本身不可）
var fileProtectedRoots = []string{"/", "/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64",
	"/boot", "/var", "/root", "/home", "/opt", "/srv", "/mnt", "/media", "/tmp"}

// cleanNodePath：校验并规范化绝对路径；空路径默认 /root（存在时）否则 /
func cleanNodePath(p string) (string, error) {
	p = strings.TrimSpace(p)
	if p == "" {
		if st, err := os.Stat("/root"); err == nil && st.IsDir() {
			return "/root", nil
		}
		return "/", nil
	}
	if !filepath.IsAbs(p) {
		return "", errText("路径必须是绝对路径")
	}
	clean := filepath.Clean(p)
	for _, root := range fileBlockedRoots {
		if clean == root || strings.HasPrefix(clean, root+"/") {
			return "", errText("该系统目录不允许访问：" + root)
		}
	}
	return clean, nil
}

type errText string

func (e errText) Error() string { return string(e) }

// isProtectedPath：是否系统关键目录本身（含符号链接解析后）
func isProtectedPath(p string) bool {
	for _, root := range fileProtectedRoots {
		if p == root {
			return true
		}
	}
	if real, err := filepath.EvalSymlinks(p); err == nil {
		for _, root := range fileProtectedRoots {
			if real == root {
				return true
			}
		}
	}
	return false
}

// resolveNodePath 解析符号链接（最深已存在祖先 + 剩余段）后复检
// 禁止根目录。B10：原来只做词法校验，/tmp/x -> /proc 的链接可绕过
// /proc /sys /dev 禁访，指向 /etc 的目录链接可绕过关键目录保护。
// 失效符号链接祖先直接拒绝，不猜目标。
func resolveNodePath(clean string) (string, error) {
	ancestor := clean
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
		if fi, lerr := os.Lstat(ancestor); lerr == nil && fi.Mode()&os.ModeSymlink != 0 {
			return "", errText("路径含失效符号链接，拒绝访问：" + clean)
		}
		resolved = ancestor
	}
	full := resolved
	if rest != "" {
		full = filepath.Join(resolved, rest)
	}
	for _, root := range fileBlockedRoots {
		if full == root || strings.HasPrefix(full, root+"/") {
			return "", errText("该系统目录不允许访问：" + root)
		}
	}
	return full, nil
}

// cleanAndResolveNodePath：词法校验 + 符号链接解析复检，返回真实路径
func cleanAndResolveNodePath(p string) (string, string, error) {
	clean, err := cleanNodePath(p)
	if err != nil {
		return "", "", err
	}
	resolved, err := resolveNodePath(clean)
	if err != nil {
		return "", "", err
	}
	return clean, resolved, nil
}

// isProtectedResolved：真实路径是否系统关键目录本身
func isProtectedResolved(resolved string) bool {
	for _, root := range fileProtectedRoots {
		if resolved == root {
			return true
		}
	}
	return false
}

// ---------- Agent 侧接口 ----------

type nodeFileEntry struct {
	Name    string `json:"name"`
	Path    string `json:"path"`
	IsDir   bool   `json:"is_dir"`
	Size    int64  `json:"size"`
	ModTime int64  `json:"mod_time"`
	Mode    string `json:"mode"`
	Link    bool   `json:"link,omitempty"`
}

// agentFilesList：GET /agent/files?path= 目录列表（目录在前，按名排序，上限 2000）
func agentFilesList(w http.ResponseWriter, r *http.Request) {
	dir, _, err := cleanAndResolveNodePath(r.URL.Query().Get("path"))
	if err != nil {
		writeJSON(w, 400, map[string]any{"error": err.Error()})
		return
	}
	st, err := os.Stat(dir)
	if err != nil {
		writeJSON(w, 404, map[string]any{"error": "路径不存在或无权限：" + dir})
		return
	}
	if !st.IsDir() {
		writeJSON(w, 400, map[string]any{"error": "不是目录：" + dir})
		return
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		writeJSON(w, 403, map[string]any{"error": "读取目录失败：" + err.Error()})
		return
	}
	out := make([]nodeFileEntry, 0, len(ents))
	for _, e := range ents {
		full := filepath.Join(dir, e.Name())
		fe := nodeFileEntry{Name: e.Name(), Path: full}
		if info, err := e.Info(); err == nil {
			fe.Size = info.Size()
			fe.ModTime = info.ModTime().Unix()
			fe.Mode = fmt.Sprintf("%04o", info.Mode().Perm())
			fe.Link = info.Mode()&os.ModeSymlink != 0
		}
		// 符号链接指向目录时按目录展示（点击进入，目标仍受路径校验）
		if e.IsDir() {
			fe.IsDir = true
		} else if fe.Link {
			if tgt, err := os.Stat(full); err == nil && tgt.IsDir() {
				fe.IsDir = true
			}
		}
		out = append(out, fe)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].IsDir != out[j].IsDir {
			return out[i].IsDir
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	truncated := false
	if len(out) > 2000 {
		out, truncated = out[:2000], true
	}
	parent := filepath.Dir(dir)
	writeJSON(w, 200, map[string]any{"path": dir, "parent": parent,
		"entries": out, "truncated": truncated, "version": version})
}

// agentFilesDownload：GET /agent/files/download?path= 下载普通文件
func agentFilesDownload(w http.ResponseWriter, r *http.Request) {
	p, resolved, err := cleanAndResolveNodePath(r.URL.Query().Get("path"))
	if err != nil {
		writeJSON(w, 403, map[string]any{"error": err.Error()})
		return
	}
	f, err := os.Open(resolved)
	if err != nil {
		writeJSON(w, 404, map[string]any{"error": "文件不存在或无权限：" + p})
		return
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		writeJSON(w, 400, map[string]any{"error": "只能下载普通文件"})
		return
	}
	name := filepath.Base(p)
	ct := mime.TypeByExtension(filepath.Ext(name))
	if ct == "" {
		ct = "application/octet-stream"
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Content-Length", strconv.FormatInt(st.Size(), 10))
	w.Header().Set("Content-Disposition",
		"attachment; filename*=UTF-8''"+url.PathEscape(name))
	http.ServeContent(w, r, name, st.ModTime(), f)
}

const maxNodeUpload = 512 << 20 // 512MB

// agentFilesUpload：POST /agent/files/upload?path=目录（multipart file 字段）
// 同名已存在时拒绝覆盖（overwrite=1 才覆盖，系统关键路径永不覆盖）。
// B10：流式 MultipartReader 直写目标临时文件——原来 ParseMultipartForm
// 把大文件先落系统临时目录且从不 RemoveAll（临时文件泄漏），再拷贝
// 一份到目标目录；现一份落盘、失败即删、残留超 1 小时自动清扫。
// 目标目录先解析符号链接，指向关键/禁访目录的链接不能绕过保护。
func agentFilesUpload(w http.ResponseWriter, r *http.Request) {
	dir, resolvedDir, err := cleanAndResolveNodePath(r.URL.Query().Get("path"))
	if err != nil {
		writeJSON(w, 403, map[string]any{"error": err.Error()})
		return
	}
	if st, err := os.Stat(resolvedDir); err != nil || !st.IsDir() {
		writeJSON(w, 400, map[string]any{"error": "目标目录不存在：" + dir})
		return
	}
	sweepStaleUploadTemps(resolvedDir)
	r.Body = http.MaxBytesReader(w, r.Body, maxNodeUpload+(1<<20))
	mr, err := r.MultipartReader()
	if err != nil {
		writeJSON(w, 400, map[string]any{"error": "上传解析失败（单文件上限 512MB）：请用 multipart 上传"})
		return
	}
	for {
		part, err := mr.NextPart()
		if err != nil {
			writeJSON(w, 400, map[string]any{"error": "缺少上传文件"})
			return
		}
		if part.FormName() != "file" {
			_ = part.Close()
			continue
		}
		name := filepath.Base(strings.TrimSpace(part.FileName()))
		if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\\") {
			writeJSON(w, 400, map[string]any{"error": "文件名不合法"})
			return
		}
		dst := filepath.Join(resolvedDir, name)
		if isProtectedResolved(dst) {
			writeJSON(w, 403, map[string]any{"error": "系统关键路径不允许覆盖：" + dst})
			return
		}
		// 已存在的符号链接目标复检：指向关键/禁访路径不许覆盖
		if lst, lerr := os.Lstat(dst); lerr == nil {
			if lst.Mode()&os.ModeSymlink != 0 {
				if tgt, rerr := resolveNodePath(dst); rerr != nil || isProtectedResolved(tgt) {
					writeJSON(w, 403, map[string]any{"error": "目标是符号链接且指向受保护路径，拒绝覆盖：" + name})
					return
				}
			}
			if r.URL.Query().Get("overwrite") != "1" {
				writeJSON(w, 409, map[string]any{"error": "同名文件已存在：" + name, "code": "exists"})
				return
			}
		}
		tmp, err := os.CreateTemp(resolvedDir, ".tesen-upload-*")
		if err != nil {
			writeJSON(w, 500, map[string]any{"error": "创建临时文件失败：" + err.Error()})
			return
		}
		tmpName := tmp.Name()
		committed := false
		defer func() {
			if !committed {
				_ = os.Remove(tmpName)
			}
		}()
		n, err := io.Copy(tmp, io.LimitReader(part, maxNodeUpload+1))
		if err == nil && n > maxNodeUpload {
			err = errText("文件超过 512MB 上限")
		}
		if cerr := tmp.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			writeJSON(w, 400, map[string]any{"error": "上传失败：" + err.Error()})
			return
		}
		_ = os.Chmod(tmpName, 0o644)
		if err := os.Rename(tmpName, dst); err != nil {
			writeJSON(w, 500, map[string]any{"error": "落盘失败：" + err.Error()})
			return
		}
		committed = true
		writeJSON(w, 200, map[string]any{"ok": true, "path": filepath.Join(dir, name), "size": n})
		return
	}
}

// agentFilesDelete：POST /agent/files/delete {path} 删除文件/目录（递归）
// 系统关键目录本身拒绝删除；符号链接只删链接本身（目标不受影响，
// 失效链接也可删），非链接路径按真实路径复检关键目录（B10）。
func agentFilesDelete(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Path string `json:"path"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	p, err := cleanNodePath(body.Path)
	if err != nil {
		writeJSON(w, 400, map[string]any{"error": err.Error()})
		return
	}
	st, err := os.Lstat(p)
	if err != nil {
		writeJSON(w, 404, map[string]any{"error": "路径不存在：" + p})
		return
	}
	if st.Mode()&os.ModeSymlink != 0 {
		if err := os.Remove(p); err != nil {
			writeJSON(w, 500, map[string]any{"error": "删除失败：" + err.Error()})
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "path": p})
		return
	}
	resolved, err := resolveNodePath(p)
	if err != nil {
		writeJSON(w, 403, map[string]any{"error": err.Error()})
		return
	}
	if isProtectedResolved(resolved) {
		writeJSON(w, 403, map[string]any{"error": "系统关键目录不允许删除：" + p})
		return
	}
	if st.IsDir() {
		err = os.RemoveAll(resolved)
	} else {
		err = os.Remove(resolved)
	}
	if err != nil {
		writeJSON(w, 500, map[string]any{"error": "删除失败：" + err.Error()})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "path": p})
}

// agentFilesMkdir：POST /agent/files/mkdir {path} 新建目录
func agentFilesMkdir(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Path string `json:"path"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	p, resolved, err := cleanAndResolveNodePath(body.Path)
	if err != nil {
		writeJSON(w, 403, map[string]any{"error": err.Error()})
		return
	}
	if _, err := os.Stat(p); err == nil {
		writeJSON(w, 409, map[string]any{"error": "已存在：" + p})
		return
	}
	if err := os.MkdirAll(resolved, 0o755); err != nil {
		writeJSON(w, 500, map[string]any{"error": "新建目录失败：" + err.Error()})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "path": p})
}

// registerAgentFileRoutes：Agent 模式注册文件接口
func registerAgentFileRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /agent/files", requireAgentToken(agentFilesList))
	mux.HandleFunc("GET /agent/files/download", requireAgentToken(agentFilesDownload))
	mux.HandleFunc("POST /agent/files/upload", requireAgentToken(agentFilesUpload))
	mux.HandleFunc("POST /agent/files/delete", requireAgentToken(agentFilesDelete))
	mux.HandleFunc("POST /agent/files/mkdir", requireAgentToken(agentFilesMkdir))
}

// ---------- 主节点代理 ----------

// nodeFileProxy：把 /api/nodes/{id}/files* 流式转发到远程 Agent。
// kind: list/download/upload/delete/mkdir。旧版 Agent 无此接口时
// 给出升级提示（重跑安装命令）。
func nodeFileProxy(kind string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		n, ok := findNode(r.PathValue("id"))
		if !ok {
			writeJSON(w, 404, map[string]any{"error": "节点不存在"})
			return
		}
		tok, err := tgDecrypt(n.TokenEnc)
		if err != nil {
			writeJSON(w, 500, map[string]any{"error": "节点令牌解密失败"})
			return
		}
		target := strings.TrimRight(n.Addr, "/") + "/agent/files"
		switch kind {
		case "download":
			target += "/download"
		case "upload":
			target += "/upload"
		case "delete":
			target += "/delete"
		case "mkdir":
			target += "/mkdir"
		}
		if r.URL.RawQuery != "" {
			target += "?" + r.URL.RawQuery
		}
		var body io.Reader
		if r.Method == "POST" {
			body = r.Body
		}
		req, err := http.NewRequestWithContext(r.Context(), r.Method, target, body)
		if err != nil {
			writeJSON(w, 500, map[string]any{"error": err.Error()})
			return
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		if ct := r.Header.Get("Content-Type"); ct != "" {
			req.Header.Set("Content-Type", ct)
		}
		if r.ContentLength > 0 {
			req.ContentLength = r.ContentLength
		}
		client := &http.Client{Timeout: 10 * time.Minute}
		resp, err := client.Do(req)
		if err != nil {
			writeJSON(w, 502, map[string]any{"error": "远程节点不可达：" + err.Error()})
			return
		}
		defer resp.Body.Close()
		if resp.StatusCode == 404 && kind != "list" {
			// 旧版 Agent 没有文件接口（mux 404），或文件不存在；
			// 下载/删除的文件不存在由 Agent 返回 JSON error，靠 Content-Type 区分
			if !strings.Contains(resp.Header.Get("Content-Type"), "application/json") {
				writeJSON(w, 502, map[string]any{"error": "该节点 Agent 版本过旧，不支持文件管理。请在目标机重跑添加节点页的安装命令升级 Agent 后重试"})
				return
			}
		}
		if resp.StatusCode == 404 && kind == "list" &&
			!strings.Contains(resp.Header.Get("Content-Type"), "application/json") {
			writeJSON(w, 502, map[string]any{"error": "该节点 Agent 版本过旧，不支持文件管理。请在目标机重跑添加节点页的安装命令升级 Agent 后重试"})
			return
		}
		for _, h := range []string{"Content-Type", "Content-Length", "Content-Disposition"} {
			if v := resp.Header.Get(h); v != "" {
				w.Header().Set(h, v)
			}
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}
}
