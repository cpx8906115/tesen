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
	"sync"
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

// runAgent：Agent 模式入口：只开放令牌鉴权的节点接口
func runAgent() {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"ok": true, "version": version, "service": "tesen-agent"})
	})
	mux.HandleFunc("GET /agent/status", requireAgentToken(func(w http.ResponseWriter, r *http.Request) {
		var info struct {
			NCPU          int    `json:"NCPU"`
			MemTotal      int64  `json:"MemTotal"`
			ServerVersion string `json:"ServerVersion"`
			Name          string `json:"Name"`
			OperatingSys  string `json:"OperatingSystem"`
		}
		if err := dockerJSON(r.Context(), "GET", "/info", nil, &info); err != nil {
			writeJSON(w, 502, map[string]any{"error": err.Error()})
			return
		}
		var list []containerListItem
		if err := dockerJSON(r.Context(), "GET", "/containers/json?all=1", nil, &list); err != nil {
			writeJSON(w, 502, map[string]any{"error": err.Error()})
			return
		}
		running := 0
		for _, c := range list {
			if c.State == "running" {
				running++
			}
		}
		out := map[string]any{
			"version": version, "docker_version": info.ServerVersion,
			"hostname": info.Name, "os": info.OperatingSys,
			"ncpu": info.NCPU, "mem_total": info.MemTotal,
			"containers": len(list), "running": running,
		}
		if rx, tx, ok := netTraffic(); ok {
			out["net_rx"], out["net_tx"] = rx, tx
		}
		writeJSON(w, 200, out)
	}))
	mux.HandleFunc("GET /agent/containers", requireAgentToken(apiContainers))
	mux.HandleFunc("POST /agent/containers/{id}/{action}", requireAgentToken(apiContainerAction))
	addr := env("ADDR", ":8420")
	log.Printf("Tesen agent %s listening %s (sock %s)", version, addr, sockPath)
	srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout: 60 * time.Second, IdleTimeout: 120 * time.Second, MaxHeaderBytes: 1 << 20}
	log.Fatal(srv.ListenAndServe())
}

// ---------- nodes (main host) ----------

// nodeMeta: billing info shared by local + remote nodes (0.7.4).
// All fields optional; old nodes.json entries without them load
// as unset (notify defaults on).
// nodeMeta：节点计费信息：到期时间/续费周期/费用/提醒开关
type nodeMeta struct {
	ExpireAt         string  `json:"expire_at,omitempty"` // YYYY-MM-DD
	RenewCycle       string  `json:"renew_cycle,omitempty"`
	Cost             float64 `json:"cost,omitempty"`
	Currency         string  `json:"currency,omitempty"`
	NotifyExpire     *bool   `json:"notify_expire,omitempty"` // nil = on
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
		"expire_at": m.ExpireAt, "renew_cycle": m.RenewCycle,
		"renew_cycle_label": cycleLabels[m.RenewCycle],
		"cost":              m.Cost, "currency": m.Currency,
		"notify_expire": m.notifyOn(),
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
	raw, err := os.ReadFile(localMetaFile())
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
	return os.WriteFile(localMetaFile(), raw, 0o600)
}

// ---------- network traffic ----------
// netTraffic sums cumulative rx/tx over physical-ish interfaces
// from /proc/net/dev (container netns view in bridge mode, same
//口径 local + agent). lo/docker/veth/bridge ifaces excluded so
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

// trafficOut records a sample and returns cumulative + rate (B/s).
// Rate is nil on first sample / counter reset / stale gap.
// trafficOut：记录流量采样并返回累计量与速率
func trafficOut(key string, rx, tx uint64) map[string]any {
	now := time.Now()
	trafficMu.Lock()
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
	return o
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
	raw, err := os.ReadFile(nodesFile())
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
	return os.WriteFile(nodesFile(), raw, 0o600)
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

// nodeClient：调用远程 Agent 的 HTTP 客户端
var nodeClient = &http.Client{Timeout: 12 * time.Second}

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
		if body.Name == "" || body.Token == "" ||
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
		code, raw, err := nodeCall(r.Context(), n, "GET", "/agent/status")
		if err != nil || code >= 300 {
			msg := fmt.Sprintf("节点不可达（%d）", code)
			if err != nil {
				msg = "节点不可达：" + err.Error()
			} else if code == 401 {
				msg = "节点令牌无效"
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
		writeJSON(w, 200, map[string]any{"ok": true, "id": n.ID})
		return
	}
	// GET: list with live status (no token echoed)
	nodesMu.Lock()
	snapshot := append([]node(nil), nodes...)
	nodesMu.Unlock()
	type out struct {
		ID      string         `json:"id"`
		Name    string         `json:"name"`
		Addr    string         `json:"addr"`
		Online  bool           `json:"online"`
		Status  map[string]any `json:"status,omitempty"`
		Error   string         `json:"error,omitempty"`
		Meta    map[string]any `json:"meta"`
		Traffic map[string]any `json:"traffic,omitempty"`
	}
	results := make([]out, len(snapshot))
	var wg sync.WaitGroup
	for i, n := range snapshot {
		wg.Add(1)
		go func(i int, n node) {
			defer wg.Done()
			o := out{ID: n.ID, Name: n.Name, Addr: n.Addr, Meta: n.nodeMeta.out()}
			code, raw, err := nodeCall(r.Context(), n, "GET", "/agent/status")
			if err != nil {
				// Trim the noisy `Get "url":` prefix for display.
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
				// Traffic only if the agent reports it (old
				// agents don't; UI says upgrade to see it).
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
	local := map[string]any{"meta": localMetaSnapshot().out()}
	if t := localTrafficOut(); t != nil {
		local["traffic"] = t
	}
	writeJSON(w, 200, map[string]any{"nodes": results, "local": local})
}


// ---------- node meta edit / renew / expiry reminder ----------

// readNodeMeta：从请求读取并校验节点计费信息
func readNodeMeta(w http.ResponseWriter, r *http.Request) (nodeMeta, bool) {
	var m nodeMeta
	if !readJSON(w, r, &m) {
		return m, false
	}
	if err := validateNodeMeta(&m); err != nil {
		writeJSON(w, 400, map[string]any{"error": err.Error()})
		return m, false
	}
	m.LastExpireNotify = "" // re-arm reminder after edit
	return m, true
}

// apiNodeMeta：接口：编辑远程节点到期/费用
func apiNodeMeta(w http.ResponseWriter, r *http.Request) {
	m, ok := readNodeMeta(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	nodesMu.Lock()
	defer nodesMu.Unlock()
	for i := range nodes {
		if nodes[i].ID == id {
			prev := nodes[i].nodeMeta
			nodes[i].nodeMeta = m
			if err := saveNodesLocked(); err != nil {
				nodes[i].nodeMeta = prev
				writeJSON(w, 500, map[string]any{"error": "节点落盘失败: " + err.Error()})
				return
			}
			writeJSON(w, 200, map[string]any{"ok": true, "meta": m.out()})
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
	targets = append(targets, target{"本机节点（FNAS）", lm, func(key string) {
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
		writeJSON(w, 502, map[string]any{"error": fmt.Sprintf("远程操作失败 %d %s", code, strings.TrimSpace(string(raw)))})
		return
	}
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
		results = append(results, rr)
	}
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
func apiDiskRank(w http.ResponseWriter, r *http.Request) {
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
		for _, e := range entries {
			if fi, err := e.Info(); err != nil || !fi.IsDir() {
				continue
			}
			if _, err := safeStackPath(e.Name()); err != nil {
				continue
			}
			var total int64
			seen := 0
			_ = filepath.Walk(filepath.Join(stackDir, e.Name()), func(_ string, fi os.FileInfo, err error) error {
				if err == nil && fi != nil && !fi.IsDir() {
					total += fi.Size()
				}
				seen++
				if seen > 200000 {
					return filepath.SkipAll
				}
				return nil
			})
			dirs = append(dirs, item{e.Name(), total})
		}
	}
	writeJSON(w, 200, map[string]any{
		"images": rank(imgs), "containers_rw": rank(conts),
		"volumes": rank(vols), "stack_dirs": rank(dirs),
	})
}

// ---------- resource alerts + health patrol ----------

var (
	alertMu   sync.Mutex
	alertLast = map[string]time.Time{} // key -> last notified
	alertOver = map[string]time.Time{} // key -> first over-threshold time
	healthWas = map[string]string{}    // container -> last state/health
)

// alertSustained：持续超阈值判定（连续超阈值满 3 分钟才返回 true，
// 回落到阈值内立即清零，避免瞬时尖峰刷屏）
func alertSustained(key string, over bool) bool {
	alertMu.Lock()
	defer alertMu.Unlock()
	if !over {
		delete(alertOver, key)
		return false
	}
	if _, ok := alertOver[key]; !ok {
		alertOver[key] = time.Now()
		return false
	}
	return time.Since(alertOver[key]) >= 3*time.Minute
}

// alertClearOver：清掉某容器的持续超阈值计时（容器停止/告警关闭时）
func alertClearOver(name string) {
	alertMu.Lock()
	delete(alertOver, "cpu:"+name)
	delete(alertOver, "mem:"+name)
	alertMu.Unlock()
}

// alertOnce：告警去重发送（同容器冷却期内不重复）
func alertOnce(key, text string) {
	// No reachable channel: don't burn the cooldown, so the alert
	// still fires once a channel is configured (P2-10).
	if !hasAlertChannel() {
		return
	}
	alertMu.Lock()
	if time.Since(alertLast[key]) < 2*time.Hour {
		alertMu.Unlock()
		return
	}
	alertLast[key] = time.Now()
	alertMu.Unlock()
	alertNotify(text)
}

// alertLoop：资源告警+健康巡检后台循环（每分钟）
func alertLoop() {
	for {
		time.Sleep(60 * time.Second)
		setMu.Lock()
		s := settings
		setMu.Unlock()
		if !s.AlertEnabled {
			alertMu.Lock()
			alertOver = map[string]time.Time{}
			alertMu.Unlock()
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Second)
		var list []containerListItem
		if err := dockerJSON(ctx, "GET", "/containers/json?all=1", nil, &list); err != nil {
			cancel()
			continue
		}
		for _, c := range list {
			name := containerName(c)
			health := ""
			var cpuLimit float64 // cores, 0 = unlimited
			var memLimitCfg int64
			if ci, _, err := inspect(ctx, c.ID); err == nil {
				if ci.State.Health != nil {
					health = ci.State.Health.Status
				}
				cpuLimit = float64(ci.HostConfig.NanoCpus) / 1e9
				memLimitCfg = ci.HostConfig.Memory
			}
			stateKey := c.State + "/" + health
			alertMu.Lock()
			healthWas[name] = stateKey
			alertMu.Unlock()
			// Bad state alerts even on first sight; the 2h
			// cooldown in alertOnce prevents spam (P2-10).
			if c.State == "dead" || c.State == "restarting" || health == "unhealthy" {
				alertOnce("health:"+name+stateKey,
					fmt.Sprintf("⚠ Tesen 健康巡检：容器 %s 状态 %s（健康 %s）", name, c.State, health))
			}
			if c.State != "running" {
				alertClearOver(name)
				continue
			}
			cpu, memUsed, memLimitHost, _, _, _, _ := containerStats(ctx, c.ID)
			// CPU%口径：占容器上限的比例；无上限按单核（cpu 本身
			// 即单核百分比，100% = 1 核）(P2-10).
			if s.AlertCPUPct <= 0 {
				alertSustained("cpu:"+name, false)
			}
			if s.AlertCPUPct > 0 {
				eff, basis := cpu, "单核口径（无上限）"
				if cpuLimit > 0 {
					eff = cpu / cpuLimit
					basis = fmt.Sprintf("上限 %.2f 核", cpuLimit)
				}
				if alertSustained("cpu:"+name, eff > s.AlertCPUPct) {
					alertOnce("cpu:"+name,
						fmt.Sprintf("⚠ Tesen 资源告警：容器 %s CPU %.1f%%（%s，实际 %.1f%%）持续 3 分钟超过阈值 %.0f%%",
							name, eff, basis, cpu, s.AlertCPUPct))
				}
			}
			// 内存%口径：按容器 limit；无 limit 按宿主机总量。
			memLimit := uint64(memLimitCfg)
			memBasis := "容器 limit"
			if memLimit == 0 {
				memLimit = memLimitHost
				memBasis = "宿主机总量（无 limit）"
			}
			if s.AlertMemPct > 0 && memLimit > 0 {
				pct := float64(memUsed) / float64(memLimit) * 100
				if alertSustained("mem:"+name, pct > s.AlertMemPct) {
					alertOnce("mem:"+name,
						fmt.Sprintf("⚠ Tesen 资源告警：容器 %s 内存 %.1f%%（%s）持续 3 分钟超过阈值 %.0f%%",
							name, pct, memBasis, s.AlertMemPct))
				}
			} else {
				alertSustained("mem:"+name, false)
			}
		}
		cancel()
	}
}
