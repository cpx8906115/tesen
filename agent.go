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

func agentMode() bool { return os.Getenv("AGENT_MODE") == "1" }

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
type nodeMeta struct {
	ExpireAt         string  `json:"expire_at,omitempty"` // YYYY-MM-DD
	RenewCycle       string  `json:"renew_cycle,omitempty"`
	Cost             float64 `json:"cost,omitempty"`
	Currency         string  `json:"currency,omitempty"`
	NotifyExpire     *bool   `json:"notify_expire,omitempty"` // nil = on
	LastExpireNotify string  `json:"last_expire_notify,omitempty"`
}

type node struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Addr     string `json:"addr"` // http://host:port
	TokenEnc string `json:"token_enc"`
	nodeMeta
}

var renewCycles = map[string]int{ // cycle -> months
	"monthly": 1, "quarterly": 3, "semiannual": 6,
	"yearly": 12, "biennial": 24, "triennial": 36,
}

var cycleLabels = map[string]string{
	"monthly": "月付", "quarterly": "季付", "semiannual": "半年付",
	"yearly": "年付", "biennial": "两年付", "triennial": "三年付",
	"once": "一次性",
}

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

func (m nodeMeta) notifyOn() bool { return m.NotifyExpire == nil || *m.NotifyExpire }

// daysLeft: whole days from today (local) to expire date; nil if unset.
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

func localMetaFile() string { return filepath.Join(dataDir, "local-node.json") }

func loadLocalMeta() {
	raw, err := os.ReadFile(localMetaFile())
	if err != nil {
		return
	}
	localMetaMu.Lock()
	defer localMetaMu.Unlock()
	_ = json.Unmarshal(raw, &localMeta)
}

func localMetaSnapshot() nodeMeta {
	localMetaMu.Lock()
	defer localMetaMu.Unlock()
	return localMeta
}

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

func nodesFile() string { return filepath.Join(dataDir, "nodes.json") }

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

func saveNodesLocked() error {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return err
	}
	raw, _ := json.MarshalIndent(nodes, "", "  ")
	return os.WriteFile(nodesFile(), raw, 0o600)
}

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

var nodeClient = &http.Client{Timeout: 12 * time.Second}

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
func expiryLoop() {
	time.Sleep(45 * time.Second)
	for {
		checkExpiry()
		time.Sleep(time.Hour)
	}
}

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
	healthWas = map[string]string{}    // container -> last state/health
)

func alertOnce(key, text string) {
	// No reachable channel: don't burn the cooldown, so the alert
	// still fires once a channel is configured (P2-10).
	if !hasAlertChannel() {
		return
	}
	alertMu.Lock()
	if time.Since(alertLast[key]) < 30*time.Minute {
		alertMu.Unlock()
		return
	}
	alertLast[key] = time.Now()
	alertMu.Unlock()
	alertNotify(text)
}

func alertLoop() {
	for {
		time.Sleep(60 * time.Second)
		setMu.Lock()
		s := settings
		setMu.Unlock()
		if !s.AlertEnabled {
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
			// Bad state alerts even on first sight; the 30min
			// cooldown in alertOnce prevents spam (P2-10).
			if c.State == "dead" || c.State == "restarting" || health == "unhealthy" {
				alertOnce("health:"+name+stateKey,
					fmt.Sprintf("⚠ Tesen 健康巡检：容器 %s 状态 %s（健康 %s）", name, c.State, health))
			}
			if c.State != "running" {
				continue
			}
			cpu, memUsed, memLimitHost, _, _, _, _ := containerStats(ctx, c.ID)
			// CPU%口径：占容器上限的比例；无上限按单核（cpu 本身
			// 即单核百分比，100% = 1 核）(P2-10).
			if s.AlertCPUPct > 0 {
				eff, basis := cpu, "单核口径（无上限）"
				if cpuLimit > 0 {
					eff = cpu / cpuLimit
					basis = fmt.Sprintf("上限 %.2f 核", cpuLimit)
				}
				if eff > s.AlertCPUPct {
					alertOnce("cpu:"+name,
						fmt.Sprintf("⚠ Tesen 资源告警：容器 %s CPU %.1f%%（%s，实际 %.1f%%）超过阈值 %.0f%%",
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
				if pct > s.AlertMemPct {
					alertOnce("mem:"+name,
						fmt.Sprintf("⚠ Tesen 资源告警：容器 %s 内存 %.1f%%（%s）超过阈值 %.0f%%",
							name, pct, memBasis, s.AlertMemPct))
				}
			}
		}
		cancel()
	}
}
