package main

// B 组（0.7.46）：
//  1 告警：容器更新/启动后 30 分钟观察期降级汇总、告警带运行时长/
//    峰值/整机 CPU、恢复通知、整机守线与容器告警开关拆分、
//    节点离线/磁盘/Docker 健康告警、测试告警按钮。
//  9 性能：容器列表缓存（inspect/stats/镜像本地判定）、更新检查
//    缓存、磁盘排行缓存、index.html 预压缩 gzip + ETag。
// 10 安全：会话过期（见 main.go）、CSRF/安全响应头（本文件）、
//    远程文件符号链接绕过与上传临时文件泄漏（见 nodefiles.go）。

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// ---------- 1. 告警开关拆分 ----------

// hostAlertOn：整机 CPU 守线告警开关（旧设置无此字段时跟随总开关）
func hostAlertOn(s appSettings) bool {
	if s.HostAlertEnabled != nil {
		return *s.HostAlertEnabled
	}
	return s.AlertEnabled
}

// containerAlertOn：容器/健康/节点/磁盘/Docker 告警开关（同上）
func containerAlertOn(s appSettings) bool {
	if s.ContainerAlertEnabled != nil {
		return *s.ContainerAlertEnabled
	}
	return s.AlertEnabled
}

// alertDiskPctOf：磁盘告警阈值 %（未设置默认 90，0=关）
func alertDiskPctOf(s appSettings) float64 {
	if s.AlertDiskPct != nil {
		return *s.AlertDiskPct
	}
	return 90
}

func boolPtr(b bool) *bool { return &b }

// fmtUptime：运行时长人读格式（告警文案用）
func fmtUptime(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%d 秒", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%d 分钟", int(d.Minutes()))
	case d < 24*time.Hour:
		return fmt.Sprintf("%d 小时 %d 分", int(d.Hours()), int(d.Minutes())%60)
	default:
		return fmt.Sprintf("%d 天 %d 小时", int(d.Hours())/24, int(d.Hours())%24)
	}
}

// ---------- 1. 容器告警观察期/峰值/恢复 ----------

const alertGracePeriod = 30 * time.Minute

type alertEpisode struct {
	StartedAt    time.Time
	SeenInGrace  bool
	WasOver      bool
	Alerted      bool
	GraceSummary bool
	PeakCPU      float64 // 占上限 %（无上限为单核 %）
	PeakMem      float64
	PeakHost     float64
}

var (
	episodeMu sync.Mutex
	episodes  = map[string]*alertEpisode{}
)

// episodeResult：单次巡检观察结果
type episodeResult struct {
	Msgs        []string // 汇总/恢复通知（直接发送）
	SuppressCPU bool     // 本轮不发 CPU 常规告警（观察期/汇总已覆盖）
	SuppressMem bool
	PeakCPU     float64
	PeakMem     float64
	PeakHost    float64
	Uptime      time.Duration
	InGrace     bool
}

// episodeObserve 记录一次容器资源采样，处理观察期降级汇总与恢复通知。
// sustainedCPU/Mem 为调用方 alertSustained 的结果（持续超阈值满 3 分钟）。
func episodeObserve(name string, startedAt, now time.Time, effCPU, memPct, hostPct, cpuThr, memThr float64, sustainedCPU, sustainedMem bool) episodeResult {
	episodeMu.Lock()
	defer episodeMu.Unlock()
	ep := episodes[name]
	// 容器重启/重建（StartedAt 变化）= 新一轮观察期
	if ep == nil || (!startedAt.IsZero() && !ep.StartedAt.IsZero() &&
		(startedAt.Sub(ep.StartedAt) > time.Second || ep.StartedAt.Sub(startedAt) > time.Second)) {
		ep = &alertEpisode{StartedAt: startedAt}
		episodes[name] = ep
	}
	if ep.StartedAt.IsZero() && !startedAt.IsZero() {
		ep.StartedAt = startedAt
	}
	if effCPU > ep.PeakCPU {
		ep.PeakCPU = effCPU
	}
	if memPct > ep.PeakMem {
		ep.PeakMem = memPct
	}
	if hostPct > ep.PeakHost {
		ep.PeakHost = hostPct
	}
	uptime := time.Duration(0)
	if !ep.StartedAt.IsZero() {
		uptime = now.Sub(ep.StartedAt)
		if uptime < 0 {
			uptime = 0
		}
	}
	overCPU := cpuThr > 0 && effCPU > cpuThr
	overMem := memThr > 0 && memPct > memThr
	over := overCPU || overMem
	if over {
		ep.WasOver = true
	}
	res := episodeResult{PeakCPU: ep.PeakCPU, PeakMem: ep.PeakMem, PeakHost: ep.PeakHost, Uptime: uptime}
	hostText := "整机 CPU 采样中"
	if hostPct > 0 {
		hostText = fmt.Sprintf("整机 CPU %.1f%%（守线 %.0f%%）", hostPct, cpuGuardPct())
	}
	// 观察期：启动后 30 分钟内只记录峰值，不发常规告警
	// （fbz 更新后刷元数据 CPU 冲高即此类，降级为期满一条汇总）。
	if !ep.StartedAt.IsZero() && uptime < alertGracePeriod {
		ep.SeenInGrace = true
		res.InGrace = true
		res.SuppressCPU, res.SuppressMem = true, true
		return res
	}
	// 观察期满：曾超阈值则发一条降级汇总（代替观察期内的多条告警）
	if ep.SeenInGrace && ep.WasOver && !ep.GraceSummary {
		ep.GraceSummary = true
		state := fmt.Sprintf("现已回落（CPU %.1f%% / 内存 %.1f%%）", effCPU, memPct)
		if over {
			state = fmt.Sprintf("现仍超阈值（CPU %.1f%% / 内存 %.1f%%），请留意", effCPU, memPct)
			ep.Alerted = true
			// 汇总即本轮告警：烧掉常规告警冷却，避免紧接着再发一条
			alertMarkSent("cpu:" + name)
			alertMarkSent("mem:" + name)
		} else {
			ep.WasOver = false
		}
		res.Msgs = append(res.Msgs, fmt.Sprintf(
			"📋 Tesen 更新后观察汇总：容器 %s 启动后 30 分钟内曾超阈值（CPU 峰值 %.1f%% / 内存峰值 %.1f%%），%s，整机 CPU 峰值 %.1f%%，已运行 %s。观察期内未发紧急告警。",
			name, ep.PeakCPU, ep.PeakMem, state, ep.PeakHost, fmtUptime(uptime)))
		res.SuppressCPU, res.SuppressMem = true, true
		return res
	}
	// 恢复通知：曾告警且 CPU/内存都回到阈值内
	if !over && ep.Alerted {
		ep.Alerted = false
		ep.WasOver = false
		res.Msgs = append(res.Msgs, fmt.Sprintf(
			"✅ Tesen 告警恢复：容器 %s CPU/内存已回落到阈值内（CPU %.1f%% / 内存 %.1f%%，本轮峰值 CPU %.1f%% / 内存 %.1f%%），已运行 %s，%s。",
			name, effCPU, memPct, ep.PeakCPU, ep.PeakMem, fmtUptime(uptime), hostText))
		ep.PeakCPU, ep.PeakMem, ep.PeakHost = effCPU, memPct, hostPct
		return res
	}
	if (sustainedCPU && overCPU) || (sustainedMem && overMem) {
		ep.Alerted = true
	}
	return res
}

// episodeForget：容器消失/停止时清观察状态（不发恢复，避免误报）
func episodeForget(name string) {
	episodeMu.Lock()
	delete(episodes, name)
	episodeMu.Unlock()
}

// alertMarkSent：标记某告警键刚发送（占用冷却）
func alertMarkSent(key string) {
	alertMu.Lock()
	alertLast[key] = time.Now()
	alertMu.Unlock()
}

// alertContextText：常规告警的上下文后缀（运行时长/峰值/整机 CPU）
func alertContextText(res episodeResult, hostPct float64) string {
	host := "整机 CPU 采样中"
	if hostPct > 0 {
		host = fmt.Sprintf("整机 CPU %.1f%%（守线 %.0f%%）", hostPct, cpuGuardPct())
	}
	return fmt.Sprintf("\n已运行 %s · 本轮峰值 CPU %.1f%% / 内存 %.1f%% · %s",
		fmtUptime(res.Uptime), res.PeakCPU, res.PeakMem, host)
}

// ---------- 1. 整机 CPU 峰值/恢复 ----------

var (
	hostAlertMu    sync.Mutex
	hostAlerted    bool
	hostPeak       float64
	lastHostCPUPct atomic.Value // float64，最近一次整机采样（告警文案用）
	dockerFails    int
	dockerAlerted  bool
	healthAlerted  = map[string]string{} // 容器 -> 已告警的坏状态
	nodeAlertState = map[string]*nodeAlertEntry{}
	diskAlerted    = map[string]bool{}
)

type nodeAlertEntry struct {
	Fails   int
	Alerted bool
	Name    string
}

// hostCPUAlertWith：整机守线告警（带峰值与恢复通知）；pct 为本轮采样。
func hostCPUAlertWith(pct float64) {
	lastHostCPUPct.Store(pct)
	guard := cpuGuardPct()
	hostAlertMu.Lock()
	if pct > guard-1 && pct > hostPeak {
		hostPeak = pct
	}
	peak, wasAlerted := hostPeak, hostAlerted
	hostAlertMu.Unlock()
	if alertSustainedDur("hostcpu:crit", pct > guard+2, time.Minute) {
		hostAlertMu.Lock()
		hostAlerted = true
		hostAlertMu.Unlock()
		alertOnceCooldown("hostcpu:crit",
			fmt.Sprintf("🚨 Tesen 紧急告警：整机 CPU %.1f%% 持续超 %.0f%%（守线 %.0f%%，本轮峰值 %.1f%%），请立即降载", pct, guard+2, guard, peak),
			30*time.Minute)
	} else if alertSustained("hostcpu:warn", pct > guard-1) {
		hostAlertMu.Lock()
		hostAlerted = true
		hostAlertMu.Unlock()
		alertOnce("hostcpu:warn",
			fmt.Sprintf("⚠ Tesen 整机告警：整机 CPU %.1f%% 持续 3 分钟超 %.0f%%（守线 %.0f%%，本轮峰值 %.1f%%）", pct, guard-1, guard, peak))
	}
	// 恢复：回到预警线内
	if pct <= guard-1 && wasAlerted {
		hostAlertMu.Lock()
		hostAlerted = false
		hostPeak = 0
		hostAlertMu.Unlock()
		if hasAlertChannel() {
			alertNotify(fmt.Sprintf("✅ Tesen 整机告警恢复：整机 CPU 已回落到 %.1f%%（守线 %.0f%%，本轮峰值 %.1f%%）", pct, guard, peak))
		}
	}
}

// lastHostCPU：最近一次整机 CPU 采样（0=尚无）
func lastHostCPU() float64 {
	if v, ok := lastHostCPUPct.Load().(float64); ok {
		return v
	}
	return 0
}

// ---------- 1. 节点离线 / 磁盘 / Docker 健康告警 ----------

// nodeOfflineCheck：逐个探测远程节点，连续 3 次失败告警、恢复通知。
func nodeOfflineCheck() {
	nodesMu.Lock()
	snapshot := append([]node(nil), nodes...)
	nodesMu.Unlock()
	type probe struct {
		n   node
		err error
	}
	results := make([]probe, len(snapshot))
	var wg sync.WaitGroup
	for i, n := range snapshot {
		wg.Add(1)
		go func(i int, n node) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
			defer cancel()
			code, _, err := nodeCall(ctx, n, "GET", "/agent/status")
			if err == nil && code >= 300 {
				err = fmt.Errorf("HTTP %d", code)
			}
			results[i] = probe{n, err}
		}(i, n)
	}
	wg.Wait()
	alertMu.Lock()
	seen := map[string]bool{}
	var msgs []string
	for _, p := range results {
		seen[p.n.ID] = true
		st := nodeAlertState[p.n.ID]
		if st == nil {
			st = &nodeAlertEntry{}
			nodeAlertState[p.n.ID] = st
		}
		st.Name = p.n.Name
		if p.err != nil {
			st.Fails++
			if st.Fails >= 3 && !st.Alerted {
				st.Alerted = true
				msgs = append(msgs, fmt.Sprintf("⚠ Tesen 节点离线告警：节点 %s 连续 %d 次探测失败（约 %d 分钟）：%s",
					p.n.Name, st.Fails, st.Fails, trimErr(p.err)))
			}
		} else {
			if st.Alerted {
				msgs = append(msgs, fmt.Sprintf("✅ Tesen 节点恢复：节点 %s 已重新上线", p.n.Name))
			}
			st.Fails, st.Alerted = 0, false
		}
	}
	for id := range nodeAlertState { // 节点已删除：清状态
		if !seen[id] {
			delete(nodeAlertState, id)
		}
	}
	alertMu.Unlock()
	if hasAlertChannel() {
		for _, m := range msgs {
			alertNotify(m)
		}
	}
}

func trimErr(err error) string {
	s := err.Error()
	if i := strings.Index(s, `": `); i >= 0 {
		s = s[i+3:]
	}
	if len(s) > 160 {
		s = s[:160] + "…"
	}
	return s
}

// diskAlertCheck：本地磁盘用量告警（stack/data 所在文件系统去重）。
func diskAlertCheck(s appSettings) {
	thr := alertDiskPctOf(s)
	if thr <= 0 {
		return
	}
	type fsKey struct{ total, free uint64 }
	seen := map[fsKey]bool{}
	for _, path := range []string{stackDir, dataDir} {
		var st syscall.Statfs_t
		if err := syscall.Statfs(path, &st); err != nil || st.Blocks == 0 {
			continue
		}
		total := st.Blocks * uint64(st.Bsize)
		free := st.Bavail * uint64(st.Bsize)
		k := fsKey{total, free}
		if seen[k] {
			continue
		}
		seen[k] = true
		pct := 100 * (1 - float64(st.Bavail)/float64(st.Blocks))
		alertMu.Lock()
		was := diskAlerted[path]
		if pct >= thr && !was {
			diskAlerted[path] = true
			alertMu.Unlock()
			if hasAlertChannel() {
				alertNotify(fmt.Sprintf("⚠ Tesen 磁盘告警：%s 所在磁盘已用 %.1f%%（阈值 %.0f%%），剩余 %s / 共 %s",
					path, pct, thr, fmtBytes(free), fmtBytes(total)))
			}
		} else if pct < thr-2 && was {
			diskAlerted[path] = false
			alertMu.Unlock()
			if hasAlertChannel() {
				alertNotify(fmt.Sprintf("✅ Tesen 磁盘告警恢复：%s 所在磁盘已用 %.1f%%，剩余 %s", path, pct, fmtBytes(free)))
			}
		} else {
			alertMu.Unlock()
		}
	}
}

// dockerHealthNote：Docker 列表调用结果记账（连续 2 次失败告警、恢复通知）。
func dockerHealthNote(err error) {
	alertMu.Lock()
	var msg string
	if err != nil {
		dockerFails++
		if dockerFails >= 2 && !dockerAlerted {
			dockerAlerted = true
			msg = fmt.Sprintf("🚨 Tesen Docker 健康告警：Docker 接口连续 %d 次不可达：%s", dockerFails, trimErr(err))
		}
	} else {
		if dockerAlerted {
			msg = "✅ Tesen Docker 健康恢复：Docker 接口已重新可达"
		}
		dockerFails, dockerAlerted = 0, false
	}
	alertMu.Unlock()
	if msg != "" && hasAlertChannel() {
		alertNotify(msg)
	}
}

// ---------- 1. 测试告警 ----------

// alertChannelDetail：当前可用告警渠道（TG 已绑定 / webhook 已配置）
func alertChannelDetail() (tg, webhook bool) {
	tgMu.Lock()
	tg = tgToken != "" && tgCfg.ChatID != 0
	tgMu.Unlock()
	setMu.Lock()
	webhook = settings.NotifyWebhook != ""
	setMu.Unlock()
	return
}

// apiAlertTest：接口：发送一条测试告警（设置页按钮）
func apiAlertTest(w http.ResponseWriter, r *http.Request) {
	tg, webhook := alertChannelDetail()
	if !tg && !webhook {
		writeJSON(w, 400, map[string]any{"error": "未配置告警渠道：请先绑定 TG 或填写通知 webhook"})
		return
	}
	setMu.Lock()
	s := settings
	setMu.Unlock()
	channels := []string{}
	if tg {
		channels = append(channels, "TG")
	}
	if webhook {
		channels = append(channels, "webhook")
	}
	alertNotify(fmt.Sprintf("🔔 Tesen 测试告警（v%s）：渠道 %s 正常。整机守线告警 %s · 容器/健康告警 %s · 磁盘阈值 %.0f%%。这是一条手动测试消息，无需处理。",
		version, strings.Join(channels, " + "),
		onOff(hostAlertOn(s)), onOff(containerAlertOn(s)), alertDiskPctOf(s)))
	writeJSON(w, 200, map[string]any{"ok": true, "channels": channels})
}

func onOff(b bool) string {
	if b {
		return "开"
	}
	return "关"
}

// ---------- 9. 性能缓存 ----------

var dockerCallCount atomic.Int64

type inspectCacheEntry struct {
	at        time.Time
	state     string
	health    string
	startedAt string
	nanoCpus  int64
	memLimit  int64
}

type statsCacheEntry struct {
	at                              time.Time
	cpu                             float64
	memUsed, memLimit, netRx, netTx uint64
	blkRead, blkWrite               uint64
}

var (
	perfMu         sync.Mutex
	inspectCache   = map[string]inspectCacheEntry{}
	statsCache     = map[string]statsCacheEntry{}
	imageLocalAt   time.Time
	imageLocalByID map[string]bool // imageID -> 本地构建（无 RepoDigests）
	ncpuCacheAt    time.Time
	ncpuCacheVal   int
	diskRankAt     time.Time
	diskRankCache  map[string]any
	systemDFAt     time.Time
	systemDFCache  map[string]any
)

// clearPerfCaches：容器/镜像变更后失效性能缓存
func clearPerfCaches() {
	perfMu.Lock()
	inspectCache = map[string]inspectCacheEntry{}
	statsCache = map[string]statsCacheEntry{}
	imageLocalByID = nil
	diskRankCache = nil
	systemDFCache = nil
	perfMu.Unlock()
}

// cachedInspectInfo：容器 inspect 关键字段缓存 30 秒（状态变化即失效）。
// 返回 entry, 是否命中缓存。
func cachedInspectInfo(ctx context.Context, id, state string) (inspectCacheEntry, bool) {
	perfMu.Lock()
	e, ok := inspectCache[id]
	perfMu.Unlock()
	if ok && e.state == state && time.Since(e.at) < 30*time.Second {
		return e, true
	}
	ci, _, err := inspect(ctx, id)
	if err != nil {
		return inspectCacheEntry{state: state}, false
	}
	e = inspectCacheEntry{at: time.Now(), state: state, startedAt: ci.State.StartedAt,
		nanoCpus: ci.HostConfig.NanoCpus, memLimit: ci.HostConfig.Memory}
	if ci.State.Health != nil {
		e.health = ci.State.Health.Status
	}
	perfMu.Lock()
	if len(inspectCache) > 512 {
		inspectCache = map[string]inspectCacheEntry{}
	}
	inspectCache[id] = e
	perfMu.Unlock()
	return e, false
}

// cachedContainerStats：容器 stats 缓存 5 秒（列表重复刷新/多端并发共用）。
func cachedContainerStats(ctx context.Context, id string) (statsCacheEntry, bool) {
	perfMu.Lock()
	e, ok := statsCache[id]
	perfMu.Unlock()
	if ok && time.Since(e.at) < 5*time.Second {
		return e, true
	}
	cpu, memUsed, memLimit, rx, tx, br, bw := containerStats(ctx, id)
	e = statsCacheEntry{at: time.Now(), cpu: cpu, memUsed: memUsed, memLimit: memLimit,
		netRx: rx, netTx: tx, blkRead: br, blkWrite: bw}
	perfMu.Lock()
	if len(statsCache) > 512 {
		statsCache = map[string]statsCacheEntry{}
	}
	statsCache[id] = e
	perfMu.Unlock()
	return e, false
}

// localImageMap：一次 /images/json 建本地镜像判定表（缓存 30 秒），
// 代替原来每容器一次 /images/{ref}/json。
func localImageMap(ctx context.Context) map[string]bool {
	perfMu.Lock()
	if imageLocalByID != nil && time.Since(imageLocalAt) < 30*time.Second {
		m := imageLocalByID
		perfMu.Unlock()
		return m
	}
	perfMu.Unlock()
	var imgs []imageItem
	if err := dockerJSON(ctx, "GET", "/images/json?all=0", nil, &imgs); err != nil {
		return nil
	}
	m := make(map[string]bool, len(imgs))
	for _, im := range imgs {
		m[im.ID] = len(im.RepoDigests) == 0
	}
	perfMu.Lock()
	imageLocalByID, imageLocalAt = m, time.Now()
	perfMu.Unlock()
	return m
}

// cachedNCPU：Docker /info 的 NCPU 缓存 5 分钟（静态信息）。
func cachedNCPU(ctx context.Context) int {
	perfMu.Lock()
	if ncpuCacheVal > 0 && time.Since(ncpuCacheAt) < 5*time.Minute {
		v := ncpuCacheVal
		perfMu.Unlock()
		return v
	}
	perfMu.Unlock()
	var info struct {
		NCPU int `json:"NCPU"`
	}
	_ = dockerJSON(ctx, "GET", "/info", nil, &info)
	if info.NCPU > 0 {
		perfMu.Lock()
		ncpuCacheVal, ncpuCacheAt = info.NCPU, time.Now()
		perfMu.Unlock()
	}
	return info.NCPU
}

// ---------- 9. 更新检查缓存 ----------

type digestEntry struct {
	done   chan struct{}
	digest string
	err    error
	at     time.Time
}

var (
	digestMu    sync.Mutex
	digestCache = map[string]*digestEntry{}
)

// remoteDigest：远程 digest 查询缓存（成功 5 分钟、失败 1 分钟、
// 并发同 ref 合并为一次请求）。
func remoteDigest(ctx context.Context, ref string) (string, error) {
	return remoteDigestMode(ctx, ref, false)
}

func remoteDigestMode(ctx context.Context, ref string, refresh bool) (string, error) {
	digestMu.Lock()
	if e, ok := digestCache[ref]; ok && !refresh {
		select {
		case <-e.done:
			ttl := 5 * time.Minute
			if e.err != nil {
				ttl = time.Minute
			}
			if time.Since(e.at) < ttl {
				d, err := e.digest, e.err
				digestMu.Unlock()
				return d, err
			}
		default: // 在途：等它完成共用结果
			done := e.done
			digestMu.Unlock()
			select {
			case <-done:
				return e.digest, e.err
			case <-ctx.Done():
				return "", ctx.Err()
			}
		}
	}
	e := &digestEntry{done: make(chan struct{})}
	if len(digestCache) > 512 {
		digestCache = map[string]*digestEntry{}
	}
	digestCache[ref] = e
	digestMu.Unlock()
	e.digest, e.err = remoteDigestFetch(ctx, ref)
	e.at = time.Now()
	close(e.done)
	return e.digest, e.err
}

var (
	ghcrMu     sync.Mutex
	ghcrVer    string
	ghcrErr    error
	ghcrAt     time.Time
	ghcrFlight chan struct{}
)

// ghcrLatestVersion：GHCR 最新版缓存 10 分钟（失败 1 分钟、并发合并）。
func ghcrLatestVersion(ctx context.Context) (string, error) {
	return ghcrLatestVersionMode(ctx, false)
}

func ghcrLatestVersionMode(ctx context.Context, refresh bool) (string, error) {
	ghcrMu.Lock()
	if !refresh && !ghcrAt.IsZero() {
		ttl := 10 * time.Minute
		if ghcrErr != nil {
			ttl = time.Minute
		}
		if time.Since(ghcrAt) < ttl {
			v, err := ghcrVer, ghcrErr
			ghcrMu.Unlock()
			return v, err
		}
	}
	if ghcrFlight != nil && !refresh {
		done := ghcrFlight
		ghcrMu.Unlock()
		select {
		case <-done:
			ghcrMu.Lock()
			v, err := ghcrVer, ghcrErr
			ghcrMu.Unlock()
			return v, err
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
	done := make(chan struct{})
	ghcrFlight = done
	ghcrMu.Unlock()
	v, err := ghcrLatestVersionFetch(ctx)
	ghcrMu.Lock()
	ghcrVer, ghcrErr, ghcrAt = v, err, time.Now()
	ghcrFlight = nil
	close(done)
	ghcrMu.Unlock()
	return v, err
}

// ---------- 9. index.html 预压缩 ----------

var (
	indexGzip []byte
	indexETag string
)

func init() {
	var buf bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	_, _ = zw.Write([]byte(indexHTML))
	_ = zw.Close()
	indexGzip = buf.Bytes()
	sum := sha256.Sum256([]byte(indexHTML))
	indexETag = `"` + hex.EncodeToString(sum[:16]) + `"`
}

// serveIndex：预压缩 gzip + ETag 协商（304 不传正文）
func serveIndex(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("ETag", indexETag)
	w.Header().Set("Vary", "Accept-Encoding")
	if r.Header.Get("If-None-Match") == indexETag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	if strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") && len(indexGzip) > 0 {
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("Content-Length", fmt.Sprint(len(indexGzip)))
		_, _ = w.Write(indexGzip)
		return
	}
	_, _ = w.Write([]byte(indexHTML))
}

// ---------- 10. CSRF + 安全响应头 ----------

// secureHandler：安全响应头 + CSRF 防护。
// 状态变更的 /api/* 请求必须带前端自定义头 X-Tesen-Request: 1
// （跨站表单/简单请求带不了，带了必触发 CORS 预检而被拒），
// 且 Origin（若有）必须同源、Sec-Fetch-Site 不得为 cross-site。
// Agent 接口走 Bearer 令牌、无 Cookie，不受 CSRF 检查影响。
func secureHandler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		h.Set("Content-Security-Policy",
			"default-src 'self'; script-src 'self' 'unsafe-inline'; "+
				"style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; "+
				"connect-src 'self'; font-src 'self' data:; object-src 'none'; "+
				"base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
		if isStateChanging(r.Method) && strings.HasPrefix(r.URL.Path, "/api/") {
			if origin := r.Header.Get("Origin"); origin != "" {
				if u, err := url.Parse(origin); err != nil || u.Host != r.Host {
					writeJSON(w, 403, map[string]any{"error": "跨站请求已拒绝（Origin 不符）"})
					return
				}
			}
			if r.Header.Get("Sec-Fetch-Site") == "cross-site" {
				writeJSON(w, 403, map[string]any{"error": "跨站请求已拒绝"})
				return
			}
			if r.Header.Get("X-Tesen-Request") != "1" {
				writeJSON(w, 403, map[string]any{"error": "缺少 X-Tesen-Request 头（CSRF 防护），请刷新页面后重试"})
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func isStateChanging(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	}
	return false
}

// sweepStaleUploadTemps：清掉目录里超过 1 小时的上传临时文件残留
func sweepStaleUploadTemps(dir string) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	cutoff := time.Now().Add(-time.Hour)
	for _, e := range ents {
		if !strings.HasPrefix(e.Name(), ".tesen-upload-") {
			continue
		}
		if fi, err := e.Info(); err == nil && fi.ModTime().Before(cutoff) {
			_ = os.Remove(filepath.Join(dir, e.Name()))
		}
	}
}
