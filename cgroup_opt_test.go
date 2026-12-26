package main

// 优化 C 组测试（2026-12-25）：死代码清理后的版本比较
// 一致性、CPU sampler 独立基准、全局 map 界限、
// auto-update 名单缺失计数。

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestVersionNewerTableAndJSSync(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"0.7.51", "0.7.50", true},
		{"0.7.50", "0.7.51", false},
		{"0.7.51", "0.7.51", false},
		{"1.0.0", "0.99.99", true},
		{"0.10.57-dev", "0.10.56-dev", true}, // 前缀数字，与 JS parseInt 一致
		{"0.10.56", "0.10.57-dev", false},
		{"", "0.0.1", false},
		{"0.1", "0.0.9", true}, // 缺段按 0
		{"2", "1.9.9", true},
	}
	for _, c := range cases {
		if got := versionNewer(c.a, c.b); got != c.want {
			t.Fatalf("versionNewer(%q,%q)=%v want %v", c.a, c.b, got, c.want)
		}
	}
	// JS 同步点：index.html 的 verNewer 必须保持 3 段 +
	// parseInt 前缀数字语义，改一处漏另一处在此报警。
	for _, frag := range []string{
		"function verNewer(a,b)",
		"for(let i=0;i<3;i++)",
		"parseInt(pa[i])||0",
		"parseInt(pb[i])||0",
	} {
		if !strings.Contains(indexHTML, frag) {
			t.Fatalf("index.html verNewer 缺少同步片段 %q", frag)
		}
	}
}

func TestCPUSamplerIndependentPrev(t *testing.T) {
	var a, b cpuSampler
	if _, ok := a.pct(0); ok {
		t.Fatal("首次采样应无基准")
	}
	// b 的首次采样不受 a 已采样影响（各自 prev）。
	if _, ok := b.pct(0); ok {
		t.Fatal("独立 sampler 首次采样应无基准")
	}
	// 间隔太短：minGap 守卫返回 false 但更新基准。
	if _, ok := a.pct(time.Hour); ok {
		t.Fatal("minGap 内应返回 false")
	}
	time.Sleep(20 * time.Millisecond)
	if pct, ok := a.pct(0); !ok || pct < 0 || pct > 100 {
		t.Fatalf("二次采样 pct=%v ok=%v", pct, ok)
	}
	if _, _, ok := readCPUTotals(); !ok {
		t.Fatal("readCPUTotals 应能解析 /proc/stat")
	}
	if _, _, ok := procMem(); !ok {
		t.Fatal("procMem 应能解析 /proc/meminfo")
	}
	if _, ok := procLoadavg(); !ok {
		t.Fatal("procLoadavg 应能解析")
	}
}

func TestReportTriesBounded(t *testing.T) {
	reportMu.Lock()
	old := reportTries
	reportTries = map[string][]time.Time{}
	for i := 0; i < 4100; i++ {
		reportTries[fmt.Sprintf("10.0.%d.%d", i/256, i%256)] =
			[]time.Time{time.Now().Add(-2 * time.Hour)} // 全过期
	}
	reportMu.Unlock()
	defer func() {
		reportMu.Lock()
		reportTries = old
		reportMu.Unlock()
	}()
	if !reportRateOK("1.2.3.4") {
		t.Fatal("过期键扫除后新 IP 应放行")
	}
	reportMu.Lock()
	n := len(reportTries)
	reportMu.Unlock()
	if n > 2 {
		t.Fatalf("过期键未扫除，map 剩 %d", n)
	}
	// 单 IP 上限仍生效。
	for i := 0; i < 25; i++ {
		reportRateOK("5.6.7.8")
	}
	if reportRateOK("5.6.7.8") {
		t.Fatal("单 IP 超 20 次/小时应拒绝")
	}
}

func TestUpdMapSweep(t *testing.T) {
	updMu.Lock()
	old := updMap
	updMap = map[string]*updProgress{}
	stale := time.Now().Add(-2 * time.Hour).Unix()
	for i := 0; i < 200; i++ {
		updMap[fmt.Sprintf("k%d", i)] = &updProgress{Done: true, Updated: stale}
	}
	updMu.Unlock()
	defer func() {
		updMu.Lock()
		updMap = old
		updMu.Unlock()
	}()
	setProgress("new", "c", "s", "", 1, false, "")
	updMu.Lock()
	n := len(updMap)
	updMu.Unlock()
	if n != 1 {
		t.Fatalf("完成超 1 小时条目未扫除，剩 %d", n)
	}
}

func TestSweepAlertMaps(t *testing.T) {
	alertMu.Lock()
	oldLast, oldOver := alertLast, alertOver
	alertLast = map[string]time.Time{}
	alertOver = map[string]time.Time{}
	for i := 0; i < 300; i++ {
		alertLast[fmt.Sprintf("cpu:c%d", i)] = time.Now().Add(-48 * time.Hour)
		alertOver[fmt.Sprintf("mem:c%d", i)] = time.Now().Add(-2 * time.Hour)
	}
	alertLast["cpu:fresh"] = time.Now()
	alertOver["mem:fresh"] = time.Now()
	sweepAlertMapsLocked(time.Now())
	nLast, nOver := len(alertLast), len(alertOver)
	alertLast, alertOver = oldLast, oldOver
	alertMu.Unlock()
	if nLast != 1 || nOver != 1 {
		t.Fatalf("sweep 后 alertLast=%d alertOver=%d，want 1/1", nLast, nOver)
	}
}

func TestAutoUpdateMissing(t *testing.T) {
	list := []containerListItem{
		{Names: []string{"/fbz"}},
		{Names: []string{"/qbittorrent"}},
	}
	got := autoUpdateMissing([]string{"fbz", "gone", "also-gone"}, list)
	if len(got) != 2 || got[0] != "also-gone" || got[1] != "gone" {
		t.Fatalf("missing=%v", got)
	}
	if got := autoUpdateMissing([]string{"fbz"}, list); len(got) != 0 {
		t.Fatalf("missing=%v want empty", got)
	}
}
