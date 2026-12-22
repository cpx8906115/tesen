package main

import (
	"testing"
	"time"
)

func TestDailyTrafficAccumulates(t *testing.T) {
	dataDir = t.TempDir()
	monthMu.Lock()
	monthData, monthLoaded = nil, false
	dayData, dayLoaded = nil, false
	monthMu.Unlock()
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.Local)
	monthAdd("node:x", 1000, 2000, now) // 基线，不计
	monthAdd("node:x", 1600, 2900, now.Add(time.Minute))
	monthAdd("node:x", 100, 100, now.Add(2*time.Minute)) // 计数器重置
	monthMu.Lock()
	rec := dayData["node:x"]["2026-12-22"]
	monthMu.Unlock()
	if rec == nil || rec.Rx != 700 || rec.Tx != 1000 {
		t.Fatalf("daily = %+v, want rx=700 tx=1000", rec)
	}
}

func TestNodeMetaPlanAndBilling(t *testing.T) {
	m := nodeMeta{PlanType: "free", Cost: 16, BillingDays: 365, Country: "us"}
	if err := validateNodeMeta(&m); err != nil {
		t.Fatal(err)
	}
	if m.Cost != 0 || m.RenewCycle != "yearly" || m.Country != "US" || m.planType() != "free" {
		t.Fatalf("meta = %+v", m)
	}
	m2 := nodeMeta{RenewCycle: "monthly", Cost: 5}
	if err := validateNodeMeta(&m2); err != nil {
		t.Fatal(err)
	}
	if m2.BillingDays != 30 || m2.planType() != "paid" {
		t.Fatalf("meta2 = %+v", m2)
	}
}

func TestMonthSinceRecorded(t *testing.T) {
	dataDir = t.TempDir()
	monthMu.Lock()
	monthData, monthLoaded = nil, false
	dayData, dayLoaded = nil, false
	monthMu.Unlock()
	now := time.Date(2026, 12, 22, 14, 0, 0, 0, time.Local)
	_, _, _, since, dateOnly := monthAdd("node:y", 91<<30, 19<<30, now) // 开机累计大，基线不计
	if since != now.Unix() || dateOnly {
		t.Fatalf("since=%d dateOnly=%v, want %d false", since, dateOnly, now.Unix())
	}
	_, rx, tx, since2, _ := monthAdd("node:y", (91<<30)+348<<20, (19<<30)+20<<20, now.Add(time.Hour))
	if rx != 348<<20 || tx != 20<<20 || since2 != since {
		t.Fatalf("month rx=%d tx=%d since=%d", rx, tx, since2)
	}
	// 旧数据无 since：用日统计最早日期近似
	monthMu.Lock()
	monthData["node:old"] = &monthTraffic{Month: "2026-12", Rx: 1, LastRx: 100, LastTx: 100}
	dayData["node:old"] = map[string]*dayTraffic{"2026-12-22": {}}
	monthMu.Unlock()
	_, _, _, since3, dateOnly3 := monthAdd("node:old", 200, 200, now)
	want := time.Date(2026, 12, 22, 0, 0, 0, 0, time.Local).Unix()
	if since3 != want || !dateOnly3 {
		t.Fatalf("old since=%d dateOnly=%v, want %d true", since3, dateOnly3, want)
	}
}
