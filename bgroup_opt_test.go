package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// B8 (2026-12-25): node probe fan-out is cached/singleflight,
// alert notifications are bounded-async and drop on overflow
// instead of stalling the patrol.

func TestProbeNodesCachedSingleflightAndClear(t *testing.T) {
	oldDataDir := dataDir
	dataDir = t.TempDir()
	defer func() { dataDir = oldDataDir }()

	authMu.Lock()
	oldAuth := auth
	auth = &authState{Username: "admin", Salt: "abcd",
		Secret: strings.Repeat("s", 32)}
	authMu.Unlock()
	defer func() {
		authMu.Lock()
		auth = oldAuth
		authMu.Unlock()
	}()
	enc, err := tgEncrypt("node-token")
	if err != nil {
		t.Fatal(err)
	}

	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path != "/agent/status" ||
			r.Header.Get("Authorization") != "Bearer node-token" {
			t.Errorf("unexpected probe %s auth=%q", r.URL.Path,
				r.Header.Get("Authorization"))
		}
		// Hold the probe open briefly so concurrent callers
		// really overlap on the singleflight mutex.
		time.Sleep(50 * time.Millisecond)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"version":"0.7.49","net_rx":1000,"net_tx":2000}`)
	}))
	defer srv.Close()

	snapshot := []node{{ID: "n1", Name: "D4", Addr: srv.URL, TokenEnc: enc}}
	clearNodesProbeCache()
	defer clearNodesProbeCache()

	var wg sync.WaitGroup
	results := make([][]nodeOut, 8)
	for i := range results {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results[i] = probeNodesCached(snapshot)
		}(i)
	}
	wg.Wait()
	if got := hits.Load(); got != 1 {
		t.Fatalf("agent hits = %d, want 1 (singleflight + cache)", got)
	}
	for i, out := range results {
		if len(out) != 1 || !out[0].Online ||
			out[0].Status["version"] != "0.7.49" {
			t.Fatalf("result %d = %+v", i, out)
		}
	}

	// Inside the TTL a further call is served from cache.
	_ = probeNodesCached(snapshot)
	if got := hits.Load(); got != 1 {
		t.Fatalf("agent hits inside TTL = %d, want 1", got)
	}
	if nodesProbeTTL != 4*time.Second {
		t.Fatalf("nodesProbeTTL = %v, want 4s", nodesProbeTTL)
	}

	// Node edits clear the cache: next call probes again.
	clearNodesProbeCache()
	_ = probeNodesCached(snapshot)
	if got := hits.Load(); got != 2 {
		t.Fatalf("agent hits after clear = %d, want 2", got)
	}
}

func TestAlertNotifyBoundedAsyncDrop(t *testing.T) {
	// Fill the semaphore: alertNotify must return immediately
	// (drop + log), never block the alert patrol.
	for i := 0; i < cap(alertNotifySem); i++ {
		alertNotifySem <- struct{}{}
	}
	done := make(chan struct{})
	go func() {
		alertNotify("overflow test")
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("alertNotify blocked on a full queue")
	}
	for i := 0; i < cap(alertNotifySem); i++ {
		<-alertNotifySem
	}

	// With no TG/webhook channel configured the async send is
	// a quick no-op and releases its slot.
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
	alertNotify("async test")
	deadline := time.Now().Add(2 * time.Second)
	for len(alertNotifySem) != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if len(alertNotifySem) != 0 {
		t.Fatal("alertNotify slot not released after send")
	}
	if cap(alertNotifySem) != 4 {
		t.Fatalf("alertNotify bound = %d, want 4", cap(alertNotifySem))
	}
}
