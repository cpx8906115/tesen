package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadJSONLogTail(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "x-json.log")
	var b strings.Builder
	for i := 0; i < 1000; i++ {
		fmt.Fprintf(&b, "{\"log\":\"line-%d\\n\",\"stream\":\"stdout\",\"time\":\"2026-12-22T06:00:00Z\"}\n", i)
	}
	if err := os.WriteFile(p, []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	lines := readJSONLogTail(p, 500)
	if len(lines) != 500 {
		t.Fatalf("want 500 got %d", len(lines))
	}
	if !strings.Contains(lines[0].Text, "line-500") || !strings.Contains(lines[499].Text, "line-999") {
		t.Fatalf("wrong tail: %q ... %q", lines[0].Text, lines[499].Text)
	}
	if got := readJSONLogTail(filepath.Join(dir, "nope.log"), 10); got != nil {
		t.Fatalf("missing file want nil got %v", got)
	}
}

func TestReadLogFileTail(t *testing.T) {
	root := t.TempDir()
	old := dockerLogRoot
	dockerLogRoot = root
	defer func() { dockerLogRoot = old }()
	id := strings.Repeat("a", 64)
	dir := filepath.Join(root, id)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for i := 0; i < 10; i++ {
		fmt.Fprintf(&b, "{\"log\":\"m-%d\\n\",\"stream\":\"stderr\",\"time\":\"2026-12-22T06:00:0%dZ\"}\n", i, i)
	}
	if err := os.WriteFile(filepath.Join(dir, id+"-json.log"), []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	ci := &containerInspect{ID: id, LogPath: "/var/lib/docker/containers/" + id + "/" + id + "-json.log"}
	segs, ok := readLogFileTail(ci, 3)
	if !ok || len(segs) != 3 || !strings.Contains(segs[2].Text, "m-9") {
		t.Fatalf("ok=%v segs=%v", ok, segs)
	}
	lines := parseLogLines(segs)
	if len(lines) != 3 || lines[0].TS == "" {
		t.Fatalf("parse: %+v", lines)
	}
}
