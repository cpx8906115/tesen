package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAtomicWriteAndBakRecovery(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "auth.json")
	if err := atomicWriteFile(path, []byte(`{"v":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := atomicWriteFile(path, []byte(`{"v":2}`), 0o600); err != nil {
		t.Fatal(err)
	}
	bak, err := os.ReadFile(path + ".bak")
	if err != nil || string(bak) != `{"v":1}` {
		t.Fatalf("bak = %q, %v", bak, err)
	}
	// 主文件写坏 -> 回退 .bak
	if err := os.WriteFile(path, []byte(`{"v":`), 0o600); err != nil {
		t.Fatal(err)
	}
	raw, recovered, err := readStateFile(path)
	if err != nil || !recovered || string(raw) != `{"v":1}` {
		t.Fatalf("raw=%q recovered=%v err=%v", raw, recovered, err)
	}
	// 主+.bak 都坏 -> 报错（auth 据此锁定 setup）
	_ = os.WriteFile(path+".bak", []byte(`bad`), 0o600)
	if _, _, err := readStateFile(path); err == nil {
		t.Fatal("expected corrupt error")
	}
}

func TestInstallCodeSingleUse(t *testing.T) {
	old := dataDir
	dataDir = t.TempDir()
	defer func() { dataDir = old }()
	code, err := issueInstallCode()
	if err != nil {
		t.Fatal(err)
	}
	if consumeInstallCode("wrong-code-wrong-code") {
		t.Fatal("wrong code accepted")
	}
	if !consumeInstallCode(code) {
		t.Fatal("valid code rejected")
	}
	if consumeInstallCode(code) {
		t.Fatal("code reused")
	}
}

func TestVerifyAgentBinMismatch(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("AGENT_BIN_DIR", dir)
	// 旧版二进制（不含当前版本串）应判不一致
	if err := os.WriteFile(filepath.Join(dir, "tesen-linux-arm64"), []byte("tesen 0.0.1 old"), 0o755); err != nil {
		t.Fatal(err)
	}
	if st := verifyAgentBin("linux", "arm64"); st.OK || !st.Present {
		t.Fatalf("old bin judged ok: %+v", st)
	}
	if err := os.WriteFile(filepath.Join(dir, "tesen-darwin-arm64"), []byte("tesen "+version), 0o755); err != nil {
		t.Fatal(err)
	}
	if st := verifyAgentBin("darwin", "arm64"); !st.OK {
		t.Fatalf("current bin judged bad: %+v", st)
	}
	if st := verifyAgentBin("darwin", "amd64"); st.Present || st.OK {
		t.Fatalf("missing bin: %+v", st)
	}
}
