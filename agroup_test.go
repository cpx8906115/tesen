package main

// A组（2026-12-25）回归：发布签名验签、bcrypt 迁移、
// 登录双维限流。
import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func resetSigning(t *testing.T) {
	t.Helper()
	signingMu.Lock()
	signingPriv, signingErr, signingInit = nil, nil, false
	signingMu.Unlock()
	t.Cleanup(func() {
		signingMu.Lock()
		signingPriv, signingErr, signingInit = nil, nil, false
		signingMu.Unlock()
	})
}

func TestSigningRoundTripAndTamper(t *testing.T) {
	old := dataDir
	dataDir = t.TempDir()
	defer func() { dataDir = old }()
	resetSigning(t)

	sha := strings.Repeat("a", 64)
	sig, err := signAgentBin("0.7.48", "tesen-linux-amd64", sha)
	if err != nil {
		t.Fatal(err)
	}
	// 私钥落盘 0600
	info, err := os.Stat(filepath.Join(dataDir, "release-signing.key"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("key perm %o, want 600", info.Mode().Perm())
	}
	// 钉住公钥验签通过
	pub, err := signingPublicKey()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("AGENT_SIGNING_PUBKEY", pub)
	if !verifyAgentSignature("0.7.48", "tesen-linux-amd64", sha, sig) {
		t.Fatal("valid signature rejected")
	}
	// 篡改版本/架构/哈希任一都不过
	if verifyAgentSignature("0.7.49", "tesen-linux-amd64", sha, sig) {
		t.Fatal("version tamper accepted")
	}
	if verifyAgentSignature("0.7.48", "tesen-linux-arm64", sha, sig) {
		t.Fatal("arch tamper accepted")
	}
	if verifyAgentSignature("0.7.48", "tesen-linux-amd64", strings.Repeat("b", 64), sig) {
		t.Fatal("sha tamper accepted")
	}
	// 无签名/乱签名不过
	if verifyAgentSignature("0.7.48", "tesen-linux-amd64", sha, "") {
		t.Fatal("empty signature accepted")
	}
	// 别人的密钥签的不过（未钉住时）
	_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	otherSig := base64.StdEncoding.EncodeToString(
		ed25519.Sign(otherPriv, signingMessage("0.7.48", "tesen-linux-amd64", sha)))
	t.Setenv("AGENT_SIGNING_PUBKEY", "")
	if verifyAgentSignature("0.7.48", "tesen-linux-amd64", sha, otherSig) {
		t.Fatal("foreign signature accepted without pin")
	}
	// 内嵌公钥是合法 ed25519 公钥
	raw, err := base64.StdEncoding.DecodeString(embeddedSigningPubKeyB64)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		t.Fatalf("embedded pubkey invalid: %v", err)
	}
}

func TestBcryptMigrationVerify(t *testing.T) {
	// 旧格式账号可校验（登录后透明重哈希在 handler 里）
	legacy := &authState{Username: "admin", Salt: "abcd", Secret: strings.Repeat("s", 32)}
	legacy.Hash = hashPw(legacy.Salt, "password123")
	if !verifyPw(legacy, "password123") {
		t.Fatal("legacy password rejected")
	}
	if verifyPw(legacy, "wrong") {
		t.Fatal("legacy wrong password accepted")
	}
	if !validStoredHash(legacy) {
		t.Fatal("legacy hash should import")
	}
	// bcrypt 新格式
	h, err := hashPwBcrypt("password123")
	if err != nil {
		t.Fatal(err)
	}
	if !isBcryptHash(h) {
		t.Fatalf("not bcrypt: %q", h[:7])
	}
	modern := &authState{Username: "admin", Salt: "abcd", Hash: h, Secret: strings.Repeat("s", 32)}
	if !verifyPw(modern, "password123") || verifyPw(modern, "wrong") {
		t.Fatal("bcrypt verify broken")
	}
	if !validStoredHash(modern) {
		t.Fatal("bcrypt hash should import")
	}
	// 垃圾哈希拒绝导入
	bad := &authState{Hash: "zzzz", Salt: "x", Secret: strings.Repeat("s", 32)}
	if validStoredHash(bad) {
		t.Fatal("garbage hash accepted")
	}
	if verifyPw(nil, "x") {
		t.Fatal("nil auth accepted")
	}
}

func TestLoginLimiterUsernameDimension(t *testing.T) {
	loginMu.Lock()
	loginFails = map[string][]time.Time{}
	loginMu.Unlock()
	// 同用户名换 IP 累计锁定
	for i := 0; i < 10; i++ {
		loginRecordFailure("192.0.2."+string(rune('1'+i%3)), "Admin")
	}
	if !loginLocked("198.51.100.9", "admin") {
		t.Fatal("username dimension should lock across IPs")
	}
	// 同 IP 换用户名累计锁定
	loginMu.Lock()
	loginFails = map[string][]time.Time{}
	loginMu.Unlock()
	for i := 0; i < 10; i++ {
		loginRecordFailure("192.0.2.1", "user"+string(rune('a'+i)))
	}
	if !loginLocked("192.0.2.1", "someone-else") {
		t.Fatal("IP dimension should lock across usernames")
	}
	// 成功清两维
	loginClear("192.0.2.1", "usera")
	if loginLocked("192.0.2.1", "usera") {
		t.Fatal("clear should unlock")
	}
}
