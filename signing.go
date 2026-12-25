package main

// Agent 发布签名（A组 2026-12-25）：主节点用 ed25519 私钥对
// (版本 + 二进制名 + SHA256) 签名，Agent 自更新与一键安装脚本
// 验签后才执行。此前二进制与 SHA256 同走 http 通道，中间人可
// 同时替换两者，Agent 又以 root 运行。
//
// 密钥：私钥在主节点数据目录 release-signing.key（0600，
// PKCS8 PEM，绝不进 git/镜像）。主节点首次启动若无私钥则
// 自动生成一对（自托管实例开箱可用）；安装脚本把当时主节点
// 的公钥写入 Agent 环境文件 AGENT_SIGNING_PUBKEY 钉住，之后
// 自更新验签认「内嵌公钥或钉住公钥」任一。内嵌公钥对应
// 官方主节点的私钥，存量节点（无钉住公钥）靠它升级。
//
// 私钥丢失的恢复：主节点删掉/换新 release-signing.key 后，
// 已装 Agent 因验签不过会拒绝自更新（不会装未签名版）；
// 在各节点重跑一次新版安装命令即可钉住新公钥，之后恢复
// 自动更新。切勿把私钥放进镜像或仓库。
import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// embeddedSigningPubKeyB64：官方主节点发布公钥（ed25519 原始
// 32 字节 base64）。指纹 SHA256 见 signingPubKeyFingerprint。
const embeddedSigningPubKeyB64 = "61IIJGcDCggsL2xxvSKbdiy8EocFd9i/u/ZFk6Lqki4="

func signingKeyPath() string { return filepath.Join(dataDir, "release-signing.key") }

// signingMessage 是被签名的规范串：版本+名+哈希绑定，防把
// 旧版/异架构的签名挪用到新版。
func signingMessage(ver, name, sha256Hex string) []byte {
	return []byte("tesen-agent-v1\n" + ver + "\n" + name + "\n" +
		strings.ToLower(sha256Hex) + "\n")
}

var (
	signingMu   sync.Mutex
	signingPriv ed25519.PrivateKey
	signingErr  error
	signingInit bool
)

// loadSigningKey 读取（或首次生成）主节点签名私钥。
// 生成只发生在主节点模式的数据目录；Agent 模式不调用。
func loadSigningKey() (ed25519.PrivateKey, error) {
	signingMu.Lock()
	defer signingMu.Unlock()
	if signingInit {
		return signingPriv, signingErr
	}
	signingInit = true
	raw, err := os.ReadFile(signingKeyPath())
	if err == nil {
		block, _ := pem.Decode(raw)
		if block == nil {
			signingErr = fmt.Errorf("签名私钥 %s 不是 PEM，请修复或删除后重启（删除会生成新钥，已装 Agent 需重跑安装命令）", signingKeyPath())
			return nil, signingErr
		}
		key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			signingErr = fmt.Errorf("签名私钥解析失败: %w", err)
			return nil, signingErr
		}
		priv, ok := key.(ed25519.PrivateKey)
		if !ok {
			signingErr = fmt.Errorf("签名私钥不是 ed25519")
			return nil, signingErr
		}
		signingPriv = priv
		return signingPriv, nil
	}
	if !os.IsNotExist(err) {
		signingErr = err
		return nil, signingErr
	}
	// 首次启动：生成并落盘 0600。O_EXCL 防并发双写。
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		signingErr = err
		return nil, signingErr
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		signingErr = err
		return nil, signingErr
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		signingErr = err
		return nil, signingErr
	}
	f, err := os.OpenFile(signingKeyPath(), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		signingErr = err
		return nil, signingErr
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if _, err := f.Write(pemBytes); err != nil {
		f.Close()
		signingErr = err
		return nil, signingErr
	}
	if err := f.Close(); err != nil {
		signingErr = err
		return nil, signingErr
	}
	signingPriv = priv
	log.Printf("已生成 Agent 发布签名密钥 %s（公钥指纹 SHA256 %s）；请备份该文件，丢失后已装 Agent 需重跑安装命令",
		signingKeyPath(), signingPubKeyFingerprint(pub))
	return signingPriv, nil
}

func signingPubKeyFingerprint(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:])
}

// signingPublicKey 返回主节点当前签名公钥（base64 原始字节）。
func signingPublicKey() (string, error) {
	priv, err := loadSigningKey()
	if err != nil {
		return "", err
	}
	pub := priv.Public().(ed25519.PublicKey)
	return base64.StdEncoding.EncodeToString(pub), nil
}

// signingPublicKeyPEM 返回公钥 PEM（安装脚本给 openssl 用）。
func signingPublicKeyPEM() (string, error) {
	priv, err := loadSigningKey()
	if err != nil {
		return "", err
	}
	der, err := x509.MarshalPKIXPublicKey(priv.Public())
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), nil
}

// signAgentBin 对某架构二进制的 (版本,名,SHA256) 签名，返回
// base64 签名。主节点下发时现签（私钥不出主节点）。
func signAgentBin(ver, name, sha256Hex string) (string, error) {
	priv, err := loadSigningKey()
	if err != nil {
		return "", err
	}
	sig := ed25519.Sign(priv, signingMessage(ver, name, sha256Hex))
	return base64.StdEncoding.EncodeToString(sig), nil
}

// verifyAgentSignature：Agent 侧验签。认内嵌公钥或安装时
// 钉住的 AGENT_SIGNING_PUBKEY（base64 原始 32 字节）。
func verifyAgentSignature(ver, name, sha256Hex, sigB64 string) bool {
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(sigB64))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return false
	}
	msg := signingMessage(ver, name, sha256Hex)
	for _, pubB64 := range []string{embeddedSigningPubKeyB64, os.Getenv("AGENT_SIGNING_PUBKEY")} {
		pubB64 = strings.TrimSpace(pubB64)
		if pubB64 == "" {
			continue
		}
		pub, err := base64.StdEncoding.DecodeString(pubB64)
		if err != nil || len(pub) != ed25519.PublicKeySize {
			continue
		}
		if ed25519.Verify(ed25519.PublicKey(pub), msg, sig) {
			return true
		}
	}
	return false
}
