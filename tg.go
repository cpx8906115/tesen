// 本文件：Telegram Bot 指令控制（独立 bot、独立令牌，
// 令牌 AES-GCM 加密存储不回显；只认绑定账号，绑定码在设置页生成）。
// 未配置令牌时功能关闭、不报错。
package main

// Telegram Bot command control (independent bot, own token —
// no conflict with Tesea's bot). Token AES-GCM encrypted at
// rest (key derived from admin auth secret), never echoed.
// Only the bound chat id is obeyed; binding via one-time
// code shown in the 8420 settings page: /bind <code>.
// No token configured = feature off, no errors.

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// tgConfig：Telegram 配置（加密令牌/绑定账号）
type tgConfig struct {
	TokenEnc string `json:"token_enc,omitempty"`
	BotName  string `json:"bot_name,omitempty"`
	ChatID   int64  `json:"chat_id,omitempty"`
	// UserID is the binder's from.id; in a group only that user
	// is obeyed, not everyone in the chat (P3).
	UserID        int64  `json:"user_id,omitempty"`
	Username      string `json:"username,omitempty"`
	BindHash      string `json:"bind_hash,omitempty"`
	BindExpiry    int64  `json:"bind_expiry,omitempty"`
	BindFails     int    `json:"bind_fails,omitempty"`
	BindLockUntil int64  `json:"bind_lock_until,omitempty"`
	Offset        int64  `json:"offset,omitempty"`
}

var (
	tgMu     sync.Mutex
	tgCfg    tgConfig
	tgToken  string // decrypted, memory only
	tgGen    int    // poller generation; bump restarts poller
	tgPendMu sync.Mutex
	tgPend   = map[string]tgPending{}
)

// tgPending：待确认的 TG 操作（二次确认按钮）
type tgPending struct {
	Action string
	Name   string
	ID     string
	Names  []string // update_all targets
	Expiry time.Time
}

// tgFile：TG 配置文件路径
func tgFile() string { return filepath.Join(dataDir, "tg.json") }

// tgKey：派生 TG 令牌加密密钥
func tgKey() ([]byte, error) {
	authMu.Lock()
	defer authMu.Unlock()
	if auth == nil || auth.Secret == "" {
		return nil, fmt.Errorf("管理员密码未设置")
	}
	// Legacy key-derivation label kept from the tesea-docker era so the
	// already-stored bot token still decrypts after the Tesen rename.
	k := sha256.Sum256([]byte("tesea-docker-tg\x00" + auth.Secret))
	return k[:], nil
}

// tgEncrypt：AES-GCM 加密 TG 令牌
func tgEncrypt(plain string) (string, error) {
	key, err := tgKey()
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(gcm.Seal(nonce, nonce, []byte(plain), nil)), nil
}

// tgDecrypt：解密 TG 令牌
func tgDecrypt(enc string) (string, error) {
	key, err := tgKey()
	if err != nil {
		return "", err
	}
	raw, err := base64.StdEncoding.DecodeString(enc)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(raw) < gcm.NonceSize() {
		return "", fmt.Errorf("密文损坏")
	}
	plain, err := gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], nil)
	return string(plain), err
}

// saveTGLocked：保存 TG 配置（调用方持锁）
func saveTGLocked() error {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return err
	}
	raw, _ := json.MarshalIndent(tgCfg, "", "  ")
	return atomicWriteFile(tgFile(), raw, 0o600)
}

// loadTG：加载 TG 配置
func loadTG() {
	raw, _, err := readStateFile(tgFile())
	if err != nil {
		return
	}
	tgMu.Lock()
	defer tgMu.Unlock()
	if json.Unmarshal(raw, &tgCfg) == nil && tgCfg.TokenEnc != "" {
		if tok, err := tgDecrypt(tgCfg.TokenEnc); err == nil {
			tgToken = tok
		} else {
			log.Printf("tg: token 解密失败，功能关闭")
		}
	}
}

// ---------- Telegram API (token never logged) ----------
// tgClient：Telegram API HTTP 客户端
var tgClient = &http.Client{Timeout: 40 * time.Second}

// tgCall：调用 Telegram API（令牌不进日志）
func tgCall(ctx context.Context, method string, payload any, out any) error {
	tgMu.Lock()
	tok := tgToken
	tgMu.Unlock()
	if tok == "" {
		return fmt.Errorf("未配置 bot token")
	}
	return tgCallWith(ctx, tok, method, payload, out)
}

// tgCallWith：用指定令牌调用 Telegram API（保存前验证）
func tgCallWith(ctx context.Context, tok, method string, payload any, out any) error {
	raw, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(ctx, "POST",
		"https://api.telegram.org/bot"+tok+"/"+method, bytes.NewReader(raw))
	if err != nil {
		return fmt.Errorf("tg 请求构造失败")
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := tgClient.Do(req)
	if err != nil {
		return fmt.Errorf("tg 网络错误") // err would embed token URL
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	var env struct {
		OK          bool            `json:"ok"`
		Description string          `json:"description"`
		Result      json.RawMessage `json:"result"`
	}
	if json.Unmarshal(body, &env) != nil || !env.OK {
		return fmt.Errorf("tg %s 失败: %s", method, env.Description)
	}
	if out != nil {
		return json.Unmarshal(env.Result, out)
	}
	return nil
}

// tgSend：发送 TG 消息（可带按钮）
func tgSend(chatID int64, text string, keyboard any) {
	if runes := []rune(text); len(runes) > 3900 {
		text = string(runes[len(runes)-3900:])
	}
	payload := map[string]any{"chat_id": chatID, "text": text}
	if keyboard != nil {
		payload["reply_markup"] = keyboard
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := tgCall(ctx, "sendMessage", payload, nil); err != nil {
		log.Printf("tg: 发送失败: %v", err)
	}
}

// notifyTG is hooked into notify(): update notices also go to TG.
// notifyTG：把通知同步发到 TG
func notifyTG(text string) {
	tgMu.Lock()
	chatID, tok := tgCfg.ChatID, tgToken
	tgMu.Unlock()
	if tok == "" || chatID == 0 {
		return
	}
	tgSend(chatID, text, nil)
}

// Dockter-parity command menu (registered via setMyCommands).
// tgCommands：TG 指令菜单（与 Dockter 对齐）
var tgCommands = []map[string]string{
	{"command": "dockter", "description": "Docker 管理"},
	{"command": "lets_update", "description": "Let's Update"},
	{"command": "check_update_all", "description": "检查所有容器更新"},
	{"command": "docker", "description": "Docker 助手"},
	{"command": "search", "description": "搜索容器日志（格式：搜索 容器名 过滤词 或 容器名日志 搜索词）"},
	{"command": "get_userid", "description": "获取当前用户 ID"},
	{"command": "get_version", "description": "获取当前版本"},
	{"command": "logs", "description": "获取最新的 50 行日志"},
	{"command": "restart", "description": "重启 Tesen"},
}

// tgRegisterCommands：向 Telegram 注册指令菜单
func tgRegisterCommands() {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := tgCall(ctx, "setMyCommands", map[string]any{"commands": tgCommands}, nil); err != nil {
		log.Printf("tg: 命令菜单注册失败: %v", err)
	}
}

// tgHelpText：TG 帮助文案
const tgHelpText = "指令：\n/dockter Docker 管理\n/lets_update Let's Update\n/check_update_all 检查所有容器更新\n/docker Docker 助手\n/search <容器> <过滤词> 搜索容器日志\n/get_userid 获取当前用户 ID\n/get_version 获取当前版本\n/logs [容器] 最新 50 行日志\n/restart [容器] 重启（无参数=重启 Tesen 自身）\n/status 容器状态\n/cpu CPU 上限合计\n/update 检查镜像更新\n/start <容器>\n/stop <容器>"

// ---------- poller ----------
// tgPollLoop：TG 消息轮询循环
func tgPollLoop() {
	registeredGen := -1
	for {
		tgMu.Lock()
		tok, gen, offset := tgToken, tgGen, tgCfg.Offset
		tgMu.Unlock()
		if tok == "" {
			time.Sleep(10 * time.Second)
			continue
		}
		if registeredGen != gen {
			registeredGen = gen
			tgRegisterCommands()
		}
		var updates []tgUpdate
		ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
		err := tgCallWith(ctx, tok, "getUpdates", map[string]any{
			"offset": offset, "timeout": 25,
			"allowed_updates": []string{"message", "callback_query"},
		}, &updates)
		cancel()
		tgMu.Lock()
		stale := gen != tgGen
		tgMu.Unlock()
		if stale {
			continue
		}
		if err != nil {
			log.Printf("tg: 轮询失败，退避: %v", err)
			time.Sleep(15 * time.Second)
			continue
		}
		for _, u := range updates {
			tgMu.Lock()
			if u.UpdateID >= tgCfg.Offset {
				tgCfg.Offset = u.UpdateID + 1
				_ = saveTGLocked()
			}
			tgMu.Unlock()
			tgHandle(u)
		}
	}
}

// tgUpdate：Telegram 更新事件结构
type tgUpdate struct {
	UpdateID int64 `json:"update_id"`
	Message  *struct {
		Text string `json:"text"`
		Chat struct {
			ID int64 `json:"id"`
		} `json:"chat"`
		From struct {
			ID       int64  `json:"id"`
			Username string `json:"username"`
		} `json:"from"`
	} `json:"message"`
	Callback *struct {
		ID   string `json:"id"`
		Data string `json:"data"`
		From struct {
			ID int64 `json:"id"`
		} `json:"from"`
		Message struct {
			Chat struct {
				ID int64 `json:"id"`
			} `json:"chat"`
		} `json:"message"`
	} `json:"callback_query"`
}

// tgBoundChat：已绑定的 TG 会话 ID
func tgBoundChat() int64 {
	tgMu.Lock()
	defer tgMu.Unlock()
	return tgCfg.ChatID
}

// tgAuthorized: bound chat AND bound user (group-safe, P3).
// Legacy private-chat bindings without user_id adopt the sender;
// legacy group bindings must rebind.
// tgAuthorized：判断 TG 发送者是否为绑定账号本人（群里也只认本人）
func tgAuthorized(chatID, userID int64) bool {
	tgMu.Lock()
	defer tgMu.Unlock()
	if tgCfg.ChatID == 0 || chatID != tgCfg.ChatID {
		return false
	}
	if tgCfg.UserID != 0 {
		return userID == tgCfg.UserID
	}
	if chatID < 0 {
		return false // group without recorded binder: rebind
	}
	tgCfg.UserID = userID
	_ = saveTGLocked()
	return true
}

// tgHandle：处理 TG 指令消息
func tgHandle(u tgUpdate) {
	if u.Callback != nil {
		tgHandleCallback(u)
		return
	}
	if u.Message == nil {
		return
	}
	chatID := u.Message.Chat.ID
	text := strings.TrimSpace(u.Message.Text)
	fields := strings.Fields(text)
	if len(fields) == 0 {
		return
	}
	cmd := strings.ToLower(strings.SplitN(fields[0], "@", 2)[0])

	// binding flow (only when unbound)
	if tgBoundChat() == 0 {
		if cmd == "/bind" && len(fields) == 2 {
			sum := sha256.Sum256([]byte(fields[1]))
			tgMu.Lock()
			now := time.Now().Unix()
			locked := now < tgCfg.BindLockUntil
			ok := !locked && tgCfg.BindHash != "" &&
				subtle.ConstantTimeCompare([]byte(hex.EncodeToString(sum[:])), []byte(tgCfg.BindHash)) == 1 &&
				now < tgCfg.BindExpiry
			if ok {
				tgCfg.ChatID = chatID
				tgCfg.UserID = u.Message.From.ID
				tgCfg.Username = u.Message.From.Username
				tgCfg.BindHash, tgCfg.BindExpiry = "", 0
				tgCfg.BindFails, tgCfg.BindLockUntil = 0, 0
				_ = saveTGLocked()
			} else if !locked {
				// Failure counting + lockout (P1-4): 5 wrong
				// codes lock binding for 10 minutes and burn
				// the current code.
				tgCfg.BindFails++
				if tgCfg.BindFails >= 5 {
					tgCfg.BindLockUntil = now + 600
					tgCfg.BindHash, tgCfg.BindExpiry = "", 0
				}
				_ = saveTGLocked()
			}
			justLocked := !ok && !locked && tgCfg.BindLockUntil > now
			tgMu.Unlock()
			switch {
			case ok:
				tgSend(chatID, "✅ 已绑定。发送 /help 查看指令。", nil)
			case locked:
				tgSend(chatID, "绑定尝试过多，已锁定，请 10 分钟后再试（或在 8420 设置页重新生成验证码解锁）。", nil)
			case justLocked:
				tgSend(chatID, "验证码错误次数过多，绑定已锁定 10 分钟，当前验证码作废。", nil)
			default:
				tgSend(chatID, "验证码不对或已过期，请在 8420 设置页重新生成。", nil)
			}
			return
		}
		if cmd == "/get_userid" {
			tgSend(chatID, tgUserIDText(u), nil)
			return
		}
		if cmd == "/get_version" {
			tgSend(chatID, tgVersionText(), nil)
			return
		}
		if cmd == "/start" || cmd == "/help" {
			tgSend(chatID, "未绑定。请在 Tesen 设置页生成验证码后发送：/bind 验证码", nil)
		}
		return
	}
	if !tgAuthorized(chatID, u.Message.From.ID) {
		return // only the bound user, even inside a group
	}

	// Dockter plain-text log search: "<容器名>日志 <搜索词>"
	if !strings.HasPrefix(cmd, "/") && strings.HasSuffix(fields[0], "日志") && len(fields) >= 2 {
		name := strings.TrimSuffix(fields[0], "日志")
		tgSend(chatID, tgSearchLogsText(name, strings.Join(fields[1:], " ")), nil)
		return
	}

	switch cmd {
	case "/help":
		tgSend(chatID, tgHelpText, nil)
	case "/dockter":
		tgSend(chatID, "🐳 Docker 管理（Tesen "+version+"）", tgPanelKeyboard())
	case "/docker":
		tgSend(chatID, "🤖 Docker 助手", tgPanelKeyboard())
	case "/lets_update", "/check_update_all", "/update":
		tgSend(chatID, "🔍 正在检查所有容器的更新状态…", nil)
		go tgCheckUpdates(chatID)
	case "/search":
		// /search <容器> <过滤词…> or /search 搜索 <容器> <过滤词…>
		args := fields[1:]
		if len(args) > 0 && args[0] == "搜索" {
			args = args[1:]
		}
		if len(args) < 2 {
			tgSend(chatID, "用法：/search <容器> <过滤词>（或直接发：容器名日志 搜索词）", nil)
			return
		}
		tgSend(chatID, tgSearchLogsText(args[0], strings.Join(args[1:], " ")), nil)
	case "/get_userid":
		tgSend(chatID, tgUserIDText(u), nil)
	case "/get_version":
		tgSend(chatID, tgVersionText(), nil)
	case "/status":
		tgSend(chatID, tgStatusText(), nil)
	case "/cpu":
		tgSend(chatID, tgCPUText(), nil)
	case "/logs":
		target, tail := selfName, "50"
		if len(fields) >= 2 {
			target = fields[1]
		}
		if len(fields) > 2 {
			if n, err := strconv.Atoi(fields[2]); err == nil && n > 0 && n <= 200 {
				tail = strconv.Itoa(n)
			}
		}
		tgSend(chatID, tgLogsText(target, tail), nil)
	case "/start", "/stop", "/restart":
		target := ""
		if len(fields) >= 2 {
			target = fields[1]
		}
		if target == "" {
			switch cmd {
			case "/start":
				tgSend(chatID, tgHelpText, nil)
				return
			case "/stop":
				tgSend(chatID, "用法：/stop <容器>", nil)
				return
			case "/restart":
				target = selfName // Dockter parity: restart self
			}
		}
		action := strings.TrimPrefix(cmd, "/")
		id, name, err := resolveContainer(target)
		if err != nil {
			tgSend(chatID, err.Error(), nil)
			return
		}
		key := randHex(6)
		tgPendMu.Lock()
		tgPend[key] = tgPending{Action: action, Name: name, ID: id, Expiry: time.Now().Add(2 * time.Minute)}
		tgPendMu.Unlock()
		warn := ""
		if name == selfName {
			warn = "\n⚠️ 这是 Tesen 自身，重启期间 TG 控制短暂断开，重启后自动恢复轮询。"
		}
		if name == "Tesea" {
			warn = "\n⚠️ 这是 Tesea 主应用。"
		}
		kb := map[string]any{"inline_keyboard": [][]map[string]string{
			{{"text": "✅ 确认" + actionLabel(action), "callback_data": "act:" + key},
				{"text": "取消", "callback_data": "cancel:" + key}},
		}}
		tgSend(chatID, fmt.Sprintf("确认对容器 %s 执行 %s？%s", name, actionLabel(action), warn), kb)
	default:
		tgSend(chatID, "未知指令，/help 查看。", nil)
	}
}

// tgUserIDText：生成 /get_userid 回复
func tgUserIDText(u tgUpdate) string {
	return fmt.Sprintf("用户 ID：%d\nChat ID：%d\n用户名：@%s",
		u.Message.From.ID, u.Message.Chat.ID, u.Message.From.Username)
}

// tgVersionText：生成 /get_version 回复
func tgVersionText() string {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var v struct {
		Version string `json:"Version"`
	}
	if err := dockerJSON(ctx, "GET", "/version", nil, &v); err != nil || v.Version == "" {
		return fmt.Sprintf("Tesen %s\nDocker 版本读取失败（Docker 不可达）", version)
	}
	return fmt.Sprintf("Tesen %s\nDocker %s", version, v.Version)
}

// tgPanelKeyboard：生成 TG 管理面板按钮
func tgPanelKeyboard() map[string]any {
	return map[string]any{"inline_keyboard": [][]map[string]string{
		{{"text": "📦 容器状态", "callback_data": "panel:status"},
			{"text": "🔄 检查更新", "callback_data": "panel:check"}},
		{{"text": "🧮 CPU 合计", "callback_data": "panel:cpu"},
			{"text": "📜 容器日志", "callback_data": "panel:logs"}},
		{{"text": "ℹ️ 版本", "callback_data": "panel:version"},
			{"text": "❓ 指令帮助", "callback_data": "panel:help"}},
	}}
}

// tgCheckUpdates: container-level update check with
// Dockter-style 更新全部 / 更新 <容器> inline buttons.
// tgCheckUpdates：TG 检查更新并给出更新按钮
func tgCheckUpdates(chatID int64) {
	rec := &fakeRW{header: http.Header{}}
	req, _ := http.NewRequest("POST", "/api/images/check-updates", nil)
	apiCheckUpdates(rec, req)
	if rec.code != 200 {
		// Docker unreachable must never read as "已是最新" (P2-7).
		tgSend(chatID, "❌ 检查更新失败：Docker 不可达或镜像列表读取失败，请稍后再试", nil)
		return
	}
	var out struct {
		Results []struct {
			Ref    string `json:"ref"`
			Status string `json:"status"`
			Detail string `json:"detail"`
		} `json:"results"`
	}
	_ = json.Unmarshal(rec.body.Bytes(), &out)
	updatable := map[string]bool{}
	var skipped, unknown []string
	latest := 0
	for _, r := range out.Results {
		switch r.Status {
		case "update":
			updatable[r.Ref] = true
		case "latest":
			latest++
		case "skipped":
			skipped = append(skipped, r.Ref)
		case "unknown":
			unknown = append(unknown, r.Ref+"（"+r.Detail+"）")
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	var list []containerListItem
	if err := dockerJSON(ctx, "GET", "/containers/json?all=1", nil, &list); err != nil {
		tgSend(chatID, "❌ 容器列表读取失败", nil)
		return
	}
	var names []string
	for _, c := range list {
		name := containerName(c)
		if updatable[c.Image] && name != selfName {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	if len(names) == 0 {
		msg := fmt.Sprintf("✅ 无可用更新：%d 个远程镜像已是最新", latest)
		if len(skipped) > 0 {
			msg += fmt.Sprintf("；跳过 %d 个本地构建镜像（无远程仓库）：%s", len(skipped), strings.Join(skipped, "、"))
		}
		if len(unknown) > 0 {
			msg += fmt.Sprintf("；%d 个远程查询失败：%s", len(unknown), strings.Join(unknown, "、"))
		}
		tgSend(chatID, msg, nil)
		return
	}
	rows := [][]map[string]string{}
	allKey := randHex(6)
	tgPendMu.Lock()
	tgPend[allKey] = tgPending{Action: "update_all", Names: names, Expiry: time.Now().Add(10 * time.Minute)}
	for _, n := range names {
		k := randHex(6)
		tgPend[k] = tgPending{Action: "update_one", Name: n, Expiry: time.Now().Add(10 * time.Minute)}
		rows = append(rows, []map[string]string{{"text": "更新 " + n, "callback_data": "upd:" + k}})
	}
	tgPendMu.Unlock()
	rows = append([][]map[string]string{{{"text": "🔄 更新全部", "callback_data": "upd:" + allKey}}}, rows...)
	tgSend(chatID, fmt.Sprintf("🆕 以下容器有可用更新（共 %d 个）：\n%s",
		len(names), strings.Join(names, "\n")),
		map[string]any{"inline_keyboard": rows})
}

// tgRunUpdates pulls + recreates each target, reporting per container.
// tgRunUpdates：TG 执行更新（逐个拉取重建并汇报）
func tgRunUpdates(chatID int64, names []string) {
	tgSend(chatID, fmt.Sprintf("🔄 正在更新 %d 个容器，请稍候…", len(names)), nil)
	var done, failed []string
	for _, name := range names {
		if name == selfName {
			failed = append(failed, name+"（自身不能重建）")
			continue
		}
		id, _, err := resolveContainer(name)
		if err != nil {
			failed = append(failed, name)
			continue
		}
		rec := &fakeRW{header: http.Header{}}
		req, _ := http.NewRequest("POST", "/api/containers/"+id+"/recreate", nil)
		req.SetPathValue("id", id)
		apiContainerRecreate(rec, req)
		if rec.code == 200 {
			done = append(done, name)
			tgSend(chatID, "✅ "+name+" 更新成功", nil)
		} else {
			failed = append(failed, name)
			var e struct {
				Error string `json:"error"`
			}
			_ = json.Unmarshal(rec.body.Bytes(), &e)
			tgSend(chatID, "❌ "+name+" 更新失败："+e.Error, nil)
		}
	}
	tgSend(chatID, fmt.Sprintf("更新完成：成功 %d（%s），失败 %d（%s）",
		len(done), strings.Join(done, "、"), len(failed), strings.Join(failed, "、")), nil)
}

// tgSearchLogsText：TG 搜索容器日志
func tgSearchLogsText(q, term string) string {
	id, name, err := resolveContainer(q)
	if err != nil {
		return err.Error()
	}
	rec := &fakeRW{header: http.Header{}}
	req, _ := http.NewRequest("GET", "/api/containers/"+id+"/logs?tail=500", nil)
	req.SetPathValue("id", id)
	apiContainerLogs(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.body.Bytes(), &out)
	logs, _ := out["logs"].(string)
	if logs == "" {
		return name + " 无日志"
	}
	var hits []string
	for _, line := range strings.Split(logs, "\n") {
		if strings.Contains(strings.ToLower(line), strings.ToLower(term)) {
			hits = append(hits, line)
		}
	}
	if len(hits) == 0 {
		return fmt.Sprintf("%s 最近 500 行日志里没有「%s」", name, term)
	}
	if len(hits) > 50 {
		hits = hits[len(hits)-50:]
	}
	return fmt.Sprintf("%s 日志搜索「%s」命中 %d 行（显示最后 %d）：\n%s",
		name, term, len(hits), len(hits), strings.Join(hits, "\n"))
}

// actionLabel：容器操作中文标签
func actionLabel(a string) string {
	switch a {
	case "start":
		return "启动"
	case "stop":
		return "停止"
	case "restart":
		return "重启"
	}
	return a
}

// tgHandleCallback：处理 TG 按钮回调（二次确认）
func tgHandleCallback(u tgUpdate) {
	cb := u.Callback
	chatID := cb.Message.Chat.ID
	answer := func(text string) {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		_ = tgCall(ctx, "answerCallbackQuery", map[string]any{
			"callback_query_id": cb.ID, "text": text}, nil)
	}
	if !tgAuthorized(chatID, cb.From.ID) {
		answer("未绑定账号")
		return
	}
	kind, key, _ := strings.Cut(cb.Data, ":")
	if kind == "panel" {
		answer("")
		switch key {
		case "status":
			tgSend(chatID, tgStatusText(), nil)
		case "cpu":
			tgSend(chatID, tgCPUText(), nil)
		case "check":
			tgSend(chatID, "🔍 正在检查所有容器的更新状态…", nil)
			go tgCheckUpdates(chatID)
		case "version":
			tgSend(chatID, tgVersionText(), nil)
		case "help":
			tgSend(chatID, tgHelpText, nil)
		case "logs":
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			var list []containerListItem
			if err := dockerJSON(ctx, "GET", "/containers/json?all=1", nil, &list); err != nil {
				tgSend(chatID, "❌ 容器列表读取失败", nil)
				return
			}
			var rows [][]map[string]string
			for _, c := range list {
				if len(c.Names) == 0 {
					continue
				}
				n := strings.TrimPrefix(c.Names[0], "/")
				rows = append(rows, []map[string]string{{"text": "📜 " + n, "callback_data": "log:" + n}})
			}
			tgSend(chatID, "选容器看最新 50 行日志：",
				map[string]any{"inline_keyboard": rows})
		}
		return
	}
	if kind == "log" {
		answer("")
		tgSend(chatID, tgLogsText(key, "50"), nil)
		return
	}
	tgPendMu.Lock()
	p, ok := tgPend[key]
	delete(tgPend, key)
	tgPendMu.Unlock()
	if !ok || time.Now().After(p.Expiry) {
		answer("已过期，请重新发送指令")
		return
	}
	if kind == "cancel" {
		answer("已取消")
		tgSend(chatID, "已取消", nil)
		return
	}
	if kind == "upd" {
		// second confirmation before pull+recreate
		answer("")
		targets := p.Names
		label := "更新全部（" + strings.Join(targets, "、") + "）"
		if p.Action == "update_one" {
			targets = []string{p.Name}
			label = "更新 " + p.Name
		}
		k2 := randHex(6)
		tgPendMu.Lock()
		tgPend[k2] = tgPending{Action: p.Action, Name: p.Name, Names: targets, Expiry: time.Now().Add(2 * time.Minute)}
		tgPendMu.Unlock()
		kb := map[string]any{"inline_keyboard": [][]map[string]string{
			{{"text": "✅ 确认" + label, "callback_data": "updgo:" + k2},
				{"text": "取消", "callback_data": "cancel:" + k2}},
		}}
		tgSend(chatID, "确认"+label+"？将拉取新镜像并按原参数重建容器，失败自动回滚。", kb)
		return
	}
	if kind == "updgo" {
		answer("执行中…")
		targets := p.Names
		if p.Action == "update_one" && len(targets) == 0 {
			targets = []string{p.Name}
		}
		go tgRunUpdates(chatID, targets)
		return
	}
	answer("执行中…")
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	path := "/containers/" + p.ID + "/" + p.Action
	if p.Action != "start" {
		path += "?t=10"
	}
	code, raw, err := dockerDo(ctx, "POST", path, nil)
	if err != nil || (code >= 300 && code != 304) {
		tgSend(chatID, fmt.Sprintf("❌ %s %s 失败：%s", actionLabel(p.Action), p.Name, strings.TrimSpace(string(raw))), nil)
		return
	}
	tgSend(chatID, fmt.Sprintf("✅ 已%s %s", actionLabel(p.Action), p.Name), nil)
}

// resolveContainer matches exact (case-insensitive) or unique prefix.
// resolveContainer：按名称或唯一前缀找容器
func resolveContainer(q string) (id, name string, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	var list []containerListItem
	if err := dockerJSON(ctx, "GET", "/containers/json?all=1", nil, &list); err != nil {
		return "", "", fmt.Errorf("容器列表读取失败")
	}
	var matches []containerListItem
	var names []string
	for _, c := range list {
		n := containerName(c)
		names = append(names, n)
		if strings.EqualFold(n, q) {
			return c.ID, n, nil
		}
		if strings.HasPrefix(strings.ToLower(n), strings.ToLower(q)) {
			matches = append(matches, c)
		}
	}
	if len(matches) == 1 {
		return matches[0].ID, containerName(matches[0]), nil
	}
	sort.Strings(names)
	return "", "", fmt.Errorf("找不到容器 %s。现有：%s", q, strings.Join(names, "、"))
}

// containersSnapshot：容器状态快照（TG 状态/面板用）
func containersSnapshot() map[string]any {
	rec := &fakeRW{header: http.Header{}}
	req, _ := http.NewRequest("GET", "/api/containers", nil)
	apiContainers(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.body.Bytes(), &out)
	return out
}

// tgStatusText：生成 TG 容器状态文案
func tgStatusText() string {
	snap := containersSnapshot()
	if e, ok := snap["error"].(string); ok && e != "" {
		return "❌ 容器状态读取失败：" + e
	}
	conts, _ := snap["containers"].([]any)
	var b strings.Builder
	b.WriteString("容器状态：\n")
	for _, c := range conts {
		m, _ := c.(map[string]any)
		icon := "⚪"
		if m["state"] == "running" {
			icon = "🟢"
		}
		fmt.Fprintf(&b, "%s %s %s CPU %.1f%% 内存 %s\n", icon, m["name"], m["status"],
			m["cpu_pct"], fmtBytes(uint64(numOf(m["mem_used"]))))
	}
	return b.String()
}

// tgCPUText：生成 TG CPU 上限合计文案
func tgCPUText() string {
	snap := containersSnapshot()
	if e, ok := snap["error"].(string); ok && e != "" {
		return "❌ CPU 合计读取失败：" + e
	}
	conts, _ := snap["containers"].([]any)
	var b strings.Builder
	for _, c := range conts {
		m, _ := c.(map[string]any)
		fmt.Fprintf(&b, "%s 上限 %.2f 核\n", m["name"], numOf(m["cpu_limit"]))
	}
	guard := numOf(snap["cpu_limit_guard_pct"])
	if guard <= 0 {
		guard = 26
	}
	fmt.Fprintf(&b, "合计 %.2f 核 / %v 核 = %.2f%%（守线 %.0f%%）",
		numOf(snap["cpu_limit_total"]), snap["ncpu"], numOf(snap["cpu_limit_pct"]), guard)
	if over, _ := snap["over_limit"].(bool); over {
		fmt.Fprintf(&b, "\n⚠️ 已超 %.0f%% 守线！", guard)
	}
	return b.String()
}

// numOf：从通用值里取数字
func numOf(v any) float64 {
	f, _ := v.(float64)
	return f
}

// fmtBytes：字节数格式化显示
func fmtBytes(n uint64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1fG", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.0fM", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.0fK", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%dB", n)
}

// tgLogsText：生成 TG 日志文案（最新若干行）
func tgLogsText(q, tail string) string {
	id, name, err := resolveContainer(q)
	if err != nil {
		return err.Error()
	}
	rec := &fakeRW{header: http.Header{}}
	req, _ := http.NewRequest("GET", "/api/containers/"+id+"/logs?tail="+tail, nil)
	req.SetPathValue("id", id)
	apiContainerLogs(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.body.Bytes(), &out)
	logs, _ := out["logs"].(string)
	if logs == "" {
		if e, ok := out["error"].(string); ok {
			return name + " 日志读取失败：" + e
		}
		return name + " 无日志"
	}
	return name + " 最近 " + tail + " 行：\n" + logs
}

// tgUpdateText：生成 TG 更新检查文案
func tgUpdateText() string {
	rec := &fakeRW{header: http.Header{}}
	req, _ := http.NewRequest("POST", "/api/images/check-updates", nil)
	apiCheckUpdates(rec, req)
	if rec.code != 200 {
		return "❌ 检查更新失败：Docker 不可达或镜像列表读取失败"
	}
	var out struct {
		Results []struct {
			Ref    string `json:"ref"`
			Status string `json:"status"`
			Detail string `json:"detail"`
		} `json:"results"`
	}
	_ = json.Unmarshal(rec.body.Bytes(), &out)
	var updates, skipped, unknown []string
	latest := 0
	for _, r := range out.Results {
		switch r.Status {
		case "update":
			updates = append(updates, r.Ref)
		case "latest":
			latest++
		case "skipped":
			skipped = append(skipped, r.Ref)
		case "unknown":
			unknown = append(unknown, r.Ref+"（"+r.Detail+"）")
		}
	}
	if len(updates) == 0 {
		msg := fmt.Sprintf("✅ 无可用更新：%d 个远程镜像已是最新", latest)
		if len(skipped) > 0 {
			msg += fmt.Sprintf("；跳过 %d 个本地构建镜像（无远程仓库）：%s", len(skipped), strings.Join(skipped, "、"))
		}
		if len(unknown) > 0 {
			msg += fmt.Sprintf("；%d 个远程查询失败：%s", len(unknown), strings.Join(unknown, "、"))
		}
		return msg
	}
	return fmt.Sprintf("有更新 %d 个：\n%s\n（%d 个已最新）到 8420 镜像页拉取重建。",
		len(updates), strings.Join(updates, "\n"), latest)
}

// ---------- settings API ----------
// apiTG：接口：TG 设置状态
func apiTG(w http.ResponseWriter, r *http.Request) {
	tgMu.Lock()
	defer tgMu.Unlock()
	writeJSON(w, 200, map[string]any{
		"configured": tgToken != "",
		"bot_name":   tgCfg.BotName,
		"bound":      tgCfg.ChatID != 0,
		"chat_id":    tgCfg.ChatID,
		"user_id":    tgCfg.UserID,
		"username":   tgCfg.Username,
	})
}

// tgBotFullInfo：Bot API 10.5+ getMe 返回类型（2026-11-22 自 User 拆出）。
// 机器人专属能力字段只在此类型，消息发送者仍是 User 形状。
type tgBotFullInfo struct {
	ID                         int64    `json:"id"`
	IsBot                      bool     `json:"is_bot"`
	FirstName                  string   `json:"first_name"`
	Username                   string   `json:"username"`
	ActiveUsernames            []string `json:"active_usernames"`
	CanJoinGroups              bool     `json:"can_join_groups"`
	CanReadAllGroupMessages    bool     `json:"can_read_all_group_messages"`
	SupportsGuestQueries       bool     `json:"supports_guest_queries"`
	SupportsInlineQueries      bool     `json:"supports_inline_queries"`
	InlineQueryPlaceholder     string   `json:"inline_query_placeholder"`
	NeedsInlineQueryLocation   bool     `json:"needs_inline_query_location"`
	CanConnectToBusiness       bool     `json:"can_connect_to_business"`
	HasMainWebApp              bool     `json:"has_main_web_app"`
	HasTopicsEnabled           bool     `json:"has_topics_enabled"`
	AllowsUsersToCreateTopics  bool     `json:"allows_users_to_create_topics"`
	HasTopicSidebar            bool     `json:"has_topic_sidebar"`
	CanManageBots              bool     `json:"can_manage_bots"`
	SupportsJoinRequestQueries bool     `json:"supports_join_request_queries"`
}

func (m tgBotFullInfo) primaryUsername() string {
	if m.Username != "" {
		return m.Username
	}
	if len(m.ActiveUsernames) > 0 {
		return m.ActiveUsernames[0]
	}
	return ""
}

// apiTGToken：接口：保存/清除 TG 令牌（加密存储不回显）
func apiTGToken(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Token        string `json:"token"`
		ConfirmClear bool   `json:"confirm_clear"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	token := strings.TrimSpace(body.Token)
	if token == "" {
		// Clearing a configured token needs explicit confirm (P2-8).
		tgMu.Lock()
		configured := tgToken != ""
		tgMu.Unlock()
		if configured && !body.ConfirmClear {
			writeJSON(w, 400, map[string]any{"error": "留空保存将清除已配置的 token，需确认"})
			return
		}
		tgMu.Lock()
		tgCfg = tgConfig{}
		tgToken = ""
		tgGen++
		err := saveTGLocked()
		tgMu.Unlock()
		if err != nil {
			writeJSON(w, 500, map[string]any{"error": "落盘失败: " + err.Error()})
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "configured": false})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	var me tgBotFullInfo
	if err := tgCallWith(ctx, token, "getMe", map[string]any{}, &me); err != nil {
		writeJSON(w, 400, map[string]any{"error": "token 验证失败：" + err.Error()})
		return
	}
	enc, err := tgEncrypt(token)
	if err != nil {
		writeJSON(w, 500, map[string]any{"error": err.Error()})
		return
	}
	tgMu.Lock()
	sameBot := tgCfg.BotName == me.primaryUsername()
	tgCfg.TokenEnc = enc
	tgCfg.BotName = me.primaryUsername()
	if !sameBot {
		tgCfg.ChatID, tgCfg.UserID, tgCfg.Username, tgCfg.Offset = 0, 0, "", 0
	}
	tgToken = token
	tgGen++
	err = saveTGLocked()
	bound := tgCfg.ChatID != 0
	tgMu.Unlock()
	if err != nil {
		writeJSON(w, 500, map[string]any{"error": "落盘失败: " + err.Error()})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "bot_name": me.primaryUsername(), "bound": bound})
}

// apiTGBindCode：接口：生成 TG 绑定验证码
func apiTGBindCode(w http.ResponseWriter, r *http.Request) {
	tgMu.Lock()
	defer tgMu.Unlock()
	if tgToken == "" {
		writeJSON(w, 400, map[string]any{"error": "先填 bot token"})
		return
	}
	code := fmt.Sprintf("%06d", func() int {
		b := make([]byte, 3)
		_, _ = rand.Read(b)
		return (int(b[0])<<16 | int(b[1])<<8 | int(b[2])) % 1000000
	}())
	sum := sha256.Sum256([]byte(code))
	tgCfg.BindHash = hex.EncodeToString(sum[:])
	tgCfg.BindExpiry = time.Now().Add(10 * time.Minute).Unix()
	// Admin regenerating the code also clears any lockout.
	tgCfg.BindFails, tgCfg.BindLockUntil = 0, 0
	if err := saveTGLocked(); err != nil {
		writeJSON(w, 500, map[string]any{"error": "落盘失败: " + err.Error()})
		return
	}
	writeJSON(w, 200, map[string]any{"code": code, "bot_name": tgCfg.BotName, "expires_min": 10})
}

// apiTGUnbind：接口：解绑 TG 账号
func apiTGUnbind(w http.ResponseWriter, r *http.Request) {
	tgMu.Lock()
	tgCfg.ChatID, tgCfg.UserID, tgCfg.Username = 0, 0, ""
	err := saveTGLocked()
	tgMu.Unlock()
	if err != nil {
		writeJSON(w, 500, map[string]any{"error": "落盘失败: " + err.Error()})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// apiTGTest：接口：发送 TG 测试消息
func apiTGTest(w http.ResponseWriter, r *http.Request) {
	if tgBoundChat() == 0 {
		writeJSON(w, 400, map[string]any{"error": "未绑定"})
		return
	}
	notifyTG("Tesen 测试消息 ✅")
	writeJSON(w, 200, map[string]any{"ok": true})
}
