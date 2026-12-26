package main

// A3 端切换胶囊测试（2026-12-26）：8420 顶栏四端
// （管理8220/媒体8320/音乐8360/容器8420），同页
// location.assign，端口用当前 hostname 推导、
// 不硬编码域名/IP，当前端（容器）高亮。

import (
	"strings"
	"testing"
)

func TestEndSwitchCapsule(t *testing.T) {
	for _, frag := range []string{
		// 四端清单（标签+端口）
		"const ENDS=[['管理',8220],['媒体',8320],['音乐',8360],['容器',8420]]",
		// 同页跳转：当前 protocol+hostname 换目标端口
		"function goEnd(port){location.assign(location.protocol+'//'+location.hostname+':'+port+'/')}",
		// 当前端（容器 8420）高亮 + aria-current，不可点
		`p===8420`,
		`<button class="on" aria-current="page" title="容器 ${p}（当前）">`,
		`<button onclick="goEnd(${p})" title="${lb} ${p}">`,
		// 胶囊挂进顶栏（品牌与右侧控件之间）
		`${endSwitchHTML()}`,
		`class="end-switch" aria-label="端切换"`,
		// 移动端第二行满宽四等分（390px 不溢出）
		".end-switch{order:3;flex:1 1 100%}",
	} {
		if !strings.Contains(indexHTML, frag) {
			t.Fatalf("index.html 端切换胶囊缺少片段 %q", frag)
		}
	}
	// 不硬编码域名/IP：goEnd 段内不得出现固定 host。
	i := strings.Index(indexHTML, "function goEnd")
	if i < 0 {
		t.Fatal("index.html 缺少 goEnd")
	}
	seg := indexHTML[i:]
	if j := strings.Index(seg, "\n"); j >= 0 {
		seg = seg[:j]
	}
	for _, bad := range []string{"899"+"215", "96"+".9.", "http://", "https://"} {
		if strings.Contains(seg, bad) {
			t.Fatalf("goEnd 硬编码了 %q：%s", bad, seg)
		}
	}
	// 既有口径不回归：说明 ❕ 按钮仍在。
	if !strings.Contains(indexHTML, `aria-label="说明">❕</button>`) {
		t.Fatal("index.html 说明 ❕ 按钮丢失")
	}
}

// A5 底栏（2026-12-26）：主界面/容器/节点/日志/更多，节点直达；
// Compose/镜像/网络/卷/端口/设置等保留在「更多」抽屉（SIDE 全量）。
// C4 账号与安全（与 Tesea 口径统一）：折叠卡 + ❕，字段/按钮/校验/提示同文案。
func TestTabbarAndAccountCard(t *testing.T) {
	for _, frag := range []string{
		// 底栏五项及顺序（节点替换 Compose 位置）
		"[['nav','home','主界面'],['containers','box','容器'],['agent','server','节点'],",
		"['logs','logs','日志'],['more','more','更多']]",
		// 更多抽屉保留项（SIDE 全量，含 Compose 与资源/系统）
		"['容器管理','compose','layers','Compose']",
		"['资源管理','images','disc','镜像管理']",
		"['资源管理','networks','globe','网络管理']",
		"['资源管理','volumes','database','卷管理']",
		"['资源管理','ports','plug','端口一览']",
		"['系统','settings','sliders','设置']",
		"function tabTap(t){if(t==='more'){toggleSide(true);return}setTab(t)}",
		// 非底栏页高亮「更多」
		"(b.dataset.t==='more'&&!['nav','containers','agent','logs'].includes(t))",
		// 390px 不溢出：五等分 + min-width:0 + 标签不换行
		".tab-item{min-width:0}",
		".tab-item .tlb{white-space:nowrap}",
		// C4：账号与安全折叠卡（默认折叠、aria 关联）+ ❕ 说明
		`<div class="card fold-card" id="pwcard">`,
		`onclick="togglePwCard()" aria-expanded="false" aria-controls="pwbody"><b>${icon('shield',16)} 账号与安全</b>`,
		`<div class="meta info-body">新密码留空则不改密码；保存后其他会话已退出。</div>`,
		`<div class="fold-body" id="pwbody">`,
		".fold-body{display:none}",
		".fold-card.open .fold-body{display:block}",
		// C4：字段/按钮与 Tesea 同口径
		`<label for="adminuser">管理员用户名</label>`,
		`<label for="oldpw">当前密码</label>`,
		`<label for="newpw">新密码（至少 8 位，留空不改）</label>`,
		`<label for="newpw2">确认新密码</label>`,
		"保存账号设置</button>",
		"if(!oldPw){toast('请输入当前密码','err');return}",
		"toast('新密码至少 8 位','err')",
		"toast('两次新密码不一致','err')",
		"toast('已保存，其他会话已退出')",
		// 节点卡按钮只编辑/删除（既有口径不回归）
		`<div class="acts"><button class="sm" onclick="openNodeEdit(${jsq(n.id)})">${icon('edit',14)}编辑</button>`,
	} {
		if !strings.Contains(indexHTML, frag) {
			t.Fatalf("index.html A5/C4 缺少片段 %q", frag)
		}
	}
	// 底栏不得再直达 Compose；旧账号卡文案不得残留。
	for _, bad := range []string{
		"['compose','layers','Compose'],\n  ['logs'",
		"管理员账号与密码",
		"保存账号与密码",
		`placeholder="旧密码"`,
		"再输入一次新密码",
	} {
		if strings.Contains(indexHTML, bad) {
			t.Fatalf("index.html 残留旧文案 %q", bad)
		}
	}
	// 账号卡内必须有 ❕ 说明按钮（折叠头行内、非嵌套 button）。
	i := strings.Index(indexHTML, `id="pwcard"`)
	if i < 0 {
		t.Fatal("index.html 缺少 pwcard")
	}
	seg := indexHTML[i:]
	if j := strings.Index(seg, `id="pwbody"`); j >= 0 {
		seg = seg[:j]
	}
	if !strings.Contains(seg, `aria-label="说明">❕</button>`) {
		t.Fatal("账号与安全卡缺少 ❕ 说明按钮")
	}
}
