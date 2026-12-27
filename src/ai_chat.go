package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"
)

// aiChatTurn 是一轮对话消息（只接受 user / assistant）。
type aiChatTurn struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

const aiChatSystemPrompt = `你是资深网络与 Linux / NAS 运维工程师，正在和用户对话排查设备日志报错。
要求：
1. 只依据用户给出的日志与对话内容推理，不要编造不存在的设备、报错或数据；信息不足时明确说明还需要看哪些日志或信息。
2. 用简体中文 Markdown 回答，先给结论，再列依据和可执行步骤，简洁直接，不写客套话。
3. 引用日志时带上来源设备、程序或关键片段，不要整段复述原始日志。
4. 给出命令或配置建议时注明适用环境（飞牛 fnOS / OpenWrt / 通用 Linux），不确定时说明假设。`

// LogsByIDs 按给定 id 顺序取日志（去重、最多 20 条），用于选中日志喂给 AI 分析。
func (s *Store) LogsByIDs(ids []int64) ([]Entry, error) {
	seen := map[int64]bool{}
	clean := make([]int64, 0, len(ids))
	for _, id := range ids {
		if id > 0 && !seen[id] {
			seen[id] = true
			clean = append(clean, id)
			if len(clean) >= 20 {
				break
			}
		}
	}
	if len(clean) == 0 {
		return nil, nil
	}
	ph := make([]string, len(clean))
	args := make([]any, len(clean))
	for i, id := range clean {
		ph[i] = "?"
		args[i] = id
	}
	q := `SELECT l.id,l.ts,l.host,l.ip,l.app,l.facility,l.severity,l.proto,l.msg
		FROM logs l WHERE l.id IN (` + strings.Join(ph, ",") + `)`
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list, err := scanEntries(rows, len(clean))
	if err != nil {
		return nil, err
	}
	byID := make(map[int64]Entry, len(list))
	for _, e := range list {
		byID[e.ID] = e
	}
	out := make([]Entry, 0, len(list))
	for _, id := range clean {
		if e, ok := byID[id]; ok {
			out = append(out, e)
		}
	}
	return out, nil
}

func appOrDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "—"
	}
	return s
}

// buildAIChatPrompt 把选中的日志 + 最近对话 + 当前问题拼成给模型的输入。
func buildAIChatPrompt(s *Store, entries []Entry, message string, history []aiChatTurn) string {
	var b strings.Builder
	if len(entries) > 0 {
		fmt.Fprintf(&b, "【用户选中的日志】（共 %d 条，均来自本机日志中心，作为排查依据）\n", len(entries))
		for i, e := range entries {
			if i >= 12 {
				break
			}
			content, _ := humanizeDHCPMessage(e.Msg)
			if strings.TrimSpace(content) == "" {
				content = e.Msg
			}
			fmt.Fprintf(&b, "[%d] 时间：%s ｜ 来源设备：%s ｜ 程序：%s ｜ 级别：%s\n内容：%s\n",
				i+1, formatPushTime(entryTimeMs(e)), deviceSource(s, e.Host, e.IP),
				appOrDash(e.App), sevLabel(e.Severity), truncate(oneLine(content), 600))
		}
		b.WriteString("\n")
	} else {
		b.WriteString("【本次未选择日志】用户没有勾选具体日志，按问题本身回答；需要日志时提醒用户从日志列表勾选。\n\n")
	}
	// 只保留最近 8 轮对话，避免 token 失控
	hist := make([]aiChatTurn, 0, len(history))
	for _, t := range history {
		role := strings.ToLower(strings.TrimSpace(t.Role))
		if role != "user" && role != "assistant" {
			continue
		}
		body := strings.TrimSpace(t.Content)
		if body == "" {
			continue
		}
		hist = append(hist, aiChatTurn{Role: role, Content: truncate(body, 1800)})
	}
	if len(hist) > 8 {
		hist = hist[len(hist)-8:]
	}
	if len(hist) > 0 {
		b.WriteString("【之前的对话】\n")
		for _, t := range hist {
			label := "用户"
			if t.Role == "assistant" {
				label = "助手"
			}
			fmt.Fprintf(&b, "%s：%s\n", label, t.Content)
		}
		b.WriteString("\n")
	}
	msg := strings.TrimSpace(message)
	if msg == "" {
		msg = "请分析我选中的这些日志，说明可能是什么报错/原因，并给出排查与处理建议。"
	}
	b.WriteString("【用户当前问题】\n")
	b.WriteString(truncate(msg, 4000))
	b.WriteString("\n")
	return b.String()
}

// handleAIChat 主动询问 AI：可附带选中日志（log_ids）、历史对话（history）与当前问题（message）。
func (a *App) handleAIChat(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Message string       `json:"message"`
		LogIDs  []int64      `json:"log_ids"`
		History []aiChatTurn `json:"history"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		fail(w, 400, "参数错误")
		return
	}
	cfg := getCfg()
	if !aiOn(cfg) {
		fail(w, 400, "AI 分析总开关已关闭，请到「设置 → AI 分析」开启")
		return
	}
	if !aiConfigured(cfg) {
		fail(w, 400, "尚未配置 AI 模型，请到「设置 → AI 分析」填写接口地址与模型")
		return
	}
	entries, err := a.store.LogsByIDs(body.LogIDs)
	if err != nil {
		fail(w, 500, "读取所选日志失败："+err.Error())
		return
	}
	msg := strings.TrimSpace(body.Message)
	if msg == "" && len(entries) == 0 {
		fail(w, 400, "请输入问题，或先勾选要分析的日志")
		return
	}
	// 选中日志按时间排序，提示词更易读
	sort.SliceStable(entries, func(i, j int) bool { return entryTimeMs(entries[i]) < entryTimeMs(entries[j]) })
	prompt := buildAIChatPrompt(a.store, entries, msg, body.History)
	reply, err := aiChat(a.store, cfg, "chat", aiChatSystemPrompt, prompt, 0)
	if err != nil {
		fail(w, 502, err.Error())
		return
	}
	writeJSON(w, map[string]any{
		"ok":     true,
		"reply":  reply,
		"model":  strings.TrimSpace(cfg.AIModel),
		"logs":   len(entries),
		"ts":     time.Now().UnixMilli(),
	})
}
