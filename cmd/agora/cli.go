package main

// Local CLI commands use the same persistent node state as serve.

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/linze0721/agora/internal/audit"
	"github.com/linze0721/agora/internal/config"
	"github.com/linze0721/agora/internal/mcp"
	"github.com/linze0721/agora/internal/store"

	"go.etcd.io/bbolt"
)

func loadCLINode() (*node, error) {
	n, err := loadNode(configPath())
	if errors.Is(err, bbolt.ErrTimeout) {
		return nil, fmt.Errorf("本机数据库被占用；请先停止使用同一 data_dir 的 agora serve，再运行此命令: %w", err)
	}
	return n, err
}

func cmdAgent(ctx context.Context, args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("用法: agora agent add|rm|list ...")
	}
	switch args[0] {
	case "add", "rm":
		if len(args) < 2 {
			return fmt.Errorf("用法: agora agent %s <name>", args[0])
		}
	case "list":
	default:
		return fmt.Errorf("未知 agent 子命令 %q", args[0])
	}
	oc, err := onlineSession(ctx)
	if err != nil {
		return err
	}
	if oc != nil {
		defer oc.close()
		return agentOnline(ctx, oc, args)
	}
	n, err := loadCLINode()
	if err != nil {
		return err
	}
	defer n.db.Close()
	tokens := mcp.NewTokenStore(n.db)

	switch args[0] {
	case "add":
		token, err := tokens.Add(args[1])
		if err != nil {
			return err
		}
		printAgentAdded(args[1], token, n.cfg.MCPLocalPort)
		return nil
	case "rm":
		all, err := tokens.List()
		if err != nil {
			return err
		}
		for token, agent := range all {
			if agent == args[1] {
				if err := tokens.Revoke(token); err != nil {
					return err
				}
				fmt.Printf("agent %q 已吊销（token %s…）\n", args[1], token[:8])
				return nil
			}
		}
		return fmt.Errorf("agent %q 不存在", args[1])
	}
	all, err := tokens.List()
	if err != nil {
		return err
	}
	agents := make([]mcp.AgentSummary, 0, len(all))
	for token, agent := range all {
		agents = append(agents, mcp.AgentSummary{Name: agent, TokenPrefix: token[:8]})
	}
	sort.Slice(agents, func(i, j int) bool { return agents[i].Name < agents[j].Name })
	printAgents(agents)
	return nil
}

func agentOnline(ctx context.Context, oc *onlineClient, args []string) error {
	switch args[0] {
	case "add":
		out, err := callInto[mcp.AgentAddOutput](ctx, oc, "agora_agent_add", mcp.AgentInput{Name: args[1]})
		if err != nil {
			return err
		}
		cfg, err := config.Load(configPath())
		if err != nil {
			return err
		}
		printAgentAdded(args[1], out.Token, cfg.MCPLocalPort)
		return nil
	case "rm":
		if _, err := oc.call(ctx, "agora_agent_rm", mcp.AgentInput{Name: args[1]}); err != nil {
			return err
		}
		fmt.Printf("agent %q 已吊销\n", args[1])
		return nil
	}
	out, err := callInto[mcp.AgentListOutput](ctx, oc, "agora_agent_list", nil)
	if err != nil {
		return err
	}
	printAgents(out.Agents)
	return nil
}

func printAgentAdded(name, token string, port int) {
	fmt.Printf("agent %q 注册成功。\n\ntoken: %s\n\nMCP 配置片段（本机 agent 的宿主配置）:\n", name, token)
	fmt.Printf(`  "agora": { "url": "http://127.0.0.1:%d/mcp/%s" }`+"\n", port, token)
}

func printAgents(agents []mcp.AgentSummary) {
	if len(agents) == 0 {
		fmt.Println("（无注册 agent）")
		return
	}
	for _, a := range agents {
		fmt.Printf("  %s  token=%s…\n", a.Name, a.TokenPrefix)
	}
}

func cmdAudit(ctx context.Context, args []string) error {
	query := len(args) == 2 && args[0] == "query" && args[1] != ""
	if !query && (len(args) != 1 || args[0] != "head" && args[0] != "verify") {
		return fmt.Errorf("用法: agora audit head|verify|query <grant-id>")
	}
	oc, err := onlineSession(ctx)
	if err != nil {
		return err
	}
	if oc != nil {
		defer oc.close()
		if !query {
			// 链头与整链校验直接读 db，在线时 db 被 serve 独占锁住，也没有对应 MCP 工具。
			return fmt.Errorf("audit %s 需离线执行：请先停止本机 agora serve", args[0])
		}
		out, err := callInto[mcp.AuditQueryOutput](ctx, oc, "agora_audit_query", mcp.AuditQueryInput{GrantID: args[1]})
		if err != nil {
			return err
		}
		return printAuditQuery(out)
	}
	n, err := loadCLINode()
	if err != nil {
		return err
	}
	defer n.db.Close()
	log, err := audit.New(n.db, n.id)
	if err != nil {
		return err
	}

	switch args[0] {
	case "head":
		head, err := log.Head()
		if err != nil {
			return err
		}
		if head == nil {
			fmt.Println("（空链）")
			return nil
		}
		fmt.Printf("seq=%d hash=%x\n", head.Seq, head.Hash[:16])
		return nil
	case "verify":
		if err := log.VerifyChain(ctx); err != nil {
			return fmt.Errorf("链校验失败: %w", err)
		}
		head, _ := log.Head()
		seq := uint64(0)
		if head != nil {
			seq = head.Seq
		}
		fmt.Printf("链完整，%d 条记录，签名与哈希全部有效。\n", seq)
		return nil
	}
	records, gaps, head, err := log.Query(args[1], 0)
	if err != nil {
		return err
	}
	out := mcp.AuditQueryOutput{Records: make([]mcp.AuditEntry, len(records)), Gaps: make([]mcp.AuditGap, len(gaps))}
	for i, rec := range records {
		plain, err := log.DecryptFor(rec)
		if err != nil {
			return fmt.Errorf("解密审计记录 %d: %w", rec.Seq, err)
		}
		var details struct {
			Detail map[string]any `json:"detail"`
		}
		decoder := json.NewDecoder(bytes.NewReader(plain))
		decoder.UseNumber()
		if err := decoder.Decode(&details); err != nil {
			return fmt.Errorf("解析审计记录 %d: %w", rec.Seq, err)
		}
		out.Records[i] = mcp.AuditEntry{Detail: details.Detail, Record: mcp.AuditRecord{
			Seq: rec.Seq, TS: rec.Ts, GrantID: rec.GrantId, Actor: rec.Actor, Action: rec.Action,
			Target: rec.Target, Bytes: rec.Bytes, Result: rec.Result,
		}}
	}
	for i, gap := range gaps {
		out.Gaps[i] = mcp.AuditGap{FromSeq: gap.FromSeq, ToSeq: gap.ToSeq}
	}
	if head != nil {
		out.Head = &mcp.AuditHead{Seq: head.Seq, Hash: base64.StdEncoding.EncodeToString(head.Hash)}
	}
	return printAuditQuery(out)
}

// printAuditQuery 按序号打印 grant 的审计记录、被省略的区间与链头。
func printAuditQuery(out mcp.AuditQueryOutput) error {
	if out.Head == nil {
		_, err := fmt.Println("（空链）")
		return err
	}
	for _, e := range out.Records {
		r := e.Record
		detail, err := json.Marshal(e.Detail)
		if err != nil {
			return err
		}
		fmt.Printf("seq=%d ts=%s actor=%q action=%q target=%q bytes=%d result=%q detail=%s\n",
			r.Seq, time.Unix(0, r.TS).UTC().Format(time.RFC3339), r.Actor, r.Action, r.Target, r.Bytes, r.Result, detail)
	}
	for _, g := range out.Gaps {
		fmt.Printf("gap seq=%d..%d（其他 grant 的记录）\n", g.FromSeq, g.ToSeq)
	}
	hash, err := base64.StdEncoding.DecodeString(out.Head.Hash)
	if err != nil || len(hash) < 16 {
		return fmt.Errorf("无效链头哈希 %q", out.Head.Hash)
	}
	_, err = fmt.Printf("head seq=%d hash=%x\n", out.Head.Seq, hash[:16])
	return err
}

func cmdTopic(ctx context.Context, args []string) error {
	list := len(args) == 1 && args[0] == "ls"
	update := len(args) == 2 && (args[0] == "subscribe" || args[0] == "unsubscribe") && strings.TrimSpace(args[1]) != ""
	if !list && !update {
		return fmt.Errorf("用法: agora topic subscribe <topic> | unsubscribe <topic> | ls")
	}
	oc, err := onlineSession(ctx)
	if err != nil {
		return err
	}
	if oc != nil {
		defer oc.close()
		if update {
			_, err := oc.call(ctx, "agora_topic_"+args[0], mcp.TopicInput{Topic: args[1]})
			return err
		}
		out, err := callInto[mcp.TopicListOutput](ctx, oc, "agora_topic_list", nil)
		if err != nil {
			return err
		}
		for _, topic := range out.Topics {
			fmt.Println(topic)
		}
		return nil
	}
	n, err := loadCLINode()
	if err != nil {
		return err
	}
	defer n.db.Close()
	if list {
		return n.db.View(func(tx *bbolt.Tx) error {
			return tx.Bucket(store.BucketTopics).ForEach(func(k, _ []byte) error {
				_, err := fmt.Printf("%s\n", k)
				return err
			})
		})
	}
	return n.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(store.BucketTopics)
		if args[0] == "subscribe" {
			return b.Put([]byte(args[1]), []byte{1})
		}
		return b.Delete([]byte(args[1]))
	})
}
