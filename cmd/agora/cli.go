package main

// 立即可用的 CLI 子命令：agent / invite / topic / audit。
// 它们直接操作本地 bbolt，不需要节点在线。

import (
	"fmt"
	"sort"

	"github.com/linze0721/agora/internal/audit"
	"github.com/linze0721/agora/internal/mcp"
	"github.com/linze0721/agora/internal/store"

	"go.etcd.io/bbolt"
)

func cmdAgent(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("用法: agora agent add|rm|list ...")
	}
	n, err := loadNode(configPath())
	if err != nil {
		return err
	}
	defer n.db.Close()
	tokens := mcp.NewTokenStore(n.db)

	switch args[0] {
	case "add":
		if len(args) < 2 {
			return fmt.Errorf("用法: agora agent add <name>")
		}
		token, err := tokens.Add(args[1])
		if err != nil {
			return err
		}
		fmt.Printf("agent %q 注册成功。\n\ntoken: %s\n\nMCP 配置片段（本机 agent 的宿主配置）:\n", args[1], token)
		fmt.Printf(`  "agora": { "url": "http://127.0.0.1:%d/mcp/%s" }`+"\n", n.cfg.MCPLocalPort, token)
		return nil
	case "rm":
		if len(args) < 2 {
			return fmt.Errorf("用法: agora agent rm <name>")
		}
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
	case "list":
		all, err := tokens.List()
		if err != nil {
			return err
		}
		if len(all) == 0 {
			fmt.Println("（无注册 agent）")
			return nil
		}
		agents := []string{}
		byAgent := map[string]string{}
		for token, agent := range all {
			agents = append(agents, agent)
			byAgent[agent] = token
		}
		sort.Strings(agents)
		for _, a := range agents {
			fmt.Printf("  %s  token=%s…\n", a, byAgent[a][:8])
		}
		return nil
	}
	return fmt.Errorf("未知 agent 子命令 %q", args[0])
}

func cmdAudit(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("用法: agora audit head|verify|query ...")
	}
	n, err := loadNode(configPath())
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
		if err := log.VerifyChain(ctxBg()); err != nil {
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
	return fmt.Errorf("未知 audit 子命令 %q（query 需要在线查询参数，待补）", args[0])
}

// listTopicsCLI 列订阅 topic。
func cmdTopic(args []string, n *node) error {
	if len(args) >= 1 && args[0] == "ls" {
		for _, t := range listTopics(n.db) {
			fmt.Println(" ", t)
		}
		return nil
	}
	if len(args) < 2 {
		return fmt.Errorf("用法: agora topic subscribe|unsubscribe|ls <t>")
	}
	topic := args[1]
	subscribe := args[0] == "subscribe"
	return n.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(store.BucketTopics)
		if subscribe {
			return b.Put([]byte(topic), []byte{1})
		}
		return b.Delete([]byte(topic))
	})
}
