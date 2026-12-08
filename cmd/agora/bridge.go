package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/linze0721/agora/internal/bridge"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func cmdBridge(ctx context.Context, args []string) error {
	initCommand := len(args) > 0 && args[0] == "init"
	if initCommand {
		args = args[1:]
	}
	flags := flag.NewFlagSet("bridge", flag.ContinueOnError)
	flags.Usage = func() {
		fmt.Fprintln(flags.Output(), `用法:
  agora bridge --node <host:port> --cred <file>
  agora bridge init --agent <name> --node <host:port> --cred <file>
  agora bridge --init --node <host:port> --cred <file>

首次运行时自动创建凭证，默认 agent 名为本机主机名。首次连接时记录节点证书 pin。`)
		flags.PrintDefaults()
	}
	node := flags.String("node", "", "节点远端 MCP 入口（host:port）")
	cred := flags.String("cred", "", "bridge 凭证文件")
	agent := flags.String("agent", "", "初始化凭证时使用的 agent 名")
	initOnly := flags.Bool("init", false, "只生成凭证，无需连接节点")
	if err := flags.Parse(args); errors.Is(err, flag.ErrHelp) {
		return nil
	} else if err != nil {
		return err
	}
	if flags.NArg() != 0 || *node == "" || *cred == "" {
		return errors.New("bridge 需要 --node <host:port> 和 --cred <file>；用法见 agora bridge --help")
	}
	if initCommand && *agent == "" {
		return errors.New("bridge init 需要 --agent <name>")
	}
	if !initCommand && !*initOnly && *agent != "" {
		return errors.New("--agent 仅用于 bridge init 或 bridge --init")
	}
	credPath := *cred
	if suffix, ok := strings.CutPrefix(credPath, "~/"); ok {
		home, err := os.UserHomeDir()
		if err != nil {
			return fmt.Errorf("获取主目录: %w", err)
		}
		credPath = filepath.Join(home, suffix)
	}
	if initCommand || *initOnly {
		return bridge.Init(*node, credPath, *agent)
	}
	return bridge.Run(ctx, *node, credPath, &mcp.StdioTransport{})
}
