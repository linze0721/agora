package main

import (
	"context"

	"go.etcd.io/bbolt"
)

func ctxBg() context.Context { return context.Background() }

// txW 是 bbolt.Tx 的本地别名，避免 cli.go 引 import。
type txW = bbolt.Tx
