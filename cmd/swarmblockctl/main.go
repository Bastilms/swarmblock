// Command swarmblockctl is the admin command line tool of swarmblock (REST admin API).
package main

import (
	"context"
	"os"
	"os/signal"

	"git.ar21.de/sebleh/swarmblock/internal/ctl"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := ctl.Main(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}
