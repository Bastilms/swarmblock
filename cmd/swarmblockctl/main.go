// Command swarmblockctl is the admin command line tool of swarmblock (REST admin API).
package main

import (
	"context"
	"io"
	"os"
	"os/signal"
	"slices"

	"git.ar21.de/sebleh/swarmblock/internal/ctl"
)

// version is set at build time with -X main.version=<packaging/VERSION>.
var version = "dev"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := execute(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

// execute prints the version without a configuration file, and runs every other command through ctl.
func execute(ctx context.Context, args []string, in io.Reader, out, errw io.Writer) int {
	if len(args) > 0 && slices.Contains([]string{"--version", "-version", "version"}, args[0]) {
		_, _ = io.WriteString(out, "swarmblockctl "+version+"\n")
		return 0
	}
	return ctl.Main(ctx, args, in, out, errw)
}
