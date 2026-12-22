// Command swarmblock-client runs the client roles: enroll, daemon, enforcer, docker-reader and status.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"git.ar21.de/sebleh/swarmblock/internal/client"
	"git.ar21.de/sebleh/swarmblock/internal/enforce"
)

const usage = `usage: swarmblock-client <command> [flags]

commands:
  enroll         -config FILE -token-file FILE|-   enroll with a one-time token (stdin with -); as root it
                                                   runs as the service user and installs master_key_file
  daemon         -config FILE                      sources, detection, master connection
  enforcer       -config FILE                      privileged firewall process (CAP_NET_ADMIN)
  docker-reader  -config FILE                      reads Docker logs for the daemon
  status         -config FILE [-json]              enforcer state
`

func main() {
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, nil)))
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1], os.Args[2:]); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, cmd string, args []string) error {
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	configPath := fs.String("config", "", "configuration file (TOML)")
	tokenFile := fs.String("token-file", "", "enrollment token file; - reads stdin")
	asJSON := fs.Bool("json", false, "print the status as one JSON object")
	handover := fs.Bool("handover", false, "internal: enrollment started by root, result on stdout")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *configPath == "" {
		return errors.New("-config is required")
	}
	if cmd == "enforcer" {
		return enforce.Run(ctx, *configPath)
	}
	cfg, err := client.LoadConfig(*configPath)
	if err != nil {
		return err
	}
	switch cmd {
	case "enroll":
		if *tokenFile == "" {
			return errors.New("-token-file is required; the token is never given as an argument")
		}
		token, err := readToken(*tokenFile)
		if err != nil {
			return fmt.Errorf("cannot read the token: %w", err)
		}
		if *handover {
			return client.EnrollHandover(ctx, cfg, token, os.Stdout)
		}
		if os.Geteuid() == 0 {
			abs, err := filepath.Abs(*configPath)
			if err != nil {
				return err
			}
			zone, id, err := client.EnrollAsRoot(ctx, abs, cfg, token)
			if err != nil {
				return err
			}
			fmt.Printf("enrolled as client %s in zone %s; master key installed as %s; waiting for approval by an administrator\n",
				id, zone, cfg.MasterKeyFile)
			return nil
		}
		zone, id, keyPath, err := client.EnrollDirect(ctx, cfg, token)
		if err != nil {
			return err
		}
		fmt.Printf("enrolled as client %s in zone %s; waiting for approval by an administrator\n", id, zone)
		fmt.Printf("as root, install the master key: install -m 0644 %s %s\n", keyPath, cfg.MasterKeyFile)
		return nil
	case "daemon":
		return client.Run(ctx, cfg)
	case "docker-reader":
		return client.RunDockerReader(ctx, cfg)
	case "status":
		out, err := client.Status(ctx, cfg, *asJSON)
		if err != nil {
			return err
		}
		fmt.Print(out)
		return nil
	}
	return fmt.Errorf("unknown command %q\n%s", cmd, usage)
}

// maxToken bounds the token file; tokens are short text.
const maxToken = 4096

func readToken(path string) (string, error) {
	var r io.Reader = os.Stdin
	if path != "-" {
		f, err := os.Open(path)
		if err != nil {
			return "", err
		}
		defer f.Close()
		r = f
	}
	b, err := io.ReadAll(io.LimitReader(r, maxToken+1))
	if err != nil {
		return "", err
	}
	if len(b) > maxToken {
		return "", errors.New("token file too large")
	}
	return string(b), nil
}
