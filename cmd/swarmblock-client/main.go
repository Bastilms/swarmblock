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
	"slices"
	"syscall"

	"git.ar21.de/sebleh/swarmblock/internal/client"
	"git.ar21.de/sebleh/swarmblock/internal/enforce"
)

// version is set at build time with -X main.version=<packaging/VERSION>.
var version = "dev"

// commands lists the commands run accepts; anything else is rejected before a file is read.
var commands = []string{"enroll", "daemon", "enforcer", "docker-reader", "status"}

const usage = `usage: swarmblock-client <command> [flags]

commands:
  enroll         -config FILE -token-file FILE|-   enroll with a one-time token (stdin with -); as root it
                                                   runs as the service user and installs master_key_file
  daemon         -config FILE                      sources, detection, master connection
  enforcer       -config FILE                      privileged firewall process (CAP_NET_ADMIN)
  docker-reader  -config FILE                      reads Docker logs for the daemon
  status         -config FILE [-json]              enforcer state
  version                                          print the version (also --version, -version)
  help                                             print this help (also -h, --help)
`

func main() {
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, nil)))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := execute(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

// execute runs the command line and returns the exit code. Help and version need no configuration file.
func execute(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[0] {
	case "--version", "-version", "version":
		fmt.Fprintf(stdout, "swarmblock-client %s\n", version)
		return 0
	case "--help", "-h", "help":
		fmt.Fprint(stdout, usage)
		return 0
	}
	if !slices.Contains(commands, args[0]) {
		fmt.Fprintf(stderr, "error: unknown command %q\n%s", args[0], usage)
		return 2
	}
	err := run(ctx, args[0], args[1:], stdout)
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprint(stdout, usage)
		return 0
	}
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	return 0
}

func run(ctx context.Context, cmd string, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	// Parse errors are returned and printed once by execute; -h prints the usage there too.
	fs.SetOutput(io.Discard)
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
			return client.EnrollHandover(ctx, cfg, token, stdout)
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
			fmt.Fprintf(stdout, "enrolled as client %s in zone %s; master key installed as %s; waiting for approval by an administrator\n",
				id, zone, cfg.MasterKeyFile)
			return nil
		}
		zone, id, keyPath, err := client.EnrollDirect(ctx, cfg, token)
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "enrolled as client %s in zone %s; waiting for approval by an administrator\n", id, zone)
		fmt.Fprintf(stdout, "as root, install the master key: install -m 0644 %s %s\n", keyPath, cfg.MasterKeyFile)
		return nil
	case "daemon":
		return client.Run(ctx, cfg, version)
	case "docker-reader":
		return client.RunDockerReader(ctx, cfg)
	case "status":
		out, err := client.Status(ctx, cfg, *asJSON)
		if err != nil {
			return err
		}
		fmt.Fprint(stdout, out)
		return nil
	default:
		return fmt.Errorf("unknown command %q", cmd)
	}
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
