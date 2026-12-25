// Command swarmblock-bouncer is the remote bouncer: it pushes the master's block list into Cloudflare, AWS WAF
// and OPNsense, serves it to consumers and to bouncer agents, and is started with `run`.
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
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/bouncer"
	"git.ar21.de/sebleh/swarmblock/internal/bouncer/agent"
	"git.ar21.de/sebleh/swarmblock/internal/fsutil"
)

// version is set at build time with -X main.version=<packaging/VERSION>.
var version = "dev"

const usage = `usage: swarmblock-bouncer <command> [flags]

commands:
  run          run the bouncer (--config FILE [--reset-rollback-state])
  enroll       enroll with the master (--config FILE --token-file FILE)
  status       show enrollment and state (--config FILE)
  agent-token  create a one-time token for a bouncer agent (--config FILE --name NAME [--ttl 1h])
  pull-token   manage pull tokens: create|list|revoke (--config FILE ...)
  agent        bouncer agent: enroll (--config FILE --token-file FILE), fetch, apply (--config FILE)
  version      print the version (also --version, -version)
`

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "swarmblock-bouncer:", err)
		os.Exit(1)
	}
}

func run(args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	switch args[0] {
	case "--version", "-version", "version":
		fmt.Fprintf(out, "swarmblock-bouncer %s\n", version)
		return nil
	case "run":
		return cmdRun(args[1:])
	case "enroll":
		return cmdEnroll(args[1:])
	case "status":
		return cmdStatus(args[1:], out)
	case "agent-token":
		return cmdAgentToken(args[1:], out)
	case "pull-token":
		return cmdPullToken(args[1:], out)
	case "agent":
		return cmdAgent(args[1:])
	}
	return fmt.Errorf("unknown command %q\n%s", args[0], usage)
}

// newFlags returns the flag set of one command; errors are returned, not printed twice.
func newFlags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs
}

func loadConfig(path string) (bouncer.Config, error) {
	if path == "" {
		return bouncer.Config{}, errors.New("--config is required")
	}
	return bouncer.LoadConfig(path)
}

func cmdRun(args []string) error {
	fs := newFlags("run")
	config := fs.String("config", "", "configuration file")
	reset := fs.Bool("reset-rollback-state", false, "delete the state file (deliberate reset of the rollback protection)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := loadConfig(*config)
	if err != nil {
		return err
	}
	if err := needServiceUser(os.Geteuid(), cfg.ServiceUser, "run", *config); err != nil {
		return err
	}
	if *reset {
		if err := os.Remove(filepath.Join(cfg.StateDir, "state.json")); err != nil && !os.IsNotExist(err) {
			return err
		}
		slog.Warn("rollback state reset")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return bouncer.Run(ctx, cfg, version)
}

func cmdEnroll(args []string) error {
	fs := newFlags("enroll")
	config := fs.String("config", "", "configuration file")
	tokenFile := fs.String("token-file", "", "file with the enrollment token; - reads stdin")
	handover := fs.Bool("handover", false, "internal: enrollment started by root, result on stdout")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := loadConfig(*config)
	if err != nil {
		return err
	}
	token, err := readToken(*tokenFile)
	if err != nil {
		return err
	}
	ctx := context.Background()
	if *handover {
		return bouncer.EnrollHandover(ctx, cfg.StateDir, token, os.Stdout)
	}
	if os.Geteuid() == 0 {
		abs, err := filepath.Abs(*config)
		if err != nil {
			return err
		}
		zone, id, err := bouncer.EnrollAsRoot(ctx, abs, cfg, token)
		if err != nil {
			return err
		}
		fmt.Printf("enrolled as %s in zone %s as user %s\n", id, zone, cfg.ServiceUser)
		return nil
	}
	zone, id, err := bouncer.Enroll(ctx, cfg.StateDir, token)
	if err != nil {
		return err
	}
	fmt.Printf("enrolled as %s in zone %s\n", id, zone)
	return nil
}

// needServiceUser refuses a command that writes the state directory when it runs as root: the files would belong
// to root, and the service user could not read them afterwards.
func needServiceUser(euid int, serviceUser, sub, configPath string) error {
	if euid != 0 {
		return nil
	}
	return fmt.Errorf("%s writes the state directory and must run as the service user %s: sudo -u %s swarmblock-bouncer %s --config %s",
		sub, serviceUser, serviceUser, sub, configPath)
}

// readToken reads the one-time token from a file that no other user may read, or from stdin for "-".
func readToken(path string) (string, error) {
	if path == "" {
		return "", errors.New("--token-file is required")
	}
	if path == "-" {
		b, err := io.ReadAll(io.LimitReader(os.Stdin, 4096))
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(string(b)), nil
	}
	b, err := fsutil.ReadLimited(path, 4096, fsutil.ForbidSecret)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

func cmdStatus(args []string, out io.Writer) error {
	fs := newFlags("status")
	config := fs.String("config", "", "configuration file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := loadConfig(*config)
	if err != nil {
		return err
	}
	info, err := bouncer.Status(context.Background(), cfg.StateDir)
	if err != nil {
		return err
	}
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintf(w, "zone\t%s\n", info.Zone)
	fmt.Fprintf(w, "bouncer\t%s\n", info.ID)
	fmt.Fprintf(w, "list version\t%d\n", info.Version)
	fmt.Fprintf(w, "valid until\t%s\n", msTime(info.ValidUntilMs))
	fmt.Fprintf(w, "stored blocks\t%d\n", info.Blocks)
	if info.MasterDryRun != nil {
		fmt.Fprintf(w, "master dry run\t%t\n", *info.MasterDryRun)
	}
	return w.Flush()
}

func msTime(ms int64) string {
	if ms == 0 {
		return "-"
	}
	return time.UnixMilli(ms).UTC().Format(time.RFC3339)
}

func cmdAgentToken(args []string, out io.Writer) error {
	fs := newFlags("agent-token")
	config := fs.String("config", "", "configuration file")
	name := fs.String("name", "", "agent name")
	ttl := fs.Duration("ttl", time.Hour, "lifetime of the token")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := loadConfig(*config)
	if err != nil {
		return err
	}
	if cfg.AgentPull == nil {
		return errors.New("agent_pull is not configured")
	}
	if err := needServiceUser(os.Geteuid(), cfg.ServiceUser, "agent-token", *config); err != nil {
		return err
	}
	token, err := bouncer.CreateAgentToken(cfg, *name, *ttl, time.Now())
	if err != nil {
		return err
	}
	fmt.Fprintln(out, token)
	return nil
}

func cmdPullToken(args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: pull-token create|list|revoke --config FILE ...")
	}
	fs := newFlags("pull-token")
	config := fs.String("config", "", "configuration file")
	name := fs.String("name", "", "token name")
	networks := fs.String("networks", "", "comma-separated consumer networks; empty means any")
	ttl := fs.Duration("ttl", 30*24*time.Hour, "lifetime of the token")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	cfg, err := loadConfig(*config)
	if err != nil {
		return err
	}
	info, err := bouncer.Status(context.Background(), cfg.StateDir)
	if err != nil {
		return err
	}
	path := bouncer.PullTokensPath(cfg)
	if args[0] == "create" || args[0] == "revoke" {
		if err := needServiceUser(os.Geteuid(), cfg.ServiceUser, "pull-token "+args[0], *config); err != nil {
			return err
		}
	}
	switch args[0] {
	case "create":
		var nets []string
		if *networks != "" {
			nets = strings.Split(*networks, ",")
		}
		secret, err := bouncer.CreatePullToken(path, *name, info.Zone, nets, *ttl, time.Now())
		if err != nil {
			return err
		}
		fmt.Fprintln(out, secret)
	case "list":
		toks, err := bouncer.ListPullTokens(path)
		if err != nil {
			return err
		}
		w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "NAME\tZONE\tEXPIRES\tREVOKED")
		for _, t := range toks {
			fmt.Fprintf(w, "%s\t%s\t%s\t%t\n", t.Name, t.Zone, msTime(t.ExpiresMs), t.Revoked)
		}
		return w.Flush()
	case "revoke":
		n, err := bouncer.RevokePullToken(path, *name)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "revoked %d token(s)\n", n)
	default:
		return fmt.Errorf("unknown pull-token command %q", args[0])
	}
	return nil
}

// cmdAgent runs the bouncer agent: enroll once, then fetch (unprivileged) and apply (privileged) as two processes.
func cmdAgent(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: agent enroll|fetch|apply --config FILE")
	}
	fs := newFlags("agent " + args[0])
	config := fs.String("config", "", "agent configuration file")
	tokenFile := fs.String("token-file", "", "file with the enrollment token (enroll only)")
	handover := fs.Bool("handover", false, "internal: enrollment started by root, result on stdout")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *config == "" {
		return errors.New("--config is required")
	}
	cfg, err := agent.LoadConfig(*config)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	switch args[0] {
	case "enroll":
		token, err := readToken(*tokenFile)
		if err != nil {
			return err
		}
		if *handover {
			return agent.EnrollHandover(ctx, cfg, token, os.Stdout)
		}
		if os.Geteuid() == 0 {
			abs, err := filepath.Abs(*config)
			if err != nil {
				return err
			}
			id, err := agent.EnrollAsRoot(ctx, abs, cfg, token)
			if err != nil {
				return err
			}
			fmt.Printf("agent enrolled as %s in zone %s as user %s\n", id, cfg.Zone, cfg.ServiceUser)
			return nil
		}
		id, err := agent.Enroll(ctx, cfg, token)
		if err != nil {
			return err
		}
		fmt.Printf("agent enrolled as %s in zone %s\n", id, cfg.Zone)
		return nil
	case "fetch":
		return agent.RunFetch(ctx, cfg)
	case "apply":
		return agent.RunApply(ctx, cfg)
	}
	return fmt.Errorf("unknown agent command %q", args[0])
}
