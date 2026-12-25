// Package ctl is the admin command line tool of swarmblock: the command table, the connection to the
// admin API and the output. The help text is generated from the command table in commands.go.
package ctl

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"slices"
	"strings"
)

// Exit codes of swarmblockctl.
const (
	ExitOK    = 0
	ExitError = 1
	ExitUsage = 2
)

// usageError is a wrong invocation; it exits with ExitUsage.
type usageError struct{ msg string }

func (e usageError) Error() string { return e.msg }

func usagef(format string, a ...any) error {
	return usageError{fmt.Sprintf(format, a...)}
}

// globals are the options every command accepts, before or after the command.
type globals struct {
	URL, CA, TokenFile, Config string
	TokenStdin, JSON, Yes      bool
}

// register adds the global options to fs. A command that has its own --token-file keeps it.
func (g *globals) register(fs *flag.FlagSet) {
	fs.StringVar(&g.URL, "url", g.URL, "URL of the admin API (https://host:port, TLS 1.3 with X25519MLKEM768 only; http:// only to 127.0.0.0/8, ::1 or localhost); otherwise url of the configuration file")
	fs.StringVar(&g.CA, "ca", g.CA, "PEM or DER file of the CA certificates that sign the admin certificate "+
		"(optional; default the system roots); otherwise ca of the configuration file")
	fs.StringVar(&g.Config, "config", g.Config, "configuration file (default ~/.config/swarmblock/ctl.toml)")
	fs.BoolVar(&g.TokenStdin, "token-stdin", g.TokenStdin, "read the API token from stdin (one line)")
	fs.BoolVar(&g.JSON, "json", g.JSON, "output JSON instead of tables")
	fs.BoolVar(&g.Yes, "yes", g.Yes, "do not ask before destructive commands")
	if fs.Lookup("token-file") == nil {
		fs.StringVar(&g.TokenFile, "token-file", g.TokenFile, "file with the API token (mode 0600)")
	}
}

// runFn runs a command with its positional arguments.
type runFn func(ctx context.Context, e *env, pos []string) error

// command is one row of the command table.
type command struct {
	path        string                       // words, e.g. "zone policy get"
	args        string                       // positional arguments as shown in help, e.g. "<zone> <file>"
	summary     string                       // one line for the help
	destructive bool                         // asks for confirmation unless --yes
	build       func(fs *flag.FlagSet) runFn // registers the options and returns the behaviour
}

// env is the state of one run: streams, global options and the API client once it is needed.
type env struct {
	g    globals
	in   *bufio.Reader
	out  io.Writer
	errw io.Writer
	api  *apiClient
}

// Main runs swarmblockctl with the arguments after the program name and returns the exit code.
func Main(ctx context.Context, args []string, in io.Reader, out, errw io.Writer) int {
	e := &env{in: bufio.NewReader(in), out: out, errw: errw}
	err := run(ctx, args, e)
	var ue usageError
	switch {
	case err == nil:
		return ExitOK
	case errors.As(err, &ue):
		fmt.Fprintf(errw, "swarmblockctl: %s\nsee 'swarmblockctl help'\n", safe(ue.msg))
		return ExitUsage
	default:
		fmt.Fprintf(errw, "swarmblockctl: %s\n", safe(err.Error()))
		return ExitError
	}
}

func run(ctx context.Context, args []string, e *env) error {
	top := newFlagSet()
	e.g.register(top)
	if err := top.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return printHelp(e)
		}
		return usagef("%v", err)
	}
	rest := top.Args()
	if len(rest) == 0 {
		return usagef("no command given")
	}
	if rest[0] == "help" {
		return printHelp(e)
	}
	cmd, n := lookup(rest)
	if cmd == nil {
		return usagef("unknown command %q", rest[0])
	}
	return e.exec(ctx, cmd, rest[n:])
}

// lookup finds the longest command whose words start the arguments; it returns the number of words.
func lookup(words []string) (*command, int) {
	var best *command
	n := 0
	for i := range commands {
		p := strings.Fields(commands[i].path)
		if len(p) > n && len(p) <= len(words) && slices.Equal(p, words[:len(p)]) {
			best, n = &commands[i], len(p)
		}
	}
	return best, n
}

func (e *env) exec(ctx context.Context, cmd *command, args []string) error {
	fs := newFlagSet()
	fn := cmd.build(fs)
	e.g.register(fs)
	pos, err := parseIntermixed(fs, args)
	switch {
	case errors.Is(err, flag.ErrHelp):
		return cmd.help(e.out, fs)
	case err != nil:
		return usagef("%v", err)
	}
	if want := len(strings.Fields(cmd.args)); len(pos) != want {
		return usagef("%q takes %d argument(s), got %d", cmd.path, want, len(pos))
	}
	if cmd.destructive && !e.g.Yes {
		if err := e.confirm(strings.TrimSpace(cmd.path + " " + strings.Join(pos, " "))); err != nil {
			return err
		}
	}
	return fn(ctx, e, pos)
}

// confirm asks on stderr and reads the answer from stdin; only y or yes continue.
func (e *env) confirm(what string) error {
	fmt.Fprintf(e.errw, "run '%s'? [y/N] ", what)
	line, err := e.readLine(maxAnswerBytes)
	if err != nil {
		return errors.New("not confirmed: no answer on stdin (use --yes to skip the question)")
	}
	if a := strings.ToLower(strings.TrimSpace(line)); a == "y" || a == "yes" {
		return nil
	}
	return errors.New("not confirmed")
}

// maxAnswerBytes bounds one line read from stdin for an answer or a secret.
const maxAnswerBytes = 4 << 10

// readLine reads one line from stdin, at most max bytes. A line that ends at EOF counts too.
func (e *env) readLine(max int) (string, error) {
	var line []byte
	for {
		chunk, err := e.in.ReadSlice('\n')
		line = append(line, chunk...)
		if len(line) > max {
			return "", fmt.Errorf("stdin line is longer than %d bytes", max)
		}
		switch {
		case err == nil:
			return string(line), nil
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		case errors.Is(err, io.EOF) && len(line) > 0:
			return string(line), nil
		default:
			return "", err
		}
	}
}

// parseIntermixed parses options that come before, between or after the positional arguments.
func parseIntermixed(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		args = fs.Args()
		if len(args) == 0 {
			return pos, nil
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}

func newFlagSet() *flag.FlagSet {
	fs := flag.NewFlagSet("swarmblockctl", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs
}

func (c *command) help(w io.Writer, fs *flag.FlagSet) error {
	parts := []string{"usage: swarmblockctl", c.path}
	if c.args != "" {
		parts = append(parts, c.args)
	}
	fmt.Fprintf(w, "%s [options]\n\n%s\n\noptions:\n", strings.Join(parts, " "), c.summary)
	fs.SetOutput(w)
	fs.PrintDefaults()
	return nil
}

func printHelp(e *env) error {
	w := e.out
	fmt.Fprintln(w, "usage: swarmblockctl [options] <command> [arguments] [options]")
	fmt.Fprintln(w, "\ncommands:")
	for _, c := range commands {
		fmt.Fprintf(w, "  %-44s %s\n", strings.TrimSpace(c.path+" "+c.args), c.summary)
	}
	fmt.Fprintln(w, "\nglobal options (also accepted after the command):")
	fs := newFlagSet()
	(&globals{}).register(fs)
	fs.SetOutput(w)
	fs.PrintDefaults()
	fmt.Fprintln(w, "\nversion: print the version (also --version, -version)")
	fmt.Fprintln(w, "\nexit codes: 0 ok, 1 error, 2 usage. Destructive commands ask first unless --yes.")
	return nil
}
