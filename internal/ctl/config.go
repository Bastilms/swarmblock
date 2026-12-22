package ctl

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/BurntSushi/toml"

	"git.ar21.de/sebleh/swarmblock/internal/fsutil"
)

// Environment variable with the API token.
const tokenEnv = "SWARMBLOCK_TOKEN"

const (
	maxConfigBytes = 64 << 10
	maxTokenBytes  = 4 << 10
	maxCABytes     = 64 << 10
)

// fileConfig is ctl.toml. Unknown keys are an error. ca is optional: without it the certificate of the admin
// API is checked against the system roots. url is https, or http only to loopback: a master without certificate
// files serves plain HTTP on loopback, and the traffic then never leaves the host.
type fileConfig struct {
	URL       string `toml:"url"`
	CA        string `toml:"ca"`
	TokenFile string `toml:"token_file"`
}

// loadFileConfig reads the configuration file: the given one must exist, the default one may be missing.
func loadFileConfig(path string) (fileConfig, error) {
	var fc fileConfig
	explicit := path != ""
	if !explicit {
		home, err := os.UserHomeDir()
		if err != nil {
			return fc, nil
		}
		path = filepath.Join(home, ".config", "swarmblock", "ctl.toml")
	}
	data, err := fsutil.ReadLimited(expandHome(path), maxConfigBytes, 0)
	if errors.Is(err, fs.ErrNotExist) && !explicit {
		return fc, nil
	}
	if err != nil {
		return fc, fmt.Errorf("configuration: %w", err)
	}
	md, err := toml.Decode(string(data), &fc)
	if err != nil {
		return fc, fmt.Errorf("configuration %s: %w", path, err)
	}
	if und := md.Undecoded(); len(und) > 0 {
		return fc, fmt.Errorf("configuration %s: unknown key %s", path, und[0])
	}
	return fc, nil
}

// readToken takes the API token from stdin, else from SWARMBLOCK_TOKEN, else from the token file.
// Its value never appears in an error.
func (e *env) readToken(fc fileConfig) (string, error) {
	var raw string
	switch path := firstNonEmpty(e.g.TokenFile, fc.TokenFile); {
	case e.g.TokenStdin:
		line, err := e.readLine(maxTokenBytes)
		if err != nil {
			return "", errors.New("cannot read the token from stdin")
		}
		raw = line
	case os.Getenv(tokenEnv) != "":
		raw = os.Getenv(tokenEnv)
	case path != "":
		data, err := fsutil.ReadLimited(expandHome(path), maxTokenBytes, 0o077)
		if err != nil {
			return "", fmt.Errorf("token file: %w", err)
		}
		raw = string(data)
	default:
		return "", fmt.Errorf("no token: use --token-file, --token-stdin or %s", tokenEnv)
	}
	token := strings.TrimSpace(raw)
	if token == "" {
		return "", errors.New("the token is empty")
	}
	return token, nil
}

// loadCA reads the CA certificates of the admin API, PEM or DER, and returns a pool that trusts exactly them.
func loadCA(path string) (*x509.CertPool, error) {
	data, err := fsutil.ReadLimited(expandHome(path), maxCABytes, 0)
	if err != nil {
		return nil, fmt.Errorf("ca: %w", err)
	}
	var certs []*x509.Certificate
	for rest := data; ; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("ca %s: %w", path, err)
		}
		certs = append(certs, c)
	}
	if len(certs) == 0 {
		c, err := x509.ParseCertificate(data)
		if err != nil {
			return nil, fmt.Errorf("ca %s: not a certificate", path)
		}
		certs = append(certs, c)
	}
	pool := x509.NewCertPool()
	for _, c := range certs {
		pool.AddCert(c)
	}
	return pool, nil
}

// connect builds the API client from the arguments and the configuration file.
func (e *env) connect() (*apiClient, error) {
	fc, err := loadFileConfig(e.g.Config)
	if err != nil {
		return nil, err
	}
	rawURL := firstNonEmpty(e.g.URL, fc.URL)
	if rawURL == "" {
		return nil, errors.New("no url: use --url or url in the configuration file")
	}
	token, err := e.readToken(fc)
	if err != nil {
		return nil, err
	}
	var roots *x509.CertPool
	if caPath := firstNonEmpty(e.g.CA, fc.CA); caPath != "" {
		if roots, err = loadCA(caPath); err != nil {
			return nil, err
		}
	}
	return newAPIClient(rawURL, roots, token)
}

// call sends one request to the admin API; the client is built on first use.
func (e *env) call(ctx context.Context, method, path string, body any) ([]byte, error) {
	if e.api == nil {
		api, err := e.connect()
		if err != nil {
			return nil, err
		}
		e.api = api
	}
	return e.api.do(ctx, method, path, body)
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

func expandHome(p string) string {
	if rest, ok := strings.CutPrefix(p, "~/"); ok {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, rest)
		}
	}
	return p
}

// readSecret returns the first line of a file (mode 0600 or 0400) or of stdin for "-".
func (e *env) readSecret(path string) (string, error) {
	if path == "-" {
		line, err := e.readLine(maxTokenBytes)
		if err != nil {
			return "", errors.New("cannot read from stdin")
		}
		return firstLine(line), nil
	}
	data, err := fsutil.ReadLimited(expandHome(path), maxTokenBytes, 0o077)
	if err != nil {
		return "", err
	}
	return firstLine(string(data)), nil
}

// readIdentity returns a login identity from a file or stdin ("-"), at most maxIdentityBytes.
func (e *env) readIdentity(path string) (string, error) {
	var data []byte
	var err error
	if path == "-" {
		data, err = io.ReadAll(io.LimitReader(e.in, maxIdentityBytes+1))
	} else {
		data, err = fsutil.ReadLimited(expandHome(path), maxIdentityBytes, 0)
	}
	if err != nil {
		return "", fmt.Errorf("identity: %w", err)
	}
	if len(data) > maxIdentityBytes {
		return "", fmt.Errorf("identity is larger than %d bytes", maxIdentityBytes)
	}
	return strings.TrimSpace(string(data)), nil
}

// maxIdentityBytes bounds identity files; an e-mail address has at most 254 bytes.
const maxIdentityBytes = 4096

func firstLine(s string) string {
	line, _, _ := strings.Cut(s, "\n")
	return strings.TrimRight(line, "\r")
}
