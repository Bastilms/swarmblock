package portal

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

// maxDisposableBytes bounds the list file before it is read.
const maxDisposableBytes = 8 << 20

// Disposable is a list of throw-away mail domains. A listed domain covers its subdomains.
type Disposable struct {
	domains map[string]bool
}

// LoadDisposable reads one domain per line; lines starting with '#' are comments.
func LoadDisposable(path string) (*Disposable, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("disposable domains: %w", err)
	}
	defer f.Close()
	return ParseDisposable(io.LimitReader(f, maxDisposableBytes+1))
}

// ParseDisposable reads the list from r; more than maxDisposableBytes is an error.
func ParseDisposable(r io.Reader) (*Disposable, error) {
	d := &Disposable{domains: map[string]bool{}}
	sc := bufio.NewScanner(r)
	n := 0
	for sc.Scan() {
		n += len(sc.Bytes()) + 1
		if n > maxDisposableBytes {
			return nil, errors.New("disposable domains: file too large")
		}
		line := strings.ToLower(strings.TrimSpace(sc.Text()))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		d.domains[strings.TrimSuffix(line, ".")] = true
	}
	return d, sc.Err()
}

// Listed reports whether domain or one of its parent domains is on the list.
func (d *Disposable) Listed(domain string) bool {
	if d == nil {
		return false
	}
	for rest := domain; rest != ""; {
		if d.domains[rest] {
			return true
		}
		i := strings.IndexByte(rest, '.')
		if i < 0 {
			break
		}
		rest = rest[i+1:]
	}
	return false
}
