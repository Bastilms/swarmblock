package source

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/scenario"
)

// Kubernetes pod logs are read from the node's file system, not from the API server. The runtime writes
// <base>/<namespace>_<pod>_<uid>/<container>/<n>.log in CRI format, n being the restart counter. Only pods that
// match a selector are read. The trust is always Container: the content comes from the container.

const (
	k8sFilesPerContainer = 2 // current and previous run, so the last lines before a crash are kept
	k8sMaxTailers        = 256
	k8sOverflowWarnEvery = time.Minute
	k8sOffsetMaxAge      = 7 * 24 * time.Hour
	k8sPruneEvery        = time.Hour
)

// PodSelector selects pods by exact namespace and container and by pod name. The pod name is exact or a
// prefix followed by "*". Whoever may create pods in the namespace can create matching pods, so exact names
// are preferable where others have write access.
type PodSelector struct {
	Namespace string
	Pod       string
	Container string
	Source    string // logical source name: source ID "k8s:<Source>"
}

// KubernetesConfig configures the Kubernetes source.
type KubernetesConfig struct {
	BaseDir             string // for example /var/log/pods
	Selectors           []PodSelector
	MaxFilesPerSelector int           // default 64
	ScanInterval        time.Duration // default 5 s
	MaxLineLen          int
	MaxLineAge          time.Duration
}

var (
	k8sNameRe   = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$`)
	k8sPrefixRe = regexp.MustCompile(`^[a-z0-9.-]+$`) // pod name prefix before "*"
)

// validK8sName checks a DNS-1123 name: up to 253 characters.
func validK8sName(s string) bool {
	return len(s) <= 253 && k8sNameRe.MatchString(s)
}

func (s PodSelector) validate() error {
	ok := validK8sName(s.Namespace) && validK8sName(s.Container) && scenario.ValidAppName(s.Source)
	if p, prefix := strings.CutSuffix(s.Pod, "*"); prefix {
		ok = ok && p != "" && len(p) <= 253 && k8sPrefixRe.MatchString(p)
	} else {
		ok = ok && validK8sName(s.Pod)
	}
	if !ok {
		return fmt.Errorf("kubernetes: invalid selector %+v", s)
	}
	return nil
}

func (s PodSelector) matchesPod(ns, pod string) bool {
	if ns != s.Namespace {
		return false
	}
	if p, ok := strings.CutSuffix(s.Pod, "*"); ok {
		return len(pod) > len(p) && strings.HasPrefix(pod, p)
	}
	return pod == s.Pod
}

// k8sTarget is one log file to follow.
type k8sTarget struct {
	path   string
	source string
	mtime  time.Time
}

// restartNumber returns n of "<n>.log".
func restartNumber(name string) (int, bool) {
	num, ok := strings.CutSuffix(name, ".log")
	if !ok || num == "" || !isDigits(num) {
		return 0, false
	}
	n, err := strconv.Atoi(num)
	return n, err == nil
}

// scanTargets returns the files to follow: per selector the newest files by modification time, at most
// max files per selector, and at most k8sMaxTailers in total. overflow counts the files that were left out.
func scanTargets(base string, sels []PodSelector, maxPerSel int) (targets []k8sTarget, overflow int, err error) {
	pods, err := os.ReadDir(base)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	perSel := make([][]k8sTarget, len(sels))
	for _, pod := range pods {
		if !pod.IsDir() { // symlinked directories are skipped
			continue
		}
		parts := strings.Split(pod.Name(), "_")
		if len(parts) != 3 {
			continue
		}
		ns, podName := parts[0], parts[1]
		for si, sel := range sels {
			if !sel.matchesPod(ns, podName) {
				continue
			}
			perSel[si] = append(perSel[si], containerFiles(filepath.Join(base, pod.Name()), sel.Container, sel.Source)...)
		}
	}
	seen := make(map[string]bool)
	for _, list := range perSel {
		sort.Slice(list, func(i, j int) bool { return list[i].mtime.After(list[j].mtime) })
		taken := 0
		for _, t := range list {
			if seen[t.path] {
				continue
			}
			if taken >= maxPerSel || len(targets) >= k8sMaxTailers {
				overflow++
				continue
			}
			seen[t.path] = true
			taken++
			targets = append(targets, t)
		}
	}
	return targets, overflow, nil
}

// containerFiles returns the newest k8sFilesPerContainer "<n>.log" files of one container.
func containerFiles(podDir, container, source string) []k8sTarget {
	ctrDirs, err := os.ReadDir(podDir)
	if err != nil {
		return nil
	}
	var out []k8sTarget
	for _, c := range ctrDirs {
		if c.Name() != container || !c.IsDir() {
			continue
		}
		ctrDir := filepath.Join(podDir, c.Name())
		files, err := os.ReadDir(ctrDir)
		if err != nil {
			continue
		}
		type numbered struct {
			n    int
			path string
		}
		var logs []numbered
		for _, f := range files {
			if n, ok := restartNumber(f.Name()); ok && f.Type().IsRegular() {
				logs = append(logs, numbered{n, filepath.Join(ctrDir, f.Name())})
			}
		}
		sort.Slice(logs, func(i, j int) bool { return logs[i].n > logs[j].n })
		for i, l := range logs {
			if i >= k8sFilesPerContainer {
				break
			}
			fi, err := os.Lstat(l.path)
			if err != nil {
				continue
			}
			out = append(out, k8sTarget{path: l.path, source: "k8s:" + source, mtime: fi.ModTime()})
		}
	}
	return out
}

// RunKubernetes follows the selected pods until ctx ends. Files that appear after the first scan are read from
// their beginning; files found on the first scan without a stored offset from their end.
func RunKubernetes(ctx context.Context, cfg KubernetesConfig, store OffsetStore, out chan<- Line) error {
	if len(cfg.Selectors) == 0 {
		return errors.New("kubernetes: no pods configured")
	}
	for _, s := range cfg.Selectors {
		if err := s.validate(); err != nil {
			return err
		}
	}
	if cfg.MaxFilesPerSelector == 0 {
		cfg.MaxFilesPerSelector = 64
	}
	if cfg.ScanInterval == 0 {
		cfg.ScanInterval = 5 * time.Second
	}
	tctx, cancelAll := context.WithCancel(ctx)
	var wg sync.WaitGroup
	tailers := make(map[string]context.CancelFunc)
	defer func() {
		cancelAll()
		wg.Wait()
	}()
	first := true
	var lastOverflowWarn, lastPrune time.Time
	for {
		targets, overflow, err := scanTargets(cfg.BaseDir, cfg.Selectors, cfg.MaxFilesPerSelector)
		if err != nil {
			slog.Warn("cannot scan pod logs", "base", cfg.BaseDir, "error", err)
		}
		if overflow > 0 && time.Since(lastOverflowWarn) > k8sOverflowWarnEvery {
			slog.Warn("pod log files ignored over the limit", "ignored", overflow)
			lastOverflowWarn = time.Now()
		}
		wanted := make(map[string]bool, len(targets))
		for _, t := range targets {
			wanted[t.path] = true
			if _, running := tailers[t.path]; running {
				continue
			}
			tcfg := FileConfig{
				Path:           t.path,
				SourceID:       t.source,
				ContainerTrust: true,
				CRI:            true,
				FromStart:      !first,
				MaxLineLen:     cfg.MaxLineLen,
				MaxLineAge:     cfg.MaxLineAge,
			}
			tctx2, cancel := context.WithCancel(tctx)
			tailers[t.path] = cancel
			wg.Add(1)
			go func() {
				defer wg.Done()
				NewFileTailer(tcfg, store).Run(tctx2, out)
			}()
		}
		for path, cancel := range tailers {
			if !wanted[path] {
				cancel()
				delete(tailers, path)
			}
		}
		first = false
		if time.Since(lastPrune) > k8sPruneEvery {
			pruneOffsets(ctx, store, cfg.BaseDir)
			lastPrune = time.Now()
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(cfg.ScanInterval):
		}
	}
}

// pruneOffsets deletes offsets of pod log files that have been gone for a week.
func pruneOffsets(ctx context.Context, store OffsetStore, base string) {
	keys, err := store.ListOffsets(ctx, "file:"+base+"/")
	if err != nil {
		slog.Warn("cannot list pod log offsets", "error", err)
		return
	}
	for key, updated := range keys {
		if time.Since(updated) < k8sOffsetMaxAge {
			continue
		}
		if _, err := os.Lstat(strings.TrimPrefix(key, "file:")); !errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err := store.DeleteOffset(ctx, key); err != nil {
			slog.Warn("cannot delete pod log offset", "error", err)
		}
	}
}
