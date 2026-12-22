package source

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"strings"
	"syscall"
	"time"
)

const (
	fileReadChunk   = 64 << 10
	fileBytesPoll   = 8 << 20 // per poll; a larger backlog continues at once
	defaultMaxLine  = 8192
	defaultPollTime = time.Second
)

// FileConfig configures one tailed file.
type FileConfig struct {
	Path         string
	MaxLineLen   int           // default 8 KiB
	PollInterval time.Duration // default 1 s
	SourceID     string        // default "file:<path>"; the offset key stays "file:<path>"
	// ContainerTrust sets trust Container instead of the one derived from owner and permissions.
	ContainerTrust bool
	// CRI reads the Kubernetes/CRI format; the line timestamp is the event time.
	CRI bool
	// FromStart reads a file without stored offset from its beginning instead of its end.
	FromStart  bool
	MaxLineAge time.Duration // CRI only; default DefaultMaxLineAge
}

// FileTailer follows one file: rotation, truncation, partial and overlong lines, persisted offsets.
type FileTailer struct {
	cfg      FileConfig
	store    OffsetStore
	key      string
	sourceID string

	file        *os.File
	inode       uint64
	trust       Trust
	readPos     int64 // next byte to read
	committed   int64 // behind the last complete line; persisted
	savedInode  uint64
	savedOffset int64
	saved       bool

	partial     []byte
	discarding  bool
	initialized bool
	morePending bool
	rotating    bool  // a rotation was seen; the old file is read to rotatedEnd first
	rotatedEnd  int64 // length of the old file at detection

	droppedTooLong int
	droppedTooOld  int
	cri            *criAssembler
}

// NewFileTailer creates a tailer; the file is opened on the first Run pass.
func NewFileTailer(cfg FileConfig, store OffsetStore) *FileTailer {
	if cfg.MaxLineLen == 0 {
		cfg.MaxLineLen = defaultMaxLine
	}
	if cfg.PollInterval == 0 {
		cfg.PollInterval = defaultPollTime
	}
	if cfg.MaxLineAge == 0 {
		cfg.MaxLineAge = DefaultMaxLineAge
	}
	t := &FileTailer{cfg: cfg, store: store, key: "file:" + cfg.Path}
	t.sourceID = cfg.SourceID
	if t.sourceID == "" {
		t.sourceID = t.key
	}
	if cfg.CRI {
		t.cri = newCRIAssembler(cfg.MaxLineLen)
	}
	return t
}

// Run delivers lines to out until ctx ends.
func (t *FileTailer) Run(ctx context.Context, out chan<- Line) {
	defer t.close()
	for {
		if err := t.poll(ctx, out); err != nil && ctx.Err() == nil {
			slog.Warn("tail poll failed", "source", t.sourceID, "error", err)
		}
		if ctx.Err() != nil {
			return
		}
		if t.morePending {
			continue
		}
		// shortcut: polling instead of inotify, so a new line is seen up to one poll interval late; upgrade to
		// fsnotify if the latency matters.
		select {
		case <-ctx.Done():
			return
		case <-time.After(t.cfg.PollInterval):
		}
	}
}

func (t *FileTailer) close() {
	if t.file != nil {
		_ = t.file.Close()
		t.file = nil
	}
}

type openedFile struct {
	file  *os.File
	inode uint64
	size  int64
	trust Trust
}

// openRegular opens path without following symlinks and without blocking on FIFOs; only regular files are
// accepted. A missing file gives nil.
func openRegular(path string) (*openedFile, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if errors.Is(err, syscall.ELOOP) {
		return nil, fmt.Errorf("%s is a symlink, not a regular file (symlinks are not followed)", path)
	}
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	st := fi.Sys().(*syscall.Stat_t)
	return &openedFile{file: f, inode: st.Ino, size: fi.Size(), trust: trustFor(path, fi, st.Uid)}, nil
}

// trustFor gives LocalFile only if root or our own user owns the file and neither group nor others can write.
func trustFor(path string, fi fs.FileInfo, uid uint32) Trust {
	euid := uint32(os.Geteuid())
	switch {
	case uid != 0 && uid != euid:
		slog.Warn("log file has reduced trust: other owner, no immediate blocks", "path", path, "uid", uid)
		return LocalFileUntrusted
	case uint32(fi.Mode().Perm())&0o022 != 0:
		slog.Warn("log file has reduced trust: group or world writable, no immediate blocks", "path", path)
		return LocalFileUntrusted
	}
	return LocalFile
}

func (t *FileTailer) attach(o *openedFile, start int64) error {
	if _, err := o.file.Seek(start, io.SeekStart); err != nil {
		_ = o.file.Close()
		return err
	}
	t.close()
	t.file = o.file
	t.inode = o.inode
	if t.cfg.ContainerTrust {
		t.trust = Container
	} else {
		t.trust = o.trust
	}
	t.readPos, t.committed = start, start
	t.resetLineState()
	return nil
}

func (t *FileTailer) resetLineState() {
	t.partial = nil
	t.discarding = false
	if t.cri != nil {
		t.cri.reset()
	}
}

func (t *FileTailer) initialize(ctx context.Context) error {
	o, err := openRegular(t.cfg.Path)
	if err != nil {
		return err
	}
	if o != nil {
		rec, found, err := t.store.LoadOffset(ctx, t.key)
		if err != nil {
			_ = o.file.Close()
			return err
		}
		start := o.size
		switch {
		case found && rec.Inode == o.inode && rec.Offset <= o.size:
			start = rec.Offset
		case found:
			start = 0 // rotated or truncated while we were down
		case t.cfg.FromStart:
			start = 0
		}
		if err := t.attach(o, start); err != nil {
			return err
		}
	}
	t.initialized = true
	return nil
}

// poll reads everything new. Rotation: the old file is read up to its length at detection, then the new file
// from the beginning. A file that appears later is read from the beginning.
func (t *FileTailer) poll(ctx context.Context, out chan<- Line) error {
	if !t.initialized {
		if err := t.initialize(ctx); err != nil {
			return err
		}
	}
	t.morePending = false
	fi, err := os.Lstat(t.cfg.Path)
	switch {
	case err == nil && fi.Mode().IsRegular():
		ino := fi.Sys().(*syscall.Stat_t).Ino
		if t.file != nil && ino != t.inode {
			if !t.rotating {
				st, err := t.file.Stat()
				if err != nil {
					return err
				}
				t.rotating, t.rotatedEnd = true, st.Size()
			}
			if err := t.readAvailable(ctx, out); err != nil {
				return err
			}
			if t.morePending && t.readPos < t.rotatedEnd {
				t.persist(ctx)
				return nil
			}
			t.close()
			t.rotating = false
		}
		if t.file == nil {
			o, err := openRegular(t.cfg.Path)
			if err != nil {
				return err
			}
			if o != nil {
				if err := t.attach(o, 0); err != nil {
					return err
				}
			}
		}
	case err == nil:
		slog.Warn("log path is not a regular file", "path", t.cfg.Path)
	case errors.Is(err, fs.ErrNotExist):
	default:
		return err
	}
	if t.file != nil {
		if err := t.readAvailable(ctx, out); err != nil {
			return err
		}
	}
	t.persist(ctx)
	return nil
}

// persist stores the offset behind the last delivered line, if it changed.
func (t *FileTailer) persist(ctx context.Context) {
	if t.file == nil || (t.saved && t.savedInode == t.inode && t.savedOffset == t.committed) {
		return
	}
	err := t.store.SaveOffset(ctx, t.key, Offset{Inode: t.inode, Offset: t.committed})
	if err != nil {
		slog.Warn("cannot persist file offset", "source", t.sourceID, "error", err)
		return
	}
	t.saved, t.savedInode, t.savedOffset = true, t.inode, t.committed
}

func (t *FileTailer) readAvailable(ctx context.Context, out chan<- Line) error {
	size, err := t.fileSize()
	if err != nil {
		return err
	}
	if size < t.readPos { // truncated
		if _, err := t.file.Seek(0, io.SeekStart); err != nil {
			return err
		}
		t.readPos, t.committed = 0, 0
		t.resetLineState()
	}
	buf := make([]byte, fileReadChunk)
	var total int
	for {
		n, err := t.file.Read(buf)
		if n > 0 {
			if err := t.feed(ctx, out, buf[:n]); err != nil {
				return err
			}
			total += n
			if total >= fileBytesPoll {
				t.morePending = true
				return nil
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

func (t *FileTailer) fileSize() (int64, error) {
	fi, err := t.file.Stat()
	if err != nil {
		return 0, err
	}
	return fi.Size(), nil
}

// feed splits a chunk into lines. readPos moves on after the chunk; committed after each complete line.
func (t *FileTailer) feed(ctx context.Context, out chan<- Line, chunk []byte) error {
	base := t.readPos
	start := 0
	for i, b := range chunk {
		if b != '\n' {
			continue
		}
		if err := t.endLine(ctx, out, chunk[start:i]); err != nil {
			return err
		}
		t.committed = base + int64(i) + 1
		start = i + 1
	}
	t.bufferTail(chunk[start:])
	t.readPos = base + int64(len(chunk))
	return nil
}

func (t *FileTailer) rawLimit() int {
	if t.cri != nil {
		return t.cfg.MaxLineLen + criHeadMax
	}
	return t.cfg.MaxLineLen
}

// bufferTail keeps an incomplete line. An overlong one is dropped now, and the rest up to its newline.
func (t *FileTailer) bufferTail(tail []byte) {
	if t.discarding || len(tail) == 0 {
		return
	}
	t.partial = append(t.partial, tail...)
	if len(t.partial) > t.rawLimit() {
		t.discardCRIRaw()
		t.partial = nil
		t.discarding = true
		t.droppedTooLong++
		slog.Warn("line too long: truncated and discarded", "source", t.sourceID)
	}
}

// discardCRIRaw tells the CRI assembler about an overlong raw line before it is dropped.
func (t *FileTailer) discardCRIRaw() {
	if t.cri != nil {
		t.cri.discardRaw(t.partial[:min(len(t.partial), criHeadMax)])
	}
}

func (t *FileTailer) endLine(ctx context.Context, out chan<- Line, seg []byte) error {
	if t.discarding {
		t.discarding = false
		return nil
	}
	t.partial = append(t.partial, seg...)
	line := t.partial
	t.partial = nil
	if len(line) > t.rawLimit() {
		if t.cri != nil {
			t.cri.discardRaw(line[:min(len(line), criHeadMax)])
		}
		t.droppedTooLong++
		slog.Warn("line too long: truncated and discarded", "source", t.sourceID)
		return nil
	}
	now := time.Now()
	received := now
	var fields map[string]string
	if t.cri != nil {
		done, ok := t.cri.push(line)
		if !ok {
			return nil
		}
		at, ok := effectiveTime(done.timestamp, now, t.cfg.MaxLineAge)
		if !ok {
			t.droppedTooOld++
			return nil
		}
		received = at
		line = done.text
		fields = map[string]string{"stream": done.stream}
	}
	line = trimCR(line)
	if len(line) == 0 {
		return nil
	}
	return send(ctx, out, Line{
		SourceID:   t.sourceID,
		Text:       strings.ToValidUTF8(string(line), "\uFFFD"),
		Fields:     fields,
		ReceivedAt: received,
		Trust:      t.trust,
	})
}

func trimCR(b []byte) []byte {
	if n := len(b); n > 0 && b[n-1] == '\r' {
		return b[:n-1]
	}
	return b
}
