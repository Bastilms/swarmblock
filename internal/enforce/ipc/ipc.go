// Package ipc is the local protocol between the daemon and the enforcer: one JSON object per line over a Unix
// socket. A connection serves requests until it ends. Only the configured user may connect (SO_PEERCRED).
package ipc

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// Kinds of Request.
const (
	KindForward        = "forward"         // Message and Signed: a list or control frame, passed on unchanged
	KindImmediate      = "immediate"       // Immediate: local block of one address
	KindExtraProtected = "extra_protected" // Addrs: master addresses resolved by the daemon
	KindStatus         = "status"
)

// Message kinds of KindForward.
const (
	MsgSnapshot = "snapshot"
	MsgDelta    = "delta"
	MsgControl  = "control"
)

// Outcomes of a Response.
const (
	Applied           = "applied"
	Blocked           = "blocked"
	WouldBlock        = "would_block"
	AlreadyBlocked    = "already_blocked"
	RejectedInvalid   = "rejected_invalid"
	RejectedTooWide   = "rejected_too_wide"
	RejectedProtected = "rejected_protected"
	RejectedLimit     = "rejected_limit"
	RejectedSignature = "rejected_signature"
	NeedSnapshot      = "need_snapshot"
	Error             = "error"
)

// Scopes of Immediate.
const (
	ScopeAddress = "address"
	ScopeSlash64 = "slash64" // IPv6 only: the /64 is blocked
)

// Request is one request of the daemon. Only the fields of its Kind are used.
type Request struct {
	Kind      string       `json:"kind"`
	Message   string       `json:"message,omitempty"`
	Signed    *wire.Signed `json:"signed,omitempty"`
	Immediate *Immediate   `json:"immediate,omitempty"`
	Addrs     []netip.Addr `json:"addrs,omitempty"`
}

// Immediate asks for a local block of one address (or /64) for TTLSecs.
type Immediate struct {
	IP       netip.Addr `json:"ip"`
	Scope    string     `json:"scope"`
	Scenario string     `json:"scenario"` // only for log and status
	TTLSecs  uint32     `json:"ttl_secs"`
}

// Response answers one request. Status is set for KindStatus.
type Response struct {
	Outcome string  `json:"outcome"`
	Detail  string  `json:"detail,omitempty"`
	Status  *Status `json:"status,omitempty"`
}

// Status is the answer to KindStatus: the heartbeat report plus the details the local status command shows.
type Status struct {
	wire.EnforcerReport
	ControlExpired   bool     `json:"control_expired,omitempty"`
	MaxReached       bool     `json:"max_duration_reached,omitempty"`
	ListState        string   `json:"list_state"` // empty, valid or expired
	MasterReachable  bool     `json:"master_reachable"`
	LocalEntries     int      `json:"local_entries"`
	ProtectedEntries int      `json:"protected_entries"`
	Extra            []string `json:"extra_protected,omitempty"`
}

// ErrTooLong is returned for a line over the size limit.
var ErrTooLong = errors.New("message larger than the limit")

// ReadLine reads one line without its line ending. The line may not exceed max bytes; the reader never holds
// more than max plus one buffer.
func ReadLine(r *bufio.Reader, max int) ([]byte, error) {
	var buf []byte
	for {
		chunk, err := r.ReadSlice('\n')
		buf = append(buf, chunk...)
		if len(buf) > max+1 {
			return nil, ErrTooLong
		}
		switch {
		case err == nil:
			return buf[:len(buf)-1], nil
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		default:
			return nil, err
		}
	}
}

// readRequest reads one request line. The first chunk decides the limit: a forwarded list may be as large as
// large, anything else only small. The rest of a small request is never buffered beyond small.
func readRequest(r *bufio.Reader, small, large int) ([]byte, error) {
	var buf []byte
	limit, decided := small, false
	for {
		chunk, err := r.ReadSlice('\n')
		buf = append(buf, chunk...)
		if !decided && (len(buf) >= len(listHeads[0]) || bytes.IndexByte(buf, '\n') >= 0) {
			decided = true
			if isListHead(buf) {
				limit = large
			}
		}
		if len(buf) > limit+1 {
			return nil, ErrTooLong
		}
		switch {
		case err == nil:
			return buf[:len(buf)-1], nil
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		default:
			return nil, err
		}
	}
}

func isListHead(b []byte) bool {
	for _, h := range listHeads {
		if bytes.HasPrefix(b, h) {
			return true
		}
	}
	return false
}

// Call sends one request on a new connection and returns the answer.
func Call(ctx context.Context, socket string, req Request, maxBytes int) (Response, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", socket)
	if err != nil {
		return Response{}, fmt.Errorf("enforcer socket %s: %w", socket, err)
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	line, err := json.Marshal(req)
	if err != nil {
		return Response{}, err
	}
	if _, err := conn.Write(append(line, '\n')); err != nil {
		return Response{}, err
	}
	b, err := ReadLine(bufio.NewReader(conn), maxBytes)
	if err != nil {
		return Response{}, fmt.Errorf("enforcer answer: %w", err)
	}
	var resp Response
	if err := json.Unmarshal(b, &resp); err != nil {
		return Response{}, fmt.Errorf("enforcer answer: %w", err)
	}
	return resp, nil
}

// Server accepts connections of one peer user and answers their requests.
type Server struct {
	ln       net.Listener
	peerUID  uint32
	maxBytes int
	rejected atomic.Uint64
	slots    chan struct{}
}

// Limits of the server (ADR-0021): connections, idle and I/O timeouts. Only a forwarded list may use the large
// limit of Listen; every other request is at most maxSmallRequest bytes. The daemon is not trusted to be small
// in memory, so the enforcer holds two connections at most.
const (
	maxConnections  = 2
	maxSmallRequest = 64 << 10
	idleTimeout     = 60 * time.Second
	ioTimeout       = 30 * time.Second
)

// heads of the forwarded lists: the request starts with its kind and message (json field order of Request).
var listHeads = [][]byte{
	[]byte(`{"kind":"forward","message":"snapshot"`),
	[]byte(`{"kind":"forward","message":"delta"`),
}

// Listen binds socket. See PrepareSocket for the directory and the stale socket; the socket gets mode 0660.
func Listen(socket string, peerUID uint32, maxBytes int) (*Server, error) {
	if err := PrepareSocket(socket); err != nil {
		return nil, err
	}
	ln, err := net.Listen("unix", socket)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(socket, 0o660); err != nil {
		_ = ln.Close()
		return nil, err
	}
	return &Server{ln: ln, peerUID: peerUID, maxBytes: maxBytes, slots: make(chan struct{}, maxConnections)}, nil
}

// PrepareSocket checks the path of a socket before it is bound. The directory is created with mode 0750 if
// missing and must not be accessible by others: then nobody else can reach the socket, whatever the mode the
// bind gives it. A stale socket is replaced; any other file is an error and is not removed.
func PrepareSocket(socket string) error {
	dir := filepath.Dir(socket)
	if _, err := os.Stat(dir); os.IsNotExist(err) {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return err
		}
	}
	info, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if info.Mode().Perm()&0o007 != 0 {
		return fmt.Errorf("socket directory %s is accessible by others (mode %o)", dir, info.Mode().Perm())
	}
	switch fi, err := os.Lstat(socket); {
	case err == nil && fi.Mode().Type() == os.ModeSocket:
		return os.Remove(socket)
	case err == nil:
		return fmt.Errorf("%s exists and is not a socket", socket)
	case !os.IsNotExist(err):
		return err
	}
	return nil
}

// Rejected counts connections of other users; it is reported with the status.
func (s *Server) Rejected() uint64 {
	return s.rejected.Load()
}

// Serve answers requests with handle until ctx ends. The handler may run concurrently; it must be safe for that.
func (s *Server) Serve(ctx context.Context, handle func(context.Context, Request) Response) error {
	go func() {
		<-ctx.Done()
		_ = s.ln.Close()
	}()
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("accept: %w", err)
		}
		uid, err := peerUID(conn)
		if err != nil || uid != s.peerUID {
			s.rejected.Add(1)
			_ = conn.Close()
			continue
		}
		select {
		case s.slots <- struct{}{}:
		default:
			_ = conn.Close() // too many connections: drop, the peer retries
			continue
		}
		go func() {
			defer func() { <-s.slots }()
			s.serveConn(ctx, conn, handle)
		}()
	}
}

func (s *Server) serveConn(ctx context.Context, conn net.Conn, handle func(context.Context, Request) Response) {
	defer conn.Close()
	r := bufio.NewReader(conn)
	for {
		_ = conn.SetReadDeadline(time.Now().Add(idleTimeout))
		line, err := readRequest(r, maxSmallRequest, s.maxBytes)
		if err != nil {
			if errors.Is(err, ErrTooLong) {
				s.reply(conn, Response{Outcome: RejectedInvalid, Detail: ErrTooLong.Error()})
			}
			return
		}
		var resp Response
		var req Request
		if err := json.Unmarshal(line, &req); err != nil {
			resp = Response{Outcome: RejectedInvalid, Detail: "undecodable request"}
		} else {
			resp = handle(ctx, req)
		}
		if !s.reply(conn, resp) {
			return
		}
	}
}

func (s *Server) reply(conn net.Conn, resp Response) bool {
	b, err := json.Marshal(resp)
	if err != nil {
		return false
	}
	_ = conn.SetWriteDeadline(time.Now().Add(ioTimeout))
	_, err = conn.Write(append(b, '\n'))
	return err == nil
}

// peerUID returns the uid of the process at the other end of a Unix socket.
func peerUID(conn net.Conn) (uint32, error) {
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return 0, errors.New("not a unix connection")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return 0, err
	}
	var uid uint32
	var cerr error
	if err := raw.Control(func(fd uintptr) { uid, cerr = peerCred(int(fd)) }); err != nil {
		return 0, err
	}
	return uid, cerr
}
