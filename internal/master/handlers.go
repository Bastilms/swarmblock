package master

import (
	"encoding/json"
	"errors"
	"net/http"

	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// ClientHandler serves the paths of the mutual TLS listener: signals, stream, heartbeat and renewal.
func (m *Master) ClientHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+wire.PathSignals, m.handleSignals)
	mux.HandleFunc("GET "+wire.PathStream, m.handleStream)
	mux.HandleFunc("POST "+wire.PathHeartbeat, m.handleHeartbeat)
	mux.HandleFunc("POST "+wire.PathRenew, m.handleRenew)
	return mux
}

// EnrollHandler serves the enrollment path of the enrollment listener (server TLS, no client certificate).
func (m *Master) EnrollHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+wire.PathEnroll, m.handleEnroll)
	// The join path exists once the access master is started; the listener may already be serving.
	mux.HandleFunc("POST "+wire.PathJoin, func(w http.ResponseWriter, r *http.Request) {
		h := m.joinHandler()
		if h == nil {
			http.NotFound(w, r)
			return
		}
		h.ServeHTTP(w, r)
	})
	return mux
}

// writeAuthErr maps authentication errors. The response says nothing about why a client was refused.
func writeAuthErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errForbiddenRole):
		http.Error(w, "forbidden", http.StatusForbidden)
	default:
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	}
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// joinHandler returns the join handler of the access master, nil if it is off.
func (m *Master) joinHandler() http.Handler {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.join
}

// setJoin sets the join handler; the enrollment listener reads it per request.
func (m *Master) setJoin(h http.Handler) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.join = h
}
