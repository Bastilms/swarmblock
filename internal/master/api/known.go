package api

import (
	"net/http"

	"git.ar21.de/sebleh/swarmblock/internal/master"
)

type pendingView struct {
	Hash       string   `json:"hash"`
	FoundAtMs  *int64   `json:"found_at_ms"`
	Entries    int      `json:"entries"`
	Added      []string `json:"added"`
	Removed    []string `json:"removed"`
	IPv4Before uint64   `json:"ipv4_before"`
	IPv4After  uint64   `json:"ipv4_after"`
}

type knownServiceView struct {
	Name          string       `json:"name"`
	Scope         string       `json:"scope"`
	Entries       int          `json:"entries"`
	AdoptedAtMs   *int64       `json:"adopted_at_ms"`
	LastSuccessMs *int64       `json:"last_success_ms"`
	LastError     *string      `json:"last_error"`
	LastErrorMs   *int64       `json:"last_error_ms"`
	Pending       *pendingView `json:"pending"`
}

// viewKnown turns a known service into its view; zero times and empty errors are null.
func viewKnown(k master.KnownService) knownServiceView {
	v := knownServiceView{
		Name: k.Name, Scope: k.Scope, Entries: k.Entries, AdoptedAtMs: nonZero(k.AdoptedAtMs),
		LastSuccessMs: nonZero(k.LastSuccessMs), LastError: optString(k.LastError), LastErrorMs: nonZero(k.LastErrorMs),
	}
	if p := k.Pending; p != nil {
		v.Pending = &pendingView{
			Hash: p.Hash, FoundAtMs: nonZero(p.FoundAtMs), Entries: p.Entries,
			Added: prefixStrings(p.Added), Removed: prefixStrings(p.Removed),
			IPv4Before: p.IPv4Before, IPv4After: p.IPv4After,
		}
	}
	return v
}

func nonZero(ms int64) *int64 {
	if ms == 0 {
		return nil
	}
	return &ms
}

// listKnownServices returns the known services with their adopted state and any pending change.
func (s *Server) listKnownServices(c *call) error {
	ks := s.m.KnownServices()
	out := make([]knownServiceView, 0, len(ks))
	for _, k := range ks {
		out = append(out, viewKnown(k))
	}
	return c.json(http.StatusOK, out)
}

type knownConfirmRequest struct {
	Hash string `json:"hash"`
}

// confirmKnownService adopts the pending state of a known service and answers with the new state. The hash
// names the state that was reviewed; a changed or missing pending state is a conflict.
func (s *Server) confirmKnownService(c *call) error {
	var req knownConfirmRequest
	if err := decodeJSON(c.r, &req); err != nil {
		return err
	}
	name := c.r.PathValue("name")
	if err := s.m.ConfirmKnownServices(c.r.Context(), c.actor(), name, req.Hash); err != nil {
		return fromMaster(err)
	}
	for _, k := range s.m.KnownServices() {
		if k.Name == name {
			return c.json(http.StatusOK, viewKnown(k))
		}
	}
	return errNotFound()
}
