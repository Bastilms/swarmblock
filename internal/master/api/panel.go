package api

import (
	"io"
	"mime"
	"net/http"
	"path"
	"path/filepath"
	"strconv"
	"strings"
)

const maxPanelFile = 16 << 20

// servePanel serves the web panel from PanelDir: GET and HEAD only, dotfiles never, index.html for paths
// without an extension that do not exist (single-page fallback). Assets are cached for a year, the rest
// is not cached.
func (s *Server) servePanel(w http.ResponseWriter, r *http.Request) {
	if s.panel == nil || (r.Method != http.MethodGet && r.Method != http.MethodHead) {
		writeError(w, errNotFound())
		return
	}
	rel, ok := panelPath(r.URL.Path)
	if !ok {
		http.NotFound(w, r)
		return
	}
	if rel != "." {
		if s.servePanelFile(w, r, rel) {
			return
		}
		if path.Ext(rel) != "" {
			http.NotFound(w, r)
			return
		}
	}
	if !s.servePanelFile(w, r, "index.html") {
		http.NotFound(w, r)
	}
}

// panelPath turns the URL path into a relative path without "..", dotfiles or backslashes.
func panelPath(urlPath string) (string, bool) {
	clean := strings.TrimPrefix(path.Clean("/"+urlPath), "/")
	if clean == "" {
		return ".", true
	}
	for _, part := range strings.Split(clean, "/") {
		if strings.HasPrefix(part, ".") || strings.ContainsAny(part, "\\\x00") {
			return "", false
		}
	}
	return filepath.FromSlash(clean), true
}

// servePanelFile writes one regular file of the panel; false if it is missing or not a regular file.
func (s *Server) servePanelFile(w http.ResponseWriter, r *http.Request, rel string) bool {
	f, err := s.panel.Open(rel)
	if err != nil {
		return false
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > maxPanelFile {
		return false
	}
	ct := mime.TypeByExtension(filepath.Ext(rel))
	if ct == "" {
		ct = "application/octet-stream"
	}
	w.Header().Set("Content-Type", ct)
	if strings.HasPrefix(rel, "assets"+string(filepath.Separator)) {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	} else {
		w.Header().Set("Cache-Control", "no-store")
	}
	w.Header().Set("Content-Length", strconv.FormatInt(fi.Size(), 10))
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = io.Copy(w, io.LimitReader(f, maxPanelFile))
	}
	return true
}
