package master

import (
	"encoding/json"
	"errors"
	"net/http"
)

var errInvalidReport = errors.New("invalid enforcer report")

// decodeLimited reads a JSON body of at most limit bytes into v. The limit applies before decoding (ADR-0021).
func decodeLimited(w http.ResponseWriter, r *http.Request, limit int64, v any) error {
	return json.NewDecoder(http.MaxBytesReader(w, r.Body, limit)).Decode(v)
}
