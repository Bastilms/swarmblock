package api

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"

	"git.ar21.de/sebleh/swarmblock/internal/master"
	"git.ar21.de/sebleh/swarmblock/internal/store"
)

// maxMessageLen bounds the hint of an error body; longer hints are cut at a character boundary.
const maxMessageLen = 300

// apiError is an error with its HTTP status and machine-readable code. Only errors built here leave the
// server with their text; anything else becomes a generic internal error.
type apiError struct {
	status     int
	code       string
	message    string
	retryAfter int
}

func (e *apiError) Error() string { return e.code + ": " + e.message }

func errUnauthorized() error { return &apiError{status: http.StatusUnauthorized, code: "unauthorized"} }
func errForbidden() error    { return &apiError{status: http.StatusForbidden, code: "forbidden"} }
func errNotFound() error     { return &apiError{status: http.StatusNotFound, code: "not_found"} }

// errOriginNotAllowed is the 403 of a request whose Origin is not in admin_allowed_origins. Its code tells
// the panel what to fix; the received origin is not sent back.
func errOriginNotAllowed() error {
	return &apiError{status: http.StatusForbidden, code: "origin_not_allowed",
		message: "origin is not listed in admin_allowed_origins in master.toml"}
}
func errMethodNotAllowed() error {
	return &apiError{status: http.StatusMethodNotAllowed, code: "method_not_allowed"}
}
func errPayloadTooLarge() error {
	return &apiError{status: http.StatusRequestEntityTooLarge, code: "payload_too_large", message: "request body too large"}
}
func errRateLimited() error {
	return &apiError{status: http.StatusTooManyRequests, code: "rate_limited"}
}
func errUnavailable(retryAfter int) error {
	return &apiError{status: http.StatusServiceUnavailable, code: "unavailable", retryAfter: retryAfter}
}
func errBadRequest(msg string) error {
	return &apiError{status: http.StatusBadRequest, code: "invalid_request", message: msg}
}
func errConflict(msg string) error {
	return &apiError{status: http.StatusConflict, code: "conflict", message: msg}
}
func errUnprocessable(msg string) error {
	return &apiError{status: http.StatusUnprocessableEntity, code: "unprocessable", message: msg}
}

// fromMaster maps the errors of the administration functions to API errors (errors.Is). The hint is the
// text after the sentinel, which the master writes as "<sentinel>: <detail>".
func fromMaster(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, master.ErrForbidden):
		return errForbidden()
	case errors.Is(err, master.ErrNotFound):
		return errNotFound()
	case errors.Is(err, master.ErrConflict):
		return errConflict(masterDetail(err, master.ErrConflict))
	case errors.Is(err, master.ErrInvalid):
		return errUnprocessable(masterDetail(err, master.ErrInvalid))
	default:
		return fmt.Errorf("master: %w", err)
	}
}

func masterDetail(err error, sentinel error) string {
	return strings.TrimPrefix(err.Error(), sentinel.Error()+": ")
}

// adjustOK accepts ErrAdjustFailed: the change is stored and valid, and the master retries the blocks it
// could not adjust. The caller answers with the counts, so the failure is visible in the response.
func adjustOK(err error) error {
	if errors.Is(err, master.ErrAdjustFailed) {
		return nil
	}
	return err
}

// fromStore maps store errors to API errors; other errors stay internal.
func fromStore(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, store.ErrNotFound):
		return errNotFound()
	case errors.Is(err, store.ErrExists):
		return errConflict("already exists")
	case errors.Is(err, store.ErrLastAdmin):
		return errConflict("this would remove the last active admin with master scope")
	case errors.Is(err, store.ErrInvalid):
		return errBadRequest(err.Error())
	default:
		return fmt.Errorf("store: %w", err)
	}
}

// writeError sends err as the error body. Internal causes are logged, not sent.
func writeError(w http.ResponseWriter, err error) {
	var ae *apiError
	if !errors.As(err, &ae) {
		slog.Error("admin api internal error", "error", err)
		ae = &apiError{status: http.StatusInternalServerError, code: "internal_error"}
	}
	body := map[string]string{"error": ae.code}
	if ae.message != "" {
		body["message"] = truncate(ae.message, maxMessageLen)
	}
	if ae.retryAfter > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(ae.retryAfter))
	}
	writeJSON(w, ae.status, body)
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}
