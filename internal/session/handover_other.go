//go:build !unix

package session

import (
	"context"
	"errors"
)

// runAsUser is not available here: Windows has no root user to hand over from. The service user runs the
// enrollment itself.
func runAsUser(context.Context, string, []string, string) ([]byte, error) {
	return nil, errors.New("enrollment as a service user is not supported on this platform; run enroll as the service user")
}
