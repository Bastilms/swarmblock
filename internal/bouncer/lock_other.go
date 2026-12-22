//go:build !unix

package bouncer

import "errors"

// lockRecords is unavailable without flock: token changes are refused instead of racing (fail closed).
func lockRecords(string) (func(), error) {
	return nil, errors.New("token records cannot be changed on this platform: no file lock")
}
