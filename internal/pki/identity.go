// Package pki holds the internal CA of a master (ML-DSA-65), leaf certificates issued from CSRs, the
// identity carried in them, and the strict TLS 1.3 configurations of all listeners and clients.
package pki

import (
	"crypto/x509"
	"errors"
	"net/url"
	"slices"
	"strings"
)

// Role of a certificate holder.
type Role string

const (
	RoleMaster      Role = "master"
	RoleClient      Role = "client"
	RoleBouncer     Role = "bouncer"
	RoleAgent       Role = "agent"
	RolePeer        Role = "peer"
	RoleSmallMaster Role = "small-master"
)

// noZone fills the zone part of roles that have no zone.
const noZone = "-"

// ErrIdentity is returned for an identity that is not canonical.
var ErrIdentity = errors.New("invalid identity")

// Identity is carried as the single URI SAN swarmblock://<master>/<role>/<zone>/<id>. The master is the
// issuing master. Roles without a zone use "-" as zone.
type Identity struct {
	Master string
	Role   Role
	Zone   string
	ID     string
}

// URI returns the canonical URI of the identity.
func (id Identity) URI() (string, error) {
	if err := id.validate(); err != nil {
		return "", err
	}
	return "swarmblock://" + id.Master + "/" + string(id.Role) + "/" + id.Zone + "/" + id.ID, nil
}

// ParseURI decodes an identity. Only the canonical form is accepted: no user, port, query or fragment,
// and the re-encoded identity must equal the input.
func ParseURI(s string) (Identity, error) {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "swarmblock" || u.User != nil || u.Port() != "" ||
		u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return Identity{}, ErrIdentity
	}
	parts := strings.Split(strings.TrimPrefix(u.Path, "/"), "/")
	if len(parts) != 3 {
		return Identity{}, ErrIdentity
	}
	id := Identity{Master: u.Host, Role: Role(parts[0]), Zone: parts[1], ID: parts[2]}
	canonical, err := id.URI()
	if err != nil || canonical != s {
		return Identity{}, ErrIdentity
	}
	return id, nil
}

// IdentityOf returns the identity of a certificate, which must carry exactly one swarmblock URI.
func IdentityOf(cert *x509.Certificate) (Identity, error) {
	var found []string
	for _, u := range cert.URIs {
		if u.Scheme == "swarmblock" {
			found = append(found, u.String())
		}
	}
	if len(found) != 1 {
		return Identity{}, ErrIdentity
	}
	return ParseURI(found[0])
}

func (id Identity) validate() error {
	switch id.Role {
	case RoleClient, RoleBouncer, RoleAgent:
		if !validID(id.Zone) {
			return ErrIdentity
		}
	case RoleMaster, RolePeer, RoleSmallMaster:
		if id.Zone != noZone {
			return ErrIdentity
		}
	default:
		return ErrIdentity
	}
	if !validID(id.Master) || !validID(id.ID) {
		return ErrIdentity
	}
	return nil
}

// validID allows 1 to 64 characters of a-z, 0-9 and "-".
func validID(s string) bool {
	if len(s) < 1 || len(s) > 64 {
		return false
	}
	for _, c := range []byte(s) {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

// roleIn reports whether the identity has one of the roles, or any role if none is given.
func roleIn(id Identity, roles []Role) bool {
	return len(roles) == 0 || slices.Contains(roles, id.Role)
}
