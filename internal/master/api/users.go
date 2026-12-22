package api

import (
	"errors"
	"fmt"
	"net/http"

	"git.ar21.de/sebleh/swarmblock/internal/store"
)

// userView is a user without secrets.
type userView struct {
	Name        string `json:"name"`
	Role        string `json:"role"`
	Scope       string `json:"scope"`
	Disabled    bool   `json:"disabled"`
	CreatedAtMs int64  `json:"created_at_ms"`
	LastLoginMs *int64 `json:"last_login_ms"`
}

func viewOf(u store.User) userView {
	v := userView{Name: u.Name, Role: string(u.Role), Scope: u.Scope, Disabled: u.Disabled, CreatedAtMs: u.CreatedMs}
	if u.LastLoginMs != 0 {
		t := u.LastLoginMs
		v.LastLoginMs = &t
	}
	return v
}

// userName checks a name taken from the path; invalid names are simply not found.
func userName(c *call) (string, error) {
	name := c.r.PathValue("name")
	if !validUserName(name) {
		return "", errNotFound()
	}
	return name, nil
}

// refuseOwnAccount stops a session from disabling or deleting the account it is signed in with.
func refuseOwnAccount(p *principal, name, verb string) error {
	if p.kind == "session" && p.name == name {
		return errConflict("you cannot " + verb + " the account you are signed in with")
	}
	return nil
}

func (s *Server) listUsers(c *call) error {
	users, err := s.st.Users(c.r.Context())
	if err != nil {
		return fmt.Errorf("users: %w", err)
	}
	out := make([]userView, 0, len(users))
	for _, u := range users {
		out = append(out, viewOf(u))
	}
	return c.json(http.StatusOK, out)
}

type createUserRequest struct {
	Name     string `json:"name"`
	Password string `json:"password"`
	Role     string `json:"role"`
	Scope    string `json:"scope"`
}

type createdUser struct {
	User       userView `json:"user"`
	TOTPURI    string   `json:"totp_uri"`
	TOTPSecret string   `json:"totp_secret"`
}

// totpEnrollment seals a new TOTP secret and returns it once in the forms of the enrollment.
func (s *Server) totpEnrollment(name string) (sealed []byte, uri, secretText string, err error) {
	secret, err := newTOTPSecret()
	if err != nil {
		return nil, "", "", err
	}
	sealed, err = s.seal.seal(name, secret)
	if err != nil {
		return nil, "", "", err
	}
	return sealed, totpURI("swarmblock-"+s.masterID, name, secret), totpBase32(secret), nil
}

func (s *Server) createUser(c *call) error {
	var req createUserRequest
	if err := decodeJSON(c.r, &req); err != nil {
		return err
	}
	role, err := parseRole(req.Role)
	if err != nil {
		return errBadRequest(err.Error())
	}
	sc, err := parseScope(req.Scope)
	if err != nil {
		return errBadRequest(err.Error())
	}
	if !validUserName(req.Name) {
		return errBadRequest("user name must match [a-z0-9._-]{1,64}")
	}
	if err := validatePassword(req.Password); err != nil {
		return err
	}
	ctx := c.r.Context()
	if !sc.master {
		if _, err := s.st.Zone(ctx, sc.zone); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return errBadRequest("unknown zone '" + sc.zone + "'")
			}
			return fmt.Errorf("zone: %w", err)
		}
	}
	if err := s.acquireHash(ctx.Done()); err != nil {
		return err
	}
	pwHash, err := hashPassword(req.Password)
	s.releaseHash()
	if err != nil {
		return err
	}
	sealed, uri, secretText, err := s.totpEnrollment(req.Name)
	if err != nil {
		return err
	}
	if err := c.audit("user.create", userTarget(req.Name), map[string]any{
		"user_role": string(role), "user_scope": sc.text(), "result": "intended",
	}); err != nil {
		return err
	}
	u := store.User{Name: req.Name, PasswordHash: pwHash, Role: role, Scope: sc.text(), TOTPSecret: sealed,
		CreatedMs: s.now().UnixMilli()}
	if err := s.st.CreateUser(ctx, u); err != nil {
		if errors.Is(err, store.ErrExists) {
			return errBadRequest("user already exists")
		}
		return fmt.Errorf("create user: %w", err)
	}
	return c.json(http.StatusCreated, createdUser{User: viewOf(u), TOTPURI: uri, TOTPSecret: secretText})
}

func (s *Server) deleteUser(c *call) error {
	name, err := userName(c)
	if err != nil {
		return err
	}
	if err := refuseOwnAccount(c.p, name, "delete"); err != nil {
		return err
	}
	ctx := c.r.Context()
	if _, err := s.st.User(ctx, name); err != nil {
		return fromStore(err)
	}
	if err := c.audit("user.delete", userTarget(name), map[string]any{"result": "intended"}); err != nil {
		return err
	}
	if err := s.st.DeleteUser(ctx, name, true); err != nil {
		return fromStore(err)
	}
	c.w.WriteHeader(http.StatusNoContent)
	return nil
}

type disabledRequest struct {
	Disabled bool `json:"disabled"`
}

func (s *Server) setUserDisabled(c *call) error {
	name, err := userName(c)
	if err != nil {
		return err
	}
	var req disabledRequest
	if err := decodeJSON(c.r, &req); err != nil {
		return err
	}
	if req.Disabled {
		if err := refuseOwnAccount(c.p, name, "disable"); err != nil {
			return err
		}
	}
	ctx := c.r.Context()
	if _, err := s.st.User(ctx, name); err != nil {
		return fromStore(err)
	}
	action := "user.enable"
	if req.Disabled {
		action = "user.disable"
	}
	if err := c.audit(action, userTarget(name), map[string]any{"result": "intended"}); err != nil {
		return err
	}
	if err := s.st.SetUserDisabled(ctx, name, req.Disabled, true); err != nil {
		return fromStore(err)
	}
	c.w.WriteHeader(http.StatusNoContent)
	return nil
}

// resetTOTP replaces the TOTP secret of a user; its sessions end and the new secret is shown once.
func (s *Server) resetTOTP(c *call) error {
	name, err := userName(c)
	if err != nil {
		return err
	}
	ctx := c.r.Context()
	if _, err := s.st.User(ctx, name); err != nil {
		return fromStore(err)
	}
	sealed, uri, secretText, err := s.totpEnrollment(name)
	if err != nil {
		return err
	}
	if err := c.audit("user.totp_reset", userTarget(name), map[string]any{"result": "intended"}); err != nil {
		return err
	}
	if err := s.st.ReplaceUserTOTP(ctx, name, sealed); err != nil {
		return fromStore(err)
	}
	return c.json(http.StatusOK, map[string]string{"totp_uri": uri, "totp_secret": secretText})
}
