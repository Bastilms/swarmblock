package access

import (
	"context"
	"errors"
	"testing"

	"git.ar21.de/sebleh/swarmblock/internal/store"
)

// memState is an in-memory master state for the canonicalisation check.
type memState struct {
	v   map[string]string
	err error // if set, every read fails with it
}

func (m *memState) State(_ context.Context, key string) (string, error) {
	if m.err != nil {
		return "", m.err
	}
	v, ok := m.v[key]
	if !ok {
		return "", store.ErrNotFound
	}
	return v, nil
}

func (m *memState) SetState(_ context.Context, key, value string) error {
	m.v[key] = value
	return nil
}

func TestCanonicalStateRefusesAnUnreadableValue(t *testing.T) {
	st := &memState{v: map[string]string{}, err: errors.New("disk")}
	rules, _ := NewRules([]string{"gmail.com"}, true)
	if err := CheckCanonicalState(context.Background(), st, rules); err == nil {
		t.Fatal("unreadable state accepted: the master would start with unknown rules")
	}
}

func TestCanonicalStateStartsOnReorderedDomainsAndCase(t *testing.T) {
	ctx := context.Background()
	st := &memState{v: map[string]string{}}
	first, _ := NewRules([]string{"gmail.com", "example.org"}, true)
	if err := CheckCanonicalState(ctx, st, first); err != nil {
		t.Fatal(err)
	}
	same, _ := NewRules([]string{"Example.ORG", "gmail.com"}, true)
	if err := CheckCanonicalState(ctx, st, same); err != nil {
		t.Fatalf("reordered or differently cased domains refused: %v", err)
	}
}

func TestCanonicalStateRefusesAChangedPlusSetting(t *testing.T) {
	ctx := context.Background()
	st := &memState{v: map[string]string{}}
	plus, _ := NewRules(nil, true)
	if err := CheckCanonicalState(ctx, st, plus); err != nil {
		t.Fatal(err)
	}
	noPlus, _ := NewRules(nil, false)
	if err := CheckCanonicalState(ctx, st, noPlus); err == nil {
		t.Fatal("changed plus setting accepted")
	}
}
