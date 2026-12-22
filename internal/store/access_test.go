package store

import (
	"context"
	"errors"
	"testing"
)

// hash32 returns a 32-byte hash whose first byte is n.
func hash32(n byte) []byte {
	h := make([]byte, 32)
	h[0] = n
	return h
}

func TestFullLinkTableEvictsTheOldestInsteadOfRefusing(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	link := func(n byte, email byte, now int64) {
		t.Helper()
		if err := st.PutAccessLink(ctx, hash32(n), hash32(email), []byte("sealed"), now, now+1e9, 3, 2); err != nil {
			t.Fatal(err)
		}
	}
	// Table of two: the third link evicts the oldest one.
	link(1, 1, 1)
	link(2, 2, 2)
	link(3, 3, 3)
	if _, err := st.ConsumeAccessLink(ctx, hash32(1), 4); !errors.Is(err, ErrTokenInvalid) {
		t.Fatalf("oldest link after the table is full: %v, want ErrTokenInvalid", err)
	}
	for _, n := range []byte{2, 3} {
		if _, err := st.ConsumeAccessLink(ctx, hash32(n), 4); err != nil {
			t.Fatalf("link %d refused: %v", n, err)
		}
	}
}

func TestPerAddressLinkLimitEvictsOldestOfThatAddressOnly(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	for n := byte(1); n <= 4; n++ {
		if err := st.PutAccessLink(ctx, hash32(n), hash32(9), []byte("sealed"), int64(n), 1e12, 3, 100); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := st.ConsumeAccessLink(ctx, hash32(1), 10); !errors.Is(err, ErrTokenInvalid) {
		t.Fatalf("oldest link of the address: %v, want ErrTokenInvalid", err)
	}
	if _, err := st.ConsumeAccessLink(ctx, hash32(4), 10); err != nil {
		t.Fatalf("newest link of the address refused: %v", err)
	}
}
