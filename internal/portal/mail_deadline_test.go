package portal

import (
	"context"
	"net"
	"testing"
	"time"
)

// A relay that accepts the connection and never answers must not hold the delivery: the deadline ends it.
func TestSMTPSendEndsWhenRelayNeverAnswers(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	held := make(chan net.Conn, 1) // the one connection stays open and silent until the test ends
	go func() {
		if c, err := ln.Accept(); err == nil {
			held <- c
		}
	}()
	defer func() {
		select {
		case c := <-held:
			_ = c.Close()
		default:
		}
	}()
	m, err := NewSMTPMailer(SMTPConfig{Host: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port,
		From: "portal@example.org", Timeout: 300 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- m.Send(context.Background(), "a@example.org", "subject", "body") }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("delivery to a silent relay reported success")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("delivery to a silent relay did not end")
	}
}
