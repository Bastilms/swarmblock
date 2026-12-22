package portal

import (
	"context"
	"slices"
	"sync"
	"testing"
	"time"
)

// gatedMailer holds every delivery until its gate is opened and records the subjects it sent.
type gatedMailer struct {
	gate chan struct{}
	mu   sync.Mutex
	sent []string
}

func (g *gatedMailer) Send(_ context.Context, _, subject, _ string) error {
	<-g.gate
	g.mu.Lock()
	defer g.mu.Unlock()
	g.sent = append(g.sent, subject)
	return nil
}

func (g *gatedMailer) subjects() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return slices.Clone(g.sent)
}

// waitFor polls cond for up to a few seconds.
func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	for i := 0; i < 500; i++ {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("condition not reached")
}

func (q *Queue) waiting() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.priority) + len(q.links)
}

func startQueue(t *testing.T, m Mailer, capacity, perHour int) *Queue {
	t.Helper()
	q := NewQueue(m, capacity)
	q.setHourly(perHour)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go q.Run(ctx)
	return q
}

func TestNotificationsHavePriorityAndDisplaceWaitingSignInMails(t *testing.T) {
	m := &gatedMailer{gate: make(chan struct{})}
	q := startQueue(t, m, 3, 0)
	if !q.Enqueue("a@example.org", "A", "", false) {
		t.Fatal("first sign-in mail refused")
	}
	// A is taken by the sender and waits at the gate; B, C and D fill the queue.
	waitFor(t, func() bool { return q.waiting() == 0 })
	for _, s := range []string{"B", "C", "D"} {
		if !q.Enqueue("a@example.org", s, "", false) {
			t.Fatalf("%s refused", s)
		}
	}
	if q.Enqueue("a@example.org", "E", "", false) {
		t.Fatal("sign-in mail accepted by a full queue")
	}
	if !q.EnqueuePriority("a@example.org", "N1", "") || !q.EnqueuePriority("a@example.org", "N2", "") {
		t.Fatal("notification refused")
	}
	close(m.gate)
	waitFor(t, func() bool { return len(m.subjects()) == 4 })
	if got, want := m.subjects(), []string{"A", "N1", "N2", "D"}; !slices.Equal(got, want) {
		t.Fatalf("sent %v, want %v", got, want)
	}
}

func TestTheHourlyLimitAppliesToSignInMailsOnly(t *testing.T) {
	m := &gatedMailer{gate: make(chan struct{})}
	close(m.gate)
	q := startQueue(t, m, 100, 2)
	if !q.Enqueue("a@example.org", "1", "", false) || !q.Enqueue("a@example.org", "2", "", false) {
		t.Fatal("sign-in mail below the hourly limit refused")
	}
	if q.Enqueue("a@example.org", "3", "", false) {
		t.Fatal("sign-in mail above the hourly limit accepted")
	}
	if !q.EnqueuePriority("a@example.org", "N", "") {
		t.Fatal("notification refused by the hourly limit")
	}
	waitFor(t, func() bool { return len(m.subjects()) == 3 })
	if got := m.subjects(); slices.Contains(got, "3") {
		t.Fatalf("limited mail sent: %v", got)
	}
}

func TestNewRegistrationsGetHalfOfTheHourlyLimitAndKnownAccountsTheRest(t *testing.T) {
	m := &gatedMailer{gate: make(chan struct{})}
	close(m.gate)
	q := startQueue(t, m, 100, 4)
	if !q.Enqueue("a@example.org", "N1", "", true) || !q.Enqueue("a@example.org", "N2", "", true) {
		t.Fatal("registrations below their share refused")
	}
	if q.Enqueue("a@example.org", "N3", "", true) || !q.Refuses(true) {
		t.Fatal("registrations above half of the hourly limit accepted")
	}
	if !q.Enqueue("a@example.org", "K1", "", false) || !q.Enqueue("a@example.org", "K2", "", false) {
		t.Fatal("known accounts lost their share")
	}
	if q.Enqueue("a@example.org", "K3", "", false) {
		t.Fatal("the total hourly limit was exceeded")
	}
	if q.Enqueue("a@example.org", "N4", "", true) {
		t.Fatal("registration above the total hourly limit accepted")
	}
	waitFor(t, func() bool { return len(m.subjects()) == 4 })
	if got, want := m.subjects(), []string{"N1", "N2", "K1", "K2"}; !slices.Equal(got, want) {
		t.Fatalf("sent %v, want %v", got, want)
	}
}
