package ike

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xen0bit/veepin/client"
	"github.com/xen0bit/veepin/dataplane"
	"github.com/xen0bit/veepin/internal/ikev2/payload"
	"github.com/xen0bit/veepin/internal/vlog"
)

// countingDataPath counts Child SAs in and out of the data path.
type countingDataPath struct{ added, removed atomic.Int32 }

func (d *countingDataPath) AddChild(*IKESA, *ChildSA)    { d.added.Add(1) }
func (d *countingDataPath) RemoveChild(*IKESA, *ChildSA) { d.removed.Add(1) }

type livenessHarness struct {
	srv         *Server
	dp          *countingDataPath
	pool        *dataplane.AddrPool
	p500, p4500 int

	mu   sync.Mutex
	seen []client.SessionEvent
}

func (h *livenessHarness) events() []client.SessionEvent {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]client.SessionEvent(nil), h.seen...)
}

func (h *livenessHarness) saCount() int {
	h.srv.mu.RLock()
	defer h.srv.mu.RUnlock()
	return len(h.srv.byRSPI)
}

// newLivenessServer starts a PSK server whose liveness checks run on a
// test's timescale.
func newLivenessServer(t *testing.T, psk []byte, delay, timeout, halfOpen time.Duration) *livenessHarness {
	t.Helper()
	pool, _, err := dataplane.NewAddrPool("10.20.40.0/24")
	if err != nil {
		t.Fatal(err)
	}
	h := &livenessHarness{dp: &countingDataPath{}, pool: pool, p500: freeUDPPort(t), p4500: freeUDPPort(t)}
	hub := &client.SessionHub{}
	hub.SetSessionHook(func(ev client.SessionEvent) { h.mu.Lock(); h.seen = append(h.seen, ev); h.mu.Unlock() })
	h.srv, err = NewServer(Config{
		ListenIP: "127.0.0.1", Port500: h.p500, Port4500: h.p4500, PSK: psk,
		LocalID: FQDNIdentity("vpn.example"), PublicIP: net.ParseIP("127.0.0.1"),
		Logger: vlog.Discard(), DataPath: h.dp, Sessions: hub,
		AssignAddr: func(AddressRequest) (Assignment, error) {
			ip, aerr := pool.Allocate()
			return Assignment{IP4: ip, Netmask: pool.Netmask()}, aerr
		},
		ReleaseAddr: func(a Assignment) { pool.Release(a.IP4) },
		DPDDelay:    delay, DPDTimeout: timeout, HalfOpenTimeout: halfOpen,
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = h.srv.ListenAndServe() }()
	t.Cleanup(func() { _ = h.srv.Close() })
	time.Sleep(50 * time.Millisecond)
	return h
}

func waitFor(t *testing.T, d time.Duration, cond func() bool) bool {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if cond() {
			return true
		}
		time.Sleep(10 * time.Millisecond)
	}
	return cond()
}

// A client that vanishes without a Delete -- a laptop that sleeps, a phone
// that loses its network -- is checked on, and when it stays silent its IKE
// SA ends: its Child SA leaves the data path, its address goes back to the
// pool, and its session closes as "unreachable" at the last moment it was
// heard from. If this fails, a vanished client holds its address, and the
// edge attributes it to them, until the listener restarts.
func TestAVanishedClientLosesItsLeaseAndSession(t *testing.T) {
	psk := []byte("liveness-psk")
	h := newLivenessServer(t, psk, 100*time.Millisecond, 400*time.Millisecond, time.Minute)

	cli, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: h.p500})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	_ = cli.SetReadDeadline(time.Now().Add(3 * time.Second))
	it := &initiator{tb: t, conn: cli, psk: psk, id: FQDNIdentity("laptop.example")}
	it.doSAInit()
	it.doAuth()
	lastHeard := time.Now()
	if evs := h.events(); len(evs) != 1 || !evs[0].Open {
		t.Fatalf("after IKE_AUTH: %+v, want one open session", evs)
	}

	// The client now says nothing. What reaches it is the server's check: an
	// INFORMATIONAL request (no R flag) on the server's own message IDs.
	buf := make([]byte, 2048)
	n, err := cli.Read(buf)
	if err != nil {
		t.Fatalf("no liveness check reached the silent client: %v", err)
	}
	hdr, err := payload.ParseHeader(buf[:n])
	if err != nil || hdr.ExchangeType != payload.INFORMATIONAL || hdr.IsResponse() || hdr.Flags&payload.FlagInitiator != 0 || hdr.MessageID != 0 {
		t.Fatalf("got %+v (%v), want the responder's INFORMATIONAL request 0", hdr, err)
	}

	if !waitFor(t, 3*time.Second, func() bool { return len(h.events()) == 2 }) {
		t.Fatalf("the silent client's session never closed: %+v", h.events())
	}
	ev := h.events()[1]
	if ev.Open || ev.Reason != "unreachable" {
		t.Errorf("session closed as %+v, want unreachable", ev)
	}
	if ev.Time.After(lastHeard) {
		t.Errorf("session closed at %v, after the client was last heard from (%v)", ev.Time, lastHeard)
	}
	if got := h.dp.removed.Load(); got != 1 {
		t.Errorf("%d Child SAs left the data path, want 1", got)
	}
	if n := h.saCount(); n != 0 {
		t.Errorf("%d IKE SAs still registered, want 0", n)
	}
	if ip, err := h.pool.Allocate(); err != nil || !ip.Equal(it.assignedIP) {
		t.Errorf("next lease %v (%v), want the vanished client's %v back", ip, err, it.assignedIP)
	}
}

// veepin's client answers the server's liveness checks, so an idle tunnel
// stays up; and the server's requests never confuse the client's own
// exchanges, so its message IDs stay in step and its own check still works
// afterwards. If this fails, a veepin client is cut off whenever it goes
// quiet, here or under any server that checks (strongSwan's dpd_delay).
func TestAnIdleClientAnswersLivenessChecksAndKeepsItsTunnel(t *testing.T) {
	psk := []byte("liveness-psk")
	h := newLivenessServer(t, psk, 100*time.Millisecond, 500*time.Millisecond, time.Minute)

	c := NewClient(ClientConfig{
		ServerHost: "127.0.0.1", ServerPort: h.p500, NATTPort: h.p4500,
		PSK: psk, LocalID: FQDNIdentity("client.example"), Logger: vlog.Discard(),
	})
	if _, err := c.Connect(); err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer c.Close()
	c.Attach()
	go pumpInbox(c)

	// Several checks' worth of idleness: DPDTimeout three times over.
	time.Sleep(1500 * time.Millisecond)
	if evs := h.events(); len(evs) != 1 {
		t.Fatalf("an idle client that answers was cut off: %+v", evs)
	}
	if n := h.saCount(); n != 1 {
		t.Fatalf("%d IKE SAs registered, want the idle client's", n)
	}
	c.exchMu.Lock()
	answered := c.peerMsgID
	c.exchMu.Unlock()
	if answered < 2 {
		t.Errorf("the client answered %d liveness checks, want several", answered)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := c.SendDPD(ctx); err != nil {
		t.Fatalf("the client's own check failed after answering the server's: %v", err)
	}
}

// An IKE_SA_INIT that never goes on to IKE_AUTH leaves nothing behind once
// HalfOpenTimeout passes. If this fails, every abandoned handshake from
// anywhere on the internet stays in the server's memory for good.
func TestAnAbandonedHandshakeIsForgotten(t *testing.T) {
	psk := []byte("liveness-psk")
	h := newLivenessServer(t, psk, time.Minute, time.Minute, 200*time.Millisecond)

	cli, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: h.p500})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	_ = cli.SetReadDeadline(time.Now().Add(3 * time.Second))
	it := &initiator{tb: t, conn: cli, psk: psk, id: FQDNIdentity("scanner.example")}
	it.doSAInit()
	if n := h.saCount(); n != 1 {
		t.Fatalf("%d IKE SAs after IKE_SA_INIT, want 1", n)
	}
	if !waitFor(t, 2*time.Second, func() bool { return h.saCount() == 0 }) {
		t.Fatal("an abandoned IKE_SA_INIT was never forgotten")
	}
	if evs := h.events(); len(evs) != 0 {
		t.Errorf("an unauthenticated handshake touched sessions: %+v", evs)
	}
}
