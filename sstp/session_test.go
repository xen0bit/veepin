package sstp

import (
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/xen0bit/veepin/client"
)

// An SSTP session is one user holding one address from the moment the data
// path opens (MS-CHAPv2 proved the password and the crypto binding tied that
// proof to this TLS session) until the connection ends. A client that
// authenticated but never sent its binding has no session: its data path
// never opened. If this fails, traffic is attributed to a user whose proof
// was never bound to the tunnel, or for longer than they held it.
func TestAnSSTPSessionOpensWithTheDataPath(t *testing.T) {
	srv, _, addr := testServer(t)
	var mu sync.Mutex
	var seen []client.SessionEvent
	srv.SetSessionHook(func(ev client.SessionEvent) { mu.Lock(); seen = append(seen, ev); mu.Unlock() })
	events := func() []client.SessionEvent {
		mu.Lock()
		defer mu.Unlock()
		return append([]client.SessionEvent(nil), seen...)
	}
	waitFor := func(n int) []client.SessionEvent {
		deadline := time.Now().Add(3 * time.Second)
		for len(events()) < n && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		return events()
	}

	unbound := dialSession(t, addr, false)
	time.Sleep(200 * time.Millisecond)
	if evs := events(); len(evs) != 0 {
		t.Fatalf("a client that sent no crypto binding opened a session: %+v", evs)
	}
	unbound.tlsConn.Close()

	s := dialSession(t, addr, true)
	evs := waitFor(1)
	if len(evs) != 1 || !evs[0].Open || evs[0].User != "alice" || evs[0].Auth != "password" {
		t.Fatalf("after the binding: %+v, want alice's session by password", evs)
	}
	ip, _ := netip.AddrFromSlice(s.assignedIP.To4())
	if len(evs[0].Addrs) != 1 || evs[0].Addrs[0] != netip.PrefixFrom(ip, 32) || !evs[0].Outer.Addr().IsLoopback() {
		t.Errorf("session holds %v from %v, want %s/32 from loopback", evs[0].Addrs, evs[0].Outer, ip)
	}

	s.tlsConn.Close()
	evs = waitFor(2)
	if len(evs) != 2 || evs[1].Open || evs[1].ID != evs[0].ID || evs[1].Reason != "disconnected" {
		t.Fatalf("after the connection ended: %+v, want the session closed as disconnected", evs)
	}
}
