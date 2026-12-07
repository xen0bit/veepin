package openvpn

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/xen0bit/veepin/client"
)

type sessionLog struct {
	mu   sync.Mutex
	seen []client.SessionEvent
}

func (l *sessionLog) hook(ev client.SessionEvent) {
	l.mu.Lock()
	l.seen = append(l.seen, ev)
	l.mu.Unlock()
}
func (l *sessionLog) events() []client.SessionEvent {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]client.SessionEvent(nil), l.seen...)
}

// An OpenVPN session is one client, named by the certificate its TLS
// handshake proved it holds, holding its address until it is reaped: as
// "disconnected" when its control channel ends, as "unreachable" at its last
// packet when it goes silent, and as "shutdown" when the server stops. If
// this fails, the edge attributes an address to a client that left, or
// cannot tell a client that left from one that vanished.
func TestAnOpenVPNSessionIsTheCertificateHoldingItsAddress(t *testing.T) {
	s, _ := testServer(t, "10.8.0.0/24")
	var log sessionLog
	s.SetSessionHook(log.hook)
	cert := &x509.Certificate{Subject: pkix.Name{CommonName: "alice-laptop", Organization: []string{"Example"}}}

	// Up two ping-restarts ago, and not heard from since.
	last := time.Now().Add(-2 * pingRestart)
	gone, _ := establish(t, s, "198.51.100.7:1194", 1)
	gone.upAt = last
	s.openClientSession(gone, []*x509.Certificate{cert})
	evs := log.events()
	if len(evs) != 1 || !evs[0].Open || evs[0].User != "alice-laptop" || evs[0].Auth != "certificate" {
		t.Fatalf("after the handshake: %+v, want alice-laptop's session by certificate", evs)
	}
	ip, _ := netip.AddrFromSlice(gone.assignedIP.To4())
	if len(evs[0].Addrs) != 1 || evs[0].Addrs[0] != netip.PrefixFrom(ip, 32) || evs[0].Outer != netip.MustParseAddrPort("198.51.100.7:1194") {
		t.Errorf("session holds %v from %v, want %s/32 from 198.51.100.7:1194", evs[0].Addrs, evs[0].Outer, ip)
	}

	// Silent past ping-restart: unreachable, timed at the last packet heard.
	if !s.reapIfSilent(gone) {
		t.Fatal("a client silent past ping-restart was not reaped")
	}
	evs = log.events()
	if len(evs) != 2 || evs[1].Open || evs[1].Reason != "unreachable" || evs[1].Time.Sub(last).Abs() > time.Second {
		t.Fatalf("after going silent: %+v, want closed unreachable at %v", evs, last)
	}

	// A client whose control channel ends left on purpose.
	left, _ := establish(t, s, "198.51.100.8:1194", 2)
	s.openClientSession(left, []*x509.Certificate{{Subject: pkix.Name{Organization: []string{"No CN"}}}})
	if evs = log.events(); len(evs) != 3 || evs[2].User != "O=No CN" {
		t.Fatalf("a certificate with no common name: %+v, want the session named by its subject", evs)
	}
	s.reapClient(left, "control channel closed")
	if evs = log.events(); len(evs) != 4 || evs[3].Reason != "disconnected" {
		t.Fatalf("after its control channel closed: %+v, want closed disconnected", evs)
	}

	// Whoever is still connected when the server stops.
	stays, _ := establish(t, s, "198.51.100.9:1194", 3)
	s.openClientSession(stays, []*x509.Certificate{cert})
	_ = s.Close()
	if evs = log.events(); len(evs) != 6 || evs[5].Open || evs[5].Reason != "shutdown" {
		t.Fatalf("after the server stopped: %+v, want the last session closed as shutdown", evs)
	}
}
