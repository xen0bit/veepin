package pulse

import (
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/xen0bit/veepin/client"
)

// A Pulse (Ivanti) session is one user, proved by password, holding the
// address the gateway configured until the connection goes. If this fails,
// the edge attributes the address to someone who left, or to no one.
func TestAPulseSessionIsOneUserHoldingOneAddress(t *testing.T) {
	var hub client.SessionHub
	var mu sync.Mutex
	var seen []client.SessionEvent
	hub.SetSessionHook(func(ev client.SessionEvent) { mu.Lock(); seen = append(seen, ev); mu.Unlock() })
	events := func() []client.SessionEvent {
		mu.Lock()
		defer mu.Unlock()
		return append([]client.SessionEvent(nil), seen...)
	}
	h := newHarnessWith(t, func(c *ServerConfig) { c.Sessions = &hub }, false, 0)

	deadline := time.Now().Add(3 * time.Second)
	for len(events()) < 1 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	evs := events()
	if len(evs) != 1 || !evs[0].Open || evs[0].User != "alice" || evs[0].Auth != "password" {
		t.Fatalf("after login: %+v, want alice's session by password", evs)
	}
	ip, _ := netip.AddrFromSlice(h.client.AssignedConfig().Address.To4())
	if len(evs[0].Addrs) != 1 || evs[0].Addrs[0] != netip.PrefixFrom(ip, 32) || !evs[0].Outer.Addr().IsLoopback() {
		t.Errorf("session holds %v from %v, want %s/32 from loopback", evs[0].Addrs, evs[0].Outer, ip)
	}

	_ = h.client.Close()
	deadline = time.Now().Add(3 * time.Second)
	for len(events()) < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	evs = events()
	if len(evs) != 2 || evs[1].Open || evs[1].ID != evs[0].ID || evs[1].Reason != "disconnected" {
		t.Fatalf("after the client left: %+v, want the session closed as disconnected", evs)
	}
}
