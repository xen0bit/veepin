package nebula

import (
	"net/netip"
	"sync"
	"testing"
	"time"
)

type sessionLog struct {
	mu     sync.Mutex
	next   uint64
	opened map[uint64]string
	closed map[uint64]string
	ends   map[uint64]func()
}

func newSessionLog(c *Config) *sessionLog {
	l := &sessionLog{opened: map[uint64]string{}, closed: map[uint64]string{}, ends: map[uint64]func(){}}
	c.OpenSession = func(user string, addrs []netip.Prefix, _ netip.AddrPort, end func()) uint64 {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.next++
		l.opened[l.next] = user + " " + addrs[0].String()
		l.ends[l.next] = end
		return l.next
	}
	c.CloseSession = func(id uint64, reason string, _ time.Time) {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.closed[id] = reason
	}
	return l
}

func (l *sessionLog) get(id uint64) (opened, closed string, end func()) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.opened[id], l.closed[id], l.ends[id]
}

// A lighthouse reports a peer once its handshake proves the peer's
// certificate, by the name and address in it, and ends the session when the
// peer's tunnel goes; ended from outside, the tunnel goes.
func TestLighthouseReportsSessions(t *testing.T) {
	f := newFabric()
	addrA, addrB := mustAddrPort("192.0.2.1:4242"), mustAddrPort("192.0.2.2:4242")
	overlayA, overlayB := netip.MustParseAddr("10.42.0.1"), netip.MustParseAddr("10.42.0.2")
	var log *sessionLog
	hostA := startHost(t, f, "host-a.crt", "host-a.key", addrA, func(c *Config) {
		c.StaticHosts[overlayB] = []netip.AddrPort{addrB}
		log = newSessionLog(c)
	})
	hostB := startHost(t, f, "host-b.crt", "host-b.key", addrB, func(c *Config) {
		c.StaticHosts[overlayA] = []netip.AddrPort{addrA}
	})
	sendUntilDelivered(t, hostB, hostA, overlayB, overlayA, "hello")
	waitFor(t, func() bool { o, _, _ := log.get(1); return o != "" }, "the session to open")
	opened, _, end := log.get(1)
	if want := hostB.cfg.Identity.Cert.Name + " 10.42.0.2/32"; opened != want {
		t.Fatalf("opened %q, want %q", opened, want)
	}
	end()
	waitFor(t, func() bool { _, c, _ := log.get(1); return c != "" }, "the session to close")
	if _, closed, _ := log.get(1); closed != "disconnected" {
		t.Errorf("closed as %q", closed)
	}
	if p, ok := hostA.lookupPeer(overlayB); ok {
		p.mu.Lock()
		up := p.tun != nil
		p.mu.Unlock()
		if up {
			t.Error("the tunnel survived its session's end")
		}
	}
}

// A blocklisted certificate is refused at the handshake, whatever CA signed it.
func TestBlocklistedCertificateIsRefused(t *testing.T) {
	f := newFabric()
	addrA, addrB := mustAddrPort("192.0.2.1:4242"), mustAddrPort("192.0.2.2:4242")
	overlayA, overlayB := netip.MustParseAddr("10.42.0.1"), netip.MustParseAddr("10.42.0.2")
	b := loadIdentity(t, "host-b.crt", "host-b.key")
	var log *sessionLog
	hostA := startHost(t, f, "host-a.crt", "host-a.key", addrA, func(c *Config) {
		c.Blocklist = map[string]bool{b.Cert.Fingerprint(): true}
		log = newSessionLog(c)
	})
	hostB := startHost(t, f, "host-b.crt", "host-b.key", addrB, func(c *Config) {
		c.StaticHosts[overlayA] = []netip.AddrPort{addrA}
	})
	for range 20 {
		hostB.tun.In <- ipv4Packet(overlayB, overlayA, "let me in")
		time.Sleep(50 * time.Millisecond)
	}
	select {
	case pkt := <-hostA.tun.Out:
		t.Fatalf("a blocklisted host's packet arrived: %x", pkt)
	default:
	}
	if o, _, _ := log.get(1); o != "" {
		t.Errorf("a blocklisted host had a session: %s", o)
	}
}

// An unsafe route sends traffic for a prefix beyond the overlay to the host
// that routes it, which hands it to its own network (its TUN).
func TestUnsafeRouteSendsThroughTheRouter(t *testing.T) {
	f := newFabric()
	addrA, addrB := mustAddrPort("192.0.2.1:4242"), mustAddrPort("192.0.2.2:4242")
	overlayA, overlayB := netip.MustParseAddr("10.42.0.1"), netip.MustParseAddr("10.42.0.2")
	hostA := startHost(t, f, "host-a.crt", "host-a.key", addrA, nil)
	hostB := startHost(t, f, "host-b.crt", "host-b.key", addrB, func(c *Config) {
		c.StaticHosts[overlayA] = []netip.AddrPort{addrA}
		c.UnsafeRoutes = []UnsafeRoute{{Prefix: netip.MustParsePrefix("10.78.0.0/24"), Via: overlayA}}
	})
	sendUntilDelivered(t, hostB, hostA, overlayB, netip.MustParseAddr("10.78.0.30"), "to the network behind a")
	if err := hostB.sendPacket(ipv4Packet(overlayB, netip.MustParseAddr("10.99.0.1"), "nowhere")); err == nil {
		t.Error("a packet with no route was sent")
	}
}
