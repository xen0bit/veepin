package cisco

import (
	"net"
	"testing"
	"time"
)

type sessionLog struct {
	opened chan string // user and address
	closed chan string // reason
}

func newSessionLog(c *ServerConfig) *sessionLog {
	l := &sessionLog{opened: make(chan string, 4), closed: make(chan string, 4)}
	c.OpenSession = func(user string, ip net.IP, _ *net.UDPAddr, _ func()) uint64 {
		l.opened <- user + " " + ip.String()
		return 9
	}
	c.CloseSession = func(id uint64, reason string, _ time.Time) {
		if id == 9 {
			l.closed <- reason
		}
	}
	return l
}

func (l *sessionLog) want(t *testing.T, ch chan string, what, want string, wait time.Duration) {
	t.Helper()
	select {
	case got := <-ch:
		if got != want {
			t.Errorf("%s: %q, want %q", what, got, want)
		}
	case <-time.After(wait):
		t.Fatalf("no %s", what)
	}
}

// A session opens once XAuth proved the user and phase 2 gave them their
// address, and closes as soon as the client deletes the IKE SA on its way
// out: it doesn't wait for dead-peer detection.
func TestSessionClosesWhenTheClientDeletesItsSA(t *testing.T) {
	var log *sessionLog
	h := newHarness(t, 0, func(c *ServerConfig) { log = newSessionLog(c) })
	log.want(t, log.opened, "open", "alice "+h.nc.AssignedIP.String(), 2*time.Second)
	_ = h.client.Close()
	log.want(t, log.closed, "close", "disconnected", 2*time.Second)
}

// A client that vanishes without a word is asked if it is there, and its
// session ends once it has been silent past the timeout.
func TestSessionClosesWhenTheClientGoesSilent(t *testing.T) {
	var log *sessionLog
	h := newHarness(t, 0, func(c *ServerConfig) {
		log = newSessionLog(c)
		c.DPDDelay, c.DPDTimeout = 300*time.Millisecond, 1500*time.Millisecond
	})
	log.want(t, log.opened, "open", "alice "+h.nc.AssignedIP.String(), 2*time.Second)
	h.client.fail(nil) // gone, without the Delete
	log.want(t, log.closed, "close", "unreachable", 5*time.Second)
}

// A client that is quiet but there answers the gateway's R-U-THERE, and
// keeps its session.
func TestAQuietClientKeepsItsSession(t *testing.T) {
	var log *sessionLog
	h := newHarness(t, 0, func(c *ServerConfig) {
		log = newSessionLog(c)
		c.DPDDelay, c.DPDTimeout = 300*time.Millisecond, 2500*time.Millisecond
	})
	log.want(t, log.opened, "open", "alice "+h.nc.AssignedIP.String(), 2*time.Second)
	select {
	case r := <-log.closed:
		t.Fatalf("a client that answers DPD was ended: %s", r)
	case <-time.After(4 * time.Second):
	}
}
