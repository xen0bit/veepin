package ike

import (
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xen0bit/veepin/dataplane"
	"github.com/xen0bit/veepin/internal/vlog"
)

// slowDataPath installs a Child SA slowly, so a server that answers before
// installing is caught every time rather than once in a while.
type slowDataPath struct{ added atomic.Int32 }

func (d *slowDataPath) AddChild(*IKESA, *ChildSA) {
	time.Sleep(100 * time.Millisecond)
	d.added.Add(1)
}
func (d *slowDataPath) RemoveChild(*IKESA, *ChildSA) {}

// The responder installs a Child SA before it sends the response that
// creates it (RFC 7296 section 2.8): a client may send ESP the moment it
// reads IKE_AUTH's answer. If this fails, a fast client's first packets are
// dropped, which is what the "ESP packet never reached the server TUN" flake
// in TestFullVPNFlow was.
func TestTheChildSAIsInstalledBeforeTheClientHearsOfIt(t *testing.T) {
	psk := []byte("order-psk")
	p500, p4500 := freeUDPPort(t), freeUDPPort(t)
	pool, _, err := dataplane.NewAddrPool("10.20.31.0/24")
	if err != nil {
		t.Fatal(err)
	}
	dp := &slowDataPath{}
	srv, err := NewServer(Config{
		ListenIP: "127.0.0.1", Port500: p500, Port4500: p4500, PSK: psk,
		LocalID: FQDNIdentity("vpn.example"), PublicIP: net.ParseIP("127.0.0.1"),
		Logger: vlog.Discard(), DataPath: dp,
		AssignAddr: func(AddressRequest) (Assignment, error) {
			ip, aerr := pool.Allocate()
			return Assignment{IP4: ip, Netmask: pool.Netmask()}, aerr
		},
		ReleaseAddr: func(a Assignment) { pool.Release(a.IP4) },
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.ListenAndServe() }()
	defer srv.Close()
	time.Sleep(50 * time.Millisecond)

	cli, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: p500})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	_ = cli.SetReadDeadline(time.Now().Add(3 * time.Second))
	it := &initiator{tb: t, conn: cli, psk: psk, id: FQDNIdentity("client.example")}
	it.doSAInit()
	it.doAuth()
	if n := dp.added.Load(); n != 1 {
		t.Fatalf("the client read IKE_AUTH's answer with %d Child SAs installed, want 1", n)
	}
}
