package l2tp

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/xen0bit/veepin/dataplane"
)

// A session opens once PPP proved the user and brought their address up, and
// closes when the client deletes the IKE SA on its way out.
func TestSessionsOpenOnPPPAndCloseOnDelete(t *testing.T) {
	pool, gateway, err := dataplane.NewAddrPool("10.21.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	loopback := net.IPv4(127, 0, 0, 1)
	ikeConn, _ := net.ListenUDP("udp", &net.UDPAddr{IP: loopback})
	nattConn, _ := net.ListenUDP("udp", &net.UDPAddr{IP: loopback})
	opened, closed := make(chan string, 2), make(chan uint64, 2)
	server := NewServer(ikeConn, nattConn, newFakeTUN(), ServerConfig{
		PSK: []byte("secret"), Users: map[string]string{"alice": "password"}, Pool: pool, Gateway: gateway,
		OpenSession: func(user string, ip net.IP, outer *net.UDPAddr, _ func()) uint64 {
			opened <- user + " " + ip.String()
			return 5
		},
		CloseSession: func(id uint64) { closed <- id },
	})
	go func() { _ = server.Serve() }()
	defer server.Close()

	cliConn, _ := net.ListenUDP("udp", &net.UDPAddr{IP: loopback})
	client := NewClient(cliConn, newFakeTUN(), ClientConfig{
		ServerIP: loopback, LocalIP: loopback,
		IKEPort:  ikeConn.LocalAddr().(*net.UDPAddr).Port,
		NATTPort: nattConn.LocalAddr().(*net.UDPAddr).Port,
		PSK:      []byte("secret"), Username: "alice", Password: "password",
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	nc, err := client.Handshake(ctx)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-opened:
		if got != "alice "+nc.AssignedIP.String() {
			t.Errorf("opened %q", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no session opened")
	}
	_ = client.Close()
	select {
	case id := <-closed:
		if id != 5 {
			t.Errorf("closed %d", id)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the session didn't close when the client left")
	}
}
