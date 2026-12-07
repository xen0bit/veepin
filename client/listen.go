package client

import (
	"crypto/tls"
	"net"
	"sync/atomic"
)

// ListenHook lets the program embedding the servers (netgraph-edge) add
// connections from elsewhere to the TCP listener a server binds: one it
// demultiplexed from a shared port, by the name the client asked for. It is
// given the address the server bound and that listener, and returns the
// listener the server serves; returning ln unchanged adds nothing.
type ListenHook func(addr string, ln net.Listener) net.Listener

var listenHook atomic.Pointer[ListenHook]

// SetListenHook installs h for every TCP listener bound after it; nil removes
// it. veepin itself sets none.
func SetListenHook(h ListenHook) {
	if h == nil {
		listenHook.Store(nil)
		return
	}
	listenHook.Store(&h)
}

// ListenTLS is how a server binds its TLS port: tls.Listen, through the
// ListenHook if one is set.
func ListenTLS(addr string, cfg *tls.Config) (net.Listener, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	if h := listenHook.Load(); h != nil {
		ln = (*h)(addr, ln)
	}
	return tls.NewListener(ln, cfg), nil
}
