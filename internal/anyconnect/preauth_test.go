package anyconnect

import (
	"bufio"
	"crypto/tls"
	"io"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/xen0bit/veepin/dataplane"
)

// Before its credential exchange succeeds, the gateway takes nothing but that
// exchange: a GET, a CONNECT without a cookie or with a made-up one, a wrong
// password and garbage all end the connection with no tunnel and no address.
func TestNothingPastTheLoginWithoutAuthenticating(t *testing.T) {
	pool, gateway, err := dataplane.NewAddrPool("10.62.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(newFakeTUN(), ServerConfig{Users: map[string]string{"alice": "password"}, Pool: pool, Gateway: gateway})
	srv.Start()
	defer srv.Close()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{selfSignedCert(t)}, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go srv.ServeConn(conn)
		}
	}()
	// send writes raw requests and reports whether the gateway ever answered
	// a CONNECT with 200: a tunnel.
	send := func(raw string) bool {
		t.Helper()
		conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}) //nolint:gosec // test cert
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		_, _ = io.WriteString(conn, raw)
		br := bufio.NewReader(conn)
		for {
			resp, err := http.ReadResponse(br, nil)
			if err != nil {
				return false
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK && resp.Header.Get("X-CSTP-Address") != "" {
				return true
			}
		}
	}
	body := func(xml string) string {
		return "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: " + strconv.Itoa(len(xml)) + "\r\n\r\n" + xml
	}
	connect := func(cookie string) string {
		c := ""
		if cookie != "" {
			c = "Cookie: webvpn=" + cookie + "\r\n"
		}
		return "CONNECT /CSCOSSLC/tunnel HTTP/1.1\r\nHost: x\r\n" + c + "\r\n"
	}
	for name, raw := range map[string]string{
		"a GET":                     "GET / HTTP/1.1\r\nHost: x\r\n\r\n",
		"a CONNECT first":           connect(""),
		"a CONNECT, made-up cookie": connect("made-up"),
		"garbage":                   "\x16\x03\x01 not http\r\n\r\n",
		"a wrong password": body(`<config-auth type="init"/>`) +
			body(`<config-auth type="auth-reply"><auth><username>alice</username><password>wrong</password></auth></config-auth>`) + connect("made-up"),
		"an unknown user": body(`<config-auth type="auth-reply"><auth><username>mallory</username><password>password</password></auth></config-auth>`) + connect("made-up"),
	} {
		if send(raw) {
			t.Errorf("%s got a tunnel", name)
		}
	}
	if ip, _ := pool.Allocate(); ip.String() != "10.62.0.2" {
		t.Errorf("an unauthenticated connection held an address: the next free is %s", ip)
	}
}
