package gp

import (
	"crypto/tls"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// Before a login succeeds, the gateway answers only its prelogin, its login
// and the static host-check answer: the configuration (gateway and portal)
// and the tunnel refuse a missing or made-up cookie or password, logout with
// one ends nothing, any other path is not found, and a failed login holds no
// address. Nothing past TLS and the login is reachable without authenticating.
func TestNothingPastTheLoginWithoutAuthenticating(t *testing.T) {
	h := newHarness(t, ServerConfig{}, false)
	post := func(path, body string) int {
		t.Helper()
		resp, err := h.hc.Post(h.url+path, "application/x-www-form-urlencoded", strings.NewReader(body))
		if err != nil {
			return 0
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp.StatusCode
	}
	for _, c := range []struct{ path, body string }{
		{PathGetConfig, ""},
		{PathGetConfig, "user=alice&authcookie=made-up"},
		{PathPortalConfig, "user=alice&passwd=wrong"},
		{PathPortalConfig, ""},
		{PathLogin, "user=alice&passwd=wrong"},
		{PathLogin, "user=mallory&passwd=s3cret"},
	} {
		if got := post(c.path, c.body); got/100 == 2 {
			t.Errorf("POST %s %q: %d, want a refusal", c.path, c.body, got)
		}
	}
	for _, p := range []string{"/global-protect/portal/portal.esp", "/ssl-vpn/agentmessage.esp", "/admin", "/"} {
		resp, err := h.hc.Get(h.url + p)
		if err != nil {
			continue
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("GET %s: %d, want not found", p, resp.StatusCode)
		}
	}
	// The tunnel, with a cookie nobody was given.
	conn, err := tls.Dial("tcp", h.host, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // test cert
	if err != nil {
		t.Fatal(err)
	}
	_, _ = conn.Write(TunnelRequest(h.host, LoginInfo{User: "alice", AuthCookie: "made-up"}))
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if ReadTunnelStart(conn) == nil {
		t.Error("a tunnel started for a made-up cookie")
	}
	conn.Close()
	// Logging out a made-up cookie ends nothing; none of it took an address.
	_ = post(PathLogout, "user=alice&authcookie=made-up")
	if ip, _ := h.pool.Allocate(); ip.String() != "10.50.0.2" {
		t.Errorf("an unauthenticated request held an address: the next free is %s", ip)
	}
}
