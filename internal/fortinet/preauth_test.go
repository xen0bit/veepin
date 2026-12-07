package fortinet

import (
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/xen0bit/veepin/dataplane"
)

// Before a login succeeds, the gateway answers only its login page and the
// login itself: the configuration and the tunnel refuse a missing or made-up
// cookie, any other path is not found, and a failed login holds no address.
// Nothing past TLS and the login is reachable without authenticating.
func TestNothingPastTheLoginWithoutAuthenticating(t *testing.T) {
	pool, gateway, err := dataplane.NewAddrPool("10.61.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(ServerConfig{Users: map[string]string{"bob": "hunter2"}, Pool: pool, ServerIP: gateway}, newFakeTUN())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	ts := httptest.NewTLSServer(srv)
	t.Cleanup(ts.Close)
	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} //nolint:gosec // test cert
	do := func(method, path, cookie, body string) int {
		t.Helper()
		req, _ := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
		if cookie != "" {
			req.AddCookie(&http.Cookie{Name: CookieName, Value: cookie})
		}
		resp, err := hc.Do(req)
		if err != nil {
			return 0
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp.StatusCode
	}
	for _, c := range []struct {
		method, path, cookie string
	}{
		{"GET", PathConfigXML, ""},
		{"GET", PathConfigXML, "made-up"},
		{"GET", PathTunnel, ""},
		{"GET", PathTunnel, "made-up"},
	} {
		if got := do(c.method, c.path, c.cookie, ""); got != http.StatusForbidden {
			t.Errorf("%s %s with cookie %q: %d, want 403", c.method, c.path, c.cookie, got)
		}
	}
	for _, p := range []string{"/remote/info", "/admin", "/remote/fgt_lang", "/../etc/passwd"} {
		if got := do("GET", p, "", ""); got != http.StatusNotFound && got != http.StatusBadRequest {
			t.Errorf("GET %s: %d, want not found", p, got)
		}
	}
	if got := do("POST", PathLoginCheck, "", "username=bob&credential=wrong"); got/100 == 2 {
		t.Errorf("a wrong password: %d", got)
	}
	if got := do("POST", PathLoginCheck, "", "garbage"); got/100 == 2 {
		t.Errorf("a login that isn't one: %d", got)
	}
	// None of it took an address.
	if ip, _ := pool.Allocate(); ip.String() != "10.61.0.2" {
		t.Errorf("an unauthenticated request held an address: the next free is %s", ip)
	}
}
