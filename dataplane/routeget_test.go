package dataplane

import "testing"

// The host route to the server follows the kernel's own path to it on macOS
// too: through the next hop route(8) names, or on-link when it names none.
func TestParseDarwinRouteGet(t *testing.T) {
	for _, tc := range []struct{ out, via, dev string }{
		{"   route to: 8.8.8.8\ndestination: default\n       mask: default\n    gateway: 192.168.1.1\n  interface: en0\n      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING>\n", "192.168.1.1", "en0"},
		{"   route to: 198.18.2.10\ndestination: 198.18.2.0\n       mask: 255.255.255.0\n  interface: en1\n      flags: <UP,DONE,CLONING>\n", "", "en1"},
		{"   route to: 192.168.1.20\ndestination: 192.168.1.20\n    gateway: link#5\n  interface: en0\n", "", "en0"},
		{"   route to: 2001:db8::1\ndestination: default\n    gateway: fe80::1%en0\n  interface: en0\n", "fe80::1%en0", "en0"},
	} {
		via, dev, err := parseDarwinRouteGet(tc.out)
		if err != nil || via != tc.via || dev != tc.dev {
			t.Errorf("%q: via %q dev %q, %v; want via %q dev %q", tc.out, via, dev, err, tc.via, tc.dev)
		}
	}
	if _, _, err := parseDarwinRouteGet("route: writing to routing socket: not in table\n"); err == nil {
		t.Error("no route gave one")
	}
}
