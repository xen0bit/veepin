//go:build linux

package dataplane

import "testing"

// The host route to the server follows the kernel's own path to it: on-link
// for a directly attached server, through its next hop otherwise.
func TestParseRouteGet(t *testing.T) {
	for _, tc := range []struct{ out, via, dev string }{
		{"198.18.2.10 dev eth1 src 198.18.2.60 uid 0 \n    cache \n", "", "eth1"},
		{"8.8.8.8 via 192.168.1.1 dev eth0 src 192.168.1.5 uid 1000 \n    cache \n", "192.168.1.1", "eth0"},
		{"2001:db8::1 from :: via fe80::1 dev wlan0 proto ra src 2001:db8::5 metric 600 pref medium\n", "fe80::1", "wlan0"},
	} {
		via, dev, err := parseRouteGet(tc.out)
		if err != nil || via != tc.via || dev != tc.dev {
			t.Errorf("%q: via %q dev %q, %v; want via %q dev %q", tc.out, via, dev, err, tc.via, tc.dev)
		}
	}
	for _, bad := range []string{"", "unreachable 10.0.0.1 uid 0", "local 127.0.0.1 dev lo table local src 127.0.0.1"} {
		if _, _, err := parseRouteGet(bad); err == nil {
			t.Errorf("%q gave a route", bad)
		}
	}
}
