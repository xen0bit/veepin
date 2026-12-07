package dataplane

import (
	"fmt"
	"net/netip"
	"strings"
)

// parseDarwinRouteGet reads macOS `route -n get <address>`: a block of
// "key: value" lines. It returns the next hop ("" when the address is on a
// directly attached network, which route(8) shows with no gateway, or with a
// link-layer one such as "link#5") and the interface. It lives outside the
// darwin build so Linux CI tests it.
func parseDarwinRouteGet(out string) (via, dev string, err error) {
	for line := range strings.SplitSeq(out, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch strings.TrimSpace(k) {
		case "gateway":
			if _, err := netip.ParseAddr(v); err == nil {
				via = v
			}
		case "interface":
			dev = v
		}
	}
	if dev == "" {
		return "", "", fmt.Errorf("no route: %q", strings.TrimSpace(out))
	}
	return via, dev, nil
}
