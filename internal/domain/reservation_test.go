package domain

import (
	"net/netip"
	"testing"
)

func TestListenerOverlap(t *testing.T) {
	for _, tc := range []struct {
		name      string
		a, b      string
		protocol  string
		namespace string
		v6Only    bool
		want      bool
	}{
		{"IPv4 wildcard", "0.0.0.0", "127.0.0.1", "tcp", "host", false, true},
		{"distinct IPv4 addresses", "192.0.2.1", "127.0.0.1", "tcp", "host", false, false},
		{"dual stack wildcard", "::", "127.0.0.1", "tcp", "host", false, true},
		{"IPv6 only wildcard", "::", "127.0.0.1", "tcp", "host", true, false},
		{"IPv6 only shares IPv6", "::", "2001:db8::1", "tcp", "host", true, true},
		{"mapped IPv4", "::ffff:127.0.0.1", "127.0.0.1", "tcp", "host", false, true},
		{"distinct L4 protocols", "0.0.0.0", "127.0.0.1", "udp", "host", false, false},
		{"distinct namespaces", "0.0.0.0", "127.0.0.1", "tcp", "peer-netns", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := Listener{Namespace: "host", Address: netip.MustParseAddr(tc.a), V6Only: tc.v6Only, Protocol: "tcp", Port: 17000}
			b := Listener{Namespace: tc.namespace, Address: netip.MustParseAddr(tc.b), Protocol: tc.protocol, Port: 17000}
			if a.Overlaps(b) != tc.want || b.Overlaps(a) != tc.want {
				t.Fatalf("expected symmetric overlap %v for %v and %v", tc.want, a, b)
			}
		})
	}
}
