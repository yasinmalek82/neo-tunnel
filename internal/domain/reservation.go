package domain

import (
	"errors"
	"net/netip"
	"regexp"
)

var resourceName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,95}$`)

func ValidResourceName(name string) bool {
	return resourceName.MatchString(name)
}

// Listener describes an address that occupies one L4 port in one network namespace.
type Listener struct {
	Namespace string     `json:"namespace"`
	Address   netip.Addr `json:"address"`
	V6Only    bool       `json:"v6only,omitempty"`
	Protocol  string     `json:"protocol"`
	Port      uint16     `json:"port"`
}

func (l Listener) Validate() error {
	if !ValidResourceName(l.Namespace) || !l.Address.IsValid() || l.Address.Zone() != "" ||
		l.Port == 0 || (l.Protocol != "tcp" && l.Protocol != "udp") ||
		(l.V6Only && !l.Address.Unmap().Is6()) {
		return errors.New("invalid listener")
	}
	return nil
}

// Overlaps accounts for wildcard and dual-stack bindings. Specific IPv6
// addresses do not occupy IPv4. Mapped IPv4 addresses share the IPv4 space.
func (l Listener) Overlaps(other Listener) bool {
	if l.Namespace != other.Namespace || l.Protocol != other.Protocol || l.Port != other.Port {
		return false
	}
	a, b := l.Address.Unmap(), other.Address.Unmap()
	if !a.IsValid() || !b.IsValid() {
		return false
	}
	if a.BitLen() == b.BitLen() {
		return a == b || a.IsUnspecified() || b.IsUnspecified()
	}
	return (a.Is6() && a.IsUnspecified() && !l.V6Only) ||
		(b.Is6() && b.IsUnspecified() && !other.V6Only)
}

type Claim struct {
	Purpose  string   `json:"purpose"`
	Listener Listener `json:"listener"`
}

func (c Claim) Validate() error {
	if !ValidResourceName(c.Purpose) {
		return errors.New("invalid listener purpose")
	}
	return c.Listener.Validate()
}
