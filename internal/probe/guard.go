package probe

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"syscall"
	"time"
)

// BlockedError means a check tried to reach an address that is not public.
type BlockedError struct{ Addr netip.Addr }

func (e *BlockedError) Error() string {
	return fmt.Sprintf("address %s is not allowed for checks", e.Addr)
}

func prefixes(s ...string) (out []netip.Prefix) {
	for _, p := range s {
		out = append(out, netip.MustParsePrefix(p))
	}
	return out
}

var (
	// Cloud credential endpoints stay blocked even if an organization is
	// allowed to reach a private range that contains them.
	neverAllowed = prefixes("169.254.0.0/16", "fe80::/10", "fd00:ec2::/32", "100.100.100.200/32")

	specialV4 = prefixes("0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
		"172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16",
		"198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4")

	publicV6  = netip.MustParsePrefix("2000::/3")
	specialV6 = prefixes("2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20")
)

func contains(list []netip.Prefix, a netip.Addr) bool {
	for _, p := range list {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func allowed(a netip.Addr, allow []netip.Prefix) bool {
	a = a.Unmap().WithZone("")
	switch {
	case contains(neverAllowed, a):
		return false
	case contains(allow, a):
		return true
	case a.Is4():
		return !contains(specialV4, a)
	}
	return publicV6.Contains(a) && !contains(specialV6, a)
}

// guard refuses addresses that checks must not reach. It must see the address
// that is actually used, after the name lookup.
func guard(a netip.Addr, allow []netip.Prefix) error {
	if !allowed(a, allow) {
		return &BlockedError{a.Unmap()}
	}
	return nil
}

// newDialer returns a dialer for TCP and UDP that refuses non-public addresses.
// The test runs on the address actually being connected to, after the name
// lookup, so neither DNS answers nor redirects can get around it.
func newDialer(allow []netip.Prefix) *net.Dialer {
	return &net.Dialer{
		KeepAlive: -1 * time.Second,
		ControlContext: func(_ context.Context, _, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil {
				return err
			}
			return guard(ap.Addr(), allow)
		},
	}
}
