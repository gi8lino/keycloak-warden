// Package ipaddress validates canonical addresses used by detection and operator commands.
package ipaddress

import (
	"errors"
	"net/netip"
)

// ParseUnicast parses an IP address and returns its canonical unicast representation.
func ParseUnicast(value string) (netip.Addr, error) {
	address, err := netip.ParseAddr(value)
	if err != nil {
		return netip.Addr{}, errors.New("expected a single unicast IPv4 or IPv6 address")
	}

	return NormalizeUnicast(address)
}

// NormalizeUnicast validates a typed address and canonicalizes IPv4-mapped IPv6 addresses.
func NormalizeUnicast(address netip.Addr) (netip.Addr, error) {
	if !address.IsValid() || address.Zone() != "" {
		return netip.Addr{}, errors.New("expected a single unicast IPv4 or IPv6 address")
	}

	address = address.Unmap()
	if address.IsUnspecified() || address.IsMulticast() {
		return netip.Addr{}, errors.New("expected a single unicast IPv4 or IPv6 address")
	}

	return address, nil
}
