package ipaddress

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseUnicast(t *testing.T) {
	t.Parallel()

	t.Run("mapped multicast is rejected", func(t *testing.T) {
		t.Parallel()

		_, err := ParseUnicast("::ffff:224.0.0.1")

		require.Error(t, err)
	})

	t.Run("mapped unspecified address is rejected", func(t *testing.T) {
		t.Parallel()

		_, err := ParseUnicast("::ffff:0.0.0.0")

		require.Error(t, err)
	})

	t.Run("mapped unicast is canonicalized", func(t *testing.T) {
		t.Parallel()

		ip, err := ParseUnicast("::ffff:203.0.113.10")

		require.NoError(t, err)
		assert.Equal(t, "203.0.113.10", ip.String())
	})
}

func TestNormalizeUnicast(t *testing.T) {
	t.Parallel()

	t.Run("rejects zero address", func(t *testing.T) {
		t.Parallel()

		_, err := NormalizeUnicast(netip.Addr{})

		require.Error(t, err)
	})

	t.Run("rejects scoped address", func(t *testing.T) {
		t.Parallel()

		_, err := NormalizeUnicast(netip.MustParseAddr("fe80::1%eth0"))

		require.Error(t, err)
	})

	t.Run("canonicalizes mapped IPv4", func(t *testing.T) {
		t.Parallel()

		ip, err := NormalizeUnicast(netip.MustParseAddr("::ffff:203.0.113.10"))

		require.NoError(t, err)
		assert.Equal(t, netip.MustParseAddr("203.0.113.10"), ip)
	})

	t.Run("preserves native IPv6", func(t *testing.T) {
		t.Parallel()

		address := netip.MustParseAddr("2001:db8::1")
		ip, err := NormalizeUnicast(address)

		require.NoError(t, err)
		assert.Equal(t, address, ip)
	})
}
