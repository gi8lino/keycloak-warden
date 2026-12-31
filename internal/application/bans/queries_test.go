package bans

import (
	"strings"
	"testing"

	"github.com/gi8lino/keycloak-warden/internal/application/query"
	"github.com/stretchr/testify/assert"
)

func TestValidBanFilterText(t *testing.T) {
	t.Parallel()

	limit := strings.Repeat("a", query.MaxDestinationLength)
	assert.True(t, validBanFilterText(""))
	assert.True(t, validBanFilterText(limit))
	assert.False(t, validBanFilterText(limit+"a"))

	for _, value := range []string{"a\x00b", "a\nb", "a\rb"} {
		assert.False(t, validBanFilterText(value), "%q", value)
	}
}

func TestValidEnforcementFilter(t *testing.T) {
	t.Parallel()

	assert.True(t, validEnforcementFilter(""))
	assert.True(t, validEnforcementFilter("unknown"))
	assert.True(t, validEnforcementFilter("pending"))
	assert.False(t, validEnforcementFilter("invalid"))
}
