package model

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBanReadModels(t *testing.T) {
	t.Parallel()

	summary, err := json.Marshal(BanSummary{})
	require.NoError(t, err)
	assert.NotContains(t, string(summary), "sources")
	assert.NotContains(t, string(summary), "deliveries")

	details, err := json.Marshal(BanDetails{Record: Record{Sources: []Source{}, Deliveries: []Acknowledgement{}}})
	require.NoError(t, err)
	assert.Contains(t, string(details), `"sources":[]`)
	assert.Contains(t, string(details), `"deliveries":[]`)
}
