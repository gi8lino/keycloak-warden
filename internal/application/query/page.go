// Package query validates pagination shared by administrative reads.
package query

import (
	"errors"
	"fmt"
	"math"
)

const (
	// PageSize limits each cross-decision administrative query.
	PageSize = 20
	// MaxDestinationLength bounds the provider identifier accepted as a filter.
	MaxDestinationLength = 128
)

// ErrInvalid identifies unsupported or unbounded listing filters.
var ErrInvalid = errors.New("invalid overview query")

// Query contains validated SQL pagination bounds.
type Query struct {
	// Page is the one-based page requested by the caller.
	Page int
	// Offset skips older rows.
	Offset int64
	// Limit is the maximum number of entries in the response.
	Limit int
	// ThroughSequence pins the newest journal entry visible across all pages.
	ThroughSequence int64
}

// NewQuery validates offset calculations before database access.
func NewQuery(page int) (Query, error) {
	// Validate one-based pages before multiplying the SQL offset to avoid overflow.
	if page < 1 || int64(page-1) > math.MaxInt64/PageSize {
		return Query{}, fmt.Errorf("%w: page must be positive and within range", ErrInvalid)
	}

	return Query{
		Page:   page,
		Offset: int64(page-1) * PageSize,
		Limit:  PageSize,
	}, nil
}
