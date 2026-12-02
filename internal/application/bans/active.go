package bans

import (
	"context"
	"fmt"
	"time"

	"github.com/gi8lino/keycloak-warden/internal/ipaddress"
	"github.com/gi8lino/keycloak-warden/pkg/model"
)

// ActivePageSize bounds the number of source-rich decisions in one response.
const ActivePageSize = 10

// ListActivePage validates the exclusive cursor and reads one bounded live snapshot.
func (s *AdminService) ListActivePage(ctx context.Context, now time.Time, after string) (model.ActiveBanPage, error) {
	if after != "" {
		ip, err := ipaddress.ParseUnicast(after)
		if err != nil || ip.String() != after {
			return model.ActiveBanPage{}, fmt.Errorf("%w: invalid active-ban cursor", ErrInvalid)
		}
	}
	return s.store.ListActivePage(ctx, now, after)
}
