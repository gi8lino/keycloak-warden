// Package bans defines ban source policy and administrative ban operations.
package bans

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/gi8lino/keycloak-warden/internal/ipaddress"
	"github.com/gi8lino/keycloak-warden/pkg/model"
)

const (
	// MinDuration is the shortest permitted manually requested ban.
	MinDuration = time.Second
	// MaxDuration prevents accidentally unbounded manual bans.
	MaxDuration = 30 * 24 * time.Hour
	// MaxReasonLength limits the size of persisted operator explanations.
	MaxReasonLength = 512
)

var (
	// ErrInvalid identifies invalid manual ban input.
	ErrInvalid = errors.New("invalid manual ban")
	// ErrProtected identifies a request to ban an exempt address.
	ErrProtected = errors.New("IP address is protected")
	// ErrObserveOnly identifies an enforcement request in observation mode.
	ErrObserveOnly = errors.New("observe-only mode disables manual bans")
	// ErrNoDestinations indicates manual enforcement has no destination.
	ErrNoDestinations = errors.New("no enforcement destinations configured")
	// ErrNotFound identifies a missing decision or a ban that is no longer active for release.
	ErrNotFound = errors.New("active ban not found")
)

// Store provides atomic ban transactions and read-only decision queries.
type Store interface {
	Writer
	// ListActivePage returns a bounded active-ban page after the exclusive IP cursor.
	ListActivePage(context.Context, time.Time, string) (model.ActiveBanPage, error)
	// ListActive returns currently effective blocks.
	ListActive(context.Context, time.Time) ([]model.Record, error)
	// GetDecision returns the decision, including released historical decisions.
	GetDecision(context.Context, string, time.Time) (model.Record, error)
	// GetDecisionPage retrieves one bounded, numbered history page.
	GetDecisionPage(context.Context, string, time.Time, HistoryPage) (model.Record, error)
}

// ManualBanRequest specifies a manual ban or extension.
type ManualBanRequest struct {
	// ManualRouting selects enforcement destinations and notification recipients.
	model.ManualRouting
	// IP identifies the unicast address to ban.
	IP netip.Addr
	// Duration is the requested ban duration.
	Duration time.Duration
	// Reason describes why the ban was requested.
	Reason string
}

// AdminService manages manual bans and releases.
type AdminService struct {
	// store provides transactional persistence for administrative operations.
	store Store
	// manual controls routing for manual administrative actions.
	manual model.DestinationCatalog
	// policy controls admission of new bans.
	policy Policy
}

// NewAdminService constructs administrative operations with ban admission policy.
func NewAdminService(store Store, manual model.DestinationCatalog, policy Policy) (*AdminService, error) {
	if store == nil {
		return nil, errors.New("ban store is required")
	}

	return &AdminService{
		store:  store,
		manual: cloneCatalog(manual),
		policy: policy,
	}, nil
}

// BanManual validates the request and adds or extends only its manual source.
func (s *AdminService) BanManual(ctx context.Context, request ManualBanRequest, now time.Time) (model.Record, error) {
	ip, reason, err := validateManualBanRequest(request)
	if err != nil {
		return model.Record{}, err
	}

	if s.policy.Protection.Contains(ip) {
		return model.Record{}, ErrProtected
	}

	if s.policy.ObserveOnly {
		return model.Record{}, ErrObserveOnly
	}

	targets, notify, err := s.resolveRouting(request.ManualRouting, false)
	if err != nil {
		return model.Record{}, err
	}

	if len(targets) == 0 {
		return model.Record{}, ErrNoDestinations
	}

	return ApplyManualBan(ctx, s.store, ip.String(), now.Add(request.Duration), reason, now, targets, notify)
}

// validateManualBanRequest validates and normalizes a manual ban request.
func validateManualBanRequest(request ManualBanRequest) (netip.Addr, string, error) {
	ip, err := ipaddress.NormalizeUnicast(request.IP)
	if err != nil {
		return netip.Addr{}, "", fmt.Errorf("%w: ipAddress must be a single unicast address", ErrInvalid)
	}

	if !validDuration(request.Duration, MinDuration, MaxDuration) {
		return netip.Addr{}, "", fmt.Errorf("%w: duration must be between %s and %s", ErrInvalid, MinDuration, MaxDuration)
	}

	reason := strings.TrimSpace(request.Reason)
	if !validReason(reason, MaxReasonLength) {
		return netip.Addr{}, "", fmt.Errorf("%w: reason must contain 1–%d bytes", ErrInvalid, MaxReasonLength)
	}

	return ip, reason, nil
}

// validDuration reports whether a duration is within the inclusive bounds.
func validDuration(d, min, max time.Duration) bool {
	return d >= min && d <= max
}

// validReason reports whether a reason has a valid byte length.
func validReason(reason string, max int) bool {
	return len(reason) > 0 && len(reason) <= max
}

// Release clears selected sources (all if omitted) and resets their detection counts.
func (s *AdminService) Release(ctx context.Context, id string, routing model.ManualRouting, now time.Time) (model.Record, error) {
	targets, notify, err := s.resolveRouting(routing, true)
	if err != nil {
		return model.Record{}, err
	}

	return ReleaseSources(ctx, s.store, id, now, targets, notify)
}

// ListActive returns effective blocks with their automatic and manual sources.
func (s *AdminService) ListActive(ctx context.Context, now time.Time) ([]model.Record, error) {
	return s.store.ListActive(ctx, now)
}

// GetDecision returns the decision and sources identified by a stable decision ID.
func (s *AdminService) GetDecision(ctx context.Context, id string, now time.Time) (model.Record, error) {
	return s.store.GetDecision(ctx, id, now)
}

// GetDecisionPage retrieves a validated page of decision history.
func (s *AdminService) GetDecisionPage(
	ctx context.Context,
	id string,
	now time.Time,
	page int,
	throughRevision int64,
) (model.Record, error) {
	bounds, err := NewHistoryPage(page, throughRevision)
	if err != nil {
		return model.Record{}, err
	}

	return s.store.GetDecisionPage(ctx, id, now, bounds)
}

// cloneCatalog prevents caller mutations from changing the live policy.
func cloneCatalog(c model.DestinationCatalog) model.DestinationCatalog {
	c.Items = slices.Clone(c.Items)
	c.Defaults.Destinations = slices.Clone(c.Defaults.Destinations)
	c.Defaults.Notify = slices.Clone(c.Defaults.Notify)
	return c
}

// Destinations returns safe metadata for administrative clients.
func (s *AdminService) Destinations() model.DestinationCatalog {
	return cloneCatalog(s.manual)
}

// resolveRouting distinguishes omitted defaults from explicit selections.
func (s *AdminService) resolveRouting(routing model.ManualRouting, release bool) ([]string, []string, error) {
	targets := routing.Destinations
	if targets == nil && !release {
		targets = s.manual.Defaults.Destinations
	}

	notify := routing.Notify
	if notify == nil {
		notify = s.manual.Defaults.Notify
	}

	if routing.Destinations != nil && len(targets) == 0 {
		return nil, nil, fmt.Errorf("%w: destinations must not be empty", ErrInvalid)
	}

	if err := s.validateSelection(targets, "enforcement"); err != nil {
		return nil, nil, err
	}

	if err := s.validateSelection(notify, "notification"); err != nil {
		return nil, nil, err
	}

	return targets, notify, nil
}

// validateSelection rejects unknown, duplicated and role-incompatible names.
func (s *AdminService) validateSelection(names []string, role string) error {
	seen := make(map[string]struct{}, len(names))
	for _, name := range names {
		if _, exists := seen[name]; exists {
			return fmt.Errorf("%w: duplicate destination %q", ErrInvalid, name)
		}
		seen[name] = struct{}{}
		if !slices.ContainsFunc(s.manual.Items, func(d model.Destination) bool { return d.Name == name && d.Role == role }) {
			return fmt.Errorf("%w: unknown %s destination %q", ErrInvalid, role, name)
		}
	}
	return nil
}
