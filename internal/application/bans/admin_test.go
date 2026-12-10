package bans_test

import (
	"context"
	"maps"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/gi8lino/keycloak-warden/internal/application/bans"
	"github.com/gi8lino/keycloak-warden/pkg/model"
)

// fakeStore implements an in-memory transaction for administration service tests.
type fakeStore struct {
	// historyPage records the page selected for a decision read.
	historyPage int
	// ip identifies the address selected by the operation.
	ip string
	// until records the requested ban expiry.
	until time.Time
	// reason records the manual ban explanation.
	reason string
	// id identifies the persisted decision or observation.
	id string
	// targets records the destinations selected for delivery.
	targets []string
	// sources stores the manual reasons supplied by the workflow.
	sources []model.Source
	// released indicates that the fake decision sources were cleared.
	released bool
}

// TransactDecision executes one application workflow on the fake transaction.
func (r *fakeStore) TransactDecision(ctx context.Context, apply func(bans.MutationTransaction) error) error {
	return apply(r)
}

// EnsureDecision records the canonical address used by the workflow.
func (r *fakeStore) EnsureDecision(_ context.Context, ip string) error {
	r.ip = ip

	return nil
}

// Source returns no previously stored source.
func (r *fakeStore) Source(context.Context, string, model.SourceKind, string) (model.Source, bool, error) {
	return model.Source{}, false, nil
}

// PutSource records an application-validated manual reason.
func (r *fakeStore) PutSource(_ context.Context, ip string, source model.Source) error {
	r.ip = ip
	r.until = source.ExpiresAt
	r.reason = source.Reason
	r.sources = append(r.sources, source)

	return nil
}

// Decision returns a stable current decision for the requested IP.
func (r *fakeStore) Decision(_ context.Context, ip string) (model.Decision, error) {
	return model.Decision{
		ID:    "decision-one",
		IP:    ip,
		State: model.DecisionUnbanned,
	}, nil
}

// Sources returns the previously recorded manual source unless it was cleared.
func (r *fakeStore) Sources(context.Context, string, time.Time) ([]model.Source, error) {
	if r.released || r.until.IsZero() {
		return nil, nil
	}

	return r.sources, nil
}

// SaveDecision records the target names supplied to the transaction.
func (r *fakeStore) SaveDecision(_ context.Context, _ model.Decision, _ []model.Source, _ model.ChangeCause, updates map[string]model.Decision) error {
	r.targets = slices.Sorted(maps.Keys(updates))

	return nil
}

// DestinationDecisions returns the existing target state for release tests.
func (r *fakeStore) DestinationDecisions(context.Context, string) (map[string]model.Decision, error) {
	if r.id != "" {
		return map[string]model.Decision{"edge": {State: model.DecisionBanned, ExpiresAt: time.Now().Add(time.Hour)}}, nil
	}
	return nil, nil
}

// EnqueueNotification accepts the committed action in the fake transaction.
func (r *fakeStore) EnqueueNotification(context.Context, model.Notification, []string) error {
	return nil
}

// DecisionByID returns an active decision eligible for manual release.
func (r *fakeStore) DecisionByID(_ context.Context, id string) (model.Decision, error) {
	r.id = id

	return model.Decision{
		ID: id, IP: "203.0.113.1", State: model.DecisionBanned,
		ExpiresAt: time.Now().Add(24 * time.Hour),
	}, nil
}

// DeleteSources records removal of the independent ban reasons.
func (r *fakeStore) DeleteSources(context.Context, string, []string) error {
	r.released = true

	return nil
}

// AdvanceBanGeneration simulates advancing the observation generation.
func (r *fakeStore) AdvanceBanGeneration(context.Context, string, []string) error { return nil }

// ExpiredSourceIPs returns no elapsed sources for administration tests.
func (r *fakeStore) ExpiredSourceIPs(context.Context, time.Time) ([]string, error) {
	return nil, nil
}

// DeleteExpiredSources is unused by administrative operations.
func (r *fakeStore) DeleteExpiredSources(context.Context, time.Time) error { return nil }

// Record returns the fake persisted ban view.
func (r *fakeStore) Record(context.Context, string, time.Time) (model.Record, error) {
	return model.Record{}, nil
}

// ListActive returns the fake store's active ban view.
func (r *fakeStore) ListActive(context.Context, time.Time) ([]model.Record, error) {
	return nil, nil
}

// GetDecision records a requested stable decision ID.
func (r *fakeStore) GetDecision(_ context.Context, id string, _ time.Time) (model.Record, error) {
	r.id = id

	return model.Record{}, nil
}

func TestNewAdminService(t *testing.T) {
	t.Parallel()

	t.Run("accepts store", func(t *testing.T) {
		t.Parallel()

		service, err := bans.NewAdminService(&fakeStore{}, model.DestinationCatalog{}, bans.Policy{})

		require.NoError(t, err)
		assert.NotNil(t, service)
	})

	t.Run("rejects missing store", func(t *testing.T) {
		t.Parallel()

		_, err := bans.NewAdminService(nil, model.DestinationCatalog{}, bans.Policy{})

		require.ErrorContains(t, err, "store")
	})
}

func TestAdminServiceBanManual(t *testing.T) {
	t.Parallel()

	invalid := func(t *testing.T, request bans.ManualBanRequest) {
		t.Helper()

		store := &fakeStore{}
		service, err := bans.NewAdminService(store, testManualCatalog([]string{"edge"}), bans.Policy{})

		require.NoError(t, err)

		_, err = service.BanManual(t.Context(), request, time.Now())

		require.ErrorIs(t, err, bans.ErrInvalid)
		assert.Empty(t, store.ip)
	}

	t.Run("rejects invalid address", func(t *testing.T) {
		t.Parallel()

		invalid(t, bans.ManualBanRequest{
			IP:       netip.Addr{},
			Duration: time.Hour,
			Reason:   "incident",
		})
	})

	t.Run("rejects unspecified address", func(t *testing.T) {
		t.Parallel()

		invalid(t, bans.ManualBanRequest{
			IP:       netip.MustParseAddr("0.0.0.0"),
			Duration: time.Hour,
			Reason:   "incident",
		})
	})

	t.Run("rejects multicast address", func(t *testing.T) {
		t.Parallel()

		invalid(t, bans.ManualBanRequest{
			IP:       netip.MustParseAddr("::ffff:224.0.0.1"),
			Duration: time.Hour,
			Reason:   "incident",
		})
	})

	t.Run("rejects scoped address", func(t *testing.T) {
		t.Parallel()

		invalid(t, bans.ManualBanRequest{
			IP:       netip.MustParseAddr("fe80::1%eth0"),
			Duration: time.Hour,
			Reason:   "incident",
		})
	})

	t.Run("rejects missing reason", func(t *testing.T) {
		t.Parallel()

		invalid(t, bans.ManualBanRequest{
			IP:       netip.MustParseAddr("203.0.113.1"),
			Duration: time.Hour,
		})
	})

	t.Run("rejects zero duration", func(t *testing.T) {
		t.Parallel()

		invalid(t, bans.ManualBanRequest{
			IP:     netip.MustParseAddr("203.0.113.1"),
			Reason: "incident",
		})
	})

	t.Run("rejects duration above maximum", func(t *testing.T) {
		t.Parallel()

		invalid(t, bans.ManualBanRequest{
			IP:       netip.MustParseAddr("203.0.113.1"),
			Duration: 31 * 24 * time.Hour,
			Reason:   "incident",
		})
	})

	t.Run("canonicalizes IPv4-mapped address and trims reason", func(t *testing.T) {
		t.Parallel()

		store := &fakeStore{}
		service, err := bans.NewAdminService(store, testManualCatalog([]string{"edge"}), bans.Policy{})

		require.NoError(t, err)

		now := time.Now()
		_, err = service.BanManual(t.Context(), bans.ManualBanRequest{
			IP:       netip.MustParseAddr("::ffff:203.0.113.1"),
			Duration: time.Hour,
			Reason:   " incident ",
		}, now)

		require.NoError(t, err)
		assert.Equal(t, "203.0.113.1", store.ip)
		assert.Equal(t, now.Add(time.Hour), store.until)
		assert.Equal(t, "incident", store.reason)
	})
}

func TestAdminServiceRelease(t *testing.T) {
	t.Parallel()

	t.Run("delegates valid decision ID", func(t *testing.T) {
		t.Parallel()

		store := &fakeStore{}
		service, err := bans.NewAdminService(store, testManualCatalog([]string{"edge"}), bans.Policy{})

		require.NoError(t, err)

		_, err = service.Release(t.Context(), "decision-one", model.ManualRouting{}, time.Now())

		require.NoError(t, err)
		assert.Equal(t, "decision-one", store.id)
	})
}

func TestAdminServiceListActive(t *testing.T) {
	t.Parallel()

	t.Run("delegates to store", func(t *testing.T) {
		t.Parallel()

		service, err := bans.NewAdminService(&fakeStore{}, model.DestinationCatalog{}, bans.Policy{})

		require.NoError(t, err)

		views, err := service.ListActive(t.Context(), time.Now())

		require.NoError(t, err)
		assert.Empty(t, views)
	})
}

func TestAdminServiceGetDecision(t *testing.T) {
	t.Parallel()

	t.Run("delegates valid decision ID", func(t *testing.T) {
		t.Parallel()

		store := &fakeStore{}
		service, err := bans.NewAdminService(store, testManualCatalog([]string{"edge"}), bans.Policy{})

		require.NoError(t, err)

		_, err = service.GetDecision(t.Context(), "decision-one", time.Now())

		require.NoError(t, err)
		assert.Equal(t, "decision-one", store.id)
	})
}

func TestAdminServiceTargets(t *testing.T) {
	t.Parallel()

	t.Run("manual bans receive the configured destination names", func(t *testing.T) {
		t.Parallel()

		store := &fakeStore{}
		targets := []string{"cloudflare.edge", "webhook.slack"}
		service, err := bans.NewAdminService(store, testManualCatalog(targets), bans.Policy{})
		require.NoError(t, err)

		targets[0] = "modified"
		_, err = service.BanManual(t.Context(), bans.ManualBanRequest{
			IP:       netip.MustParseAddr("203.0.113.1"),
			Duration: time.Hour,
			Reason:   "investigation",
		}, time.Now())

		require.NoError(t, err)
		assert.Equal(t, []string{"cloudflare.edge", "webhook.slack"}, store.targets)
	})

	t.Run("manual releases use persisted destination names", func(t *testing.T) {
		t.Parallel()

		store := &fakeStore{}
		service, err := bans.NewAdminService(store, testManualCatalog([]string{"webhook.slack"}), bans.Policy{})
		require.NoError(t, err)

		_, err = service.Release(t.Context(), "decision-one", model.ManualRouting{}, time.Now())

		require.NoError(t, err)
		assert.Equal(t, []string{"edge"}, store.targets)
	})
}

// GetDecisionPage records the one-based page forwarded to persistence.
func (r *fakeStore) GetDecisionPage(_ context.Context, id string, _ time.Time, page bans.HistoryPage) (model.Record, error) {
	r.id = id
	r.historyPage = page.Number

	return model.Record{}, nil
}

func TestAdminServiceGetDecisionPage(t *testing.T) {
	t.Parallel()

	t.Run("passes page 100 to persistence", func(t *testing.T) {
		t.Parallel()

		store := &fakeStore{}
		service, err := bans.NewAdminService(store, testManualCatalog([]string{"edge"}), bans.Policy{})
		require.NoError(t, err)

		_, err = service.GetDecisionPage(t.Context(), "one", time.Now(), 100, 0)
		require.NoError(t, err)
		assert.Equal(t, 100, store.historyPage)
		assert.Equal(t, "one", store.id)
	})

	t.Run("rejects an invalid page before persistence", func(t *testing.T) {
		t.Parallel()

		store := &fakeStore{}
		service, err := bans.NewAdminService(store, testManualCatalog([]string{"edge"}), bans.Policy{})
		require.NoError(t, err)

		_, err = service.GetDecisionPage(t.Context(), "one", time.Now(), 0, 0)

		require.ErrorIs(t, err, bans.ErrInvalid)
		assert.Empty(t, store.id)
	})
}

// RememberExpiryRecipients accepts subscriptions in the fake transaction.
func (r *fakeStore) RememberExpiryRecipients(context.Context, string, []string, []string) error {
	return nil
}

// TakeExpiryRecipients reports no subscriptions in this fake.
func (r *fakeStore) TakeExpiryRecipients(context.Context, string, string) ([]string, error) {
	return nil, nil
}

// ListActivePage returns the fake store's active records in a bounded response.
func (r *fakeStore) ListActivePage(ctx context.Context, now time.Time, after string) (model.ActiveBanPage, error) {
	records, err := r.ListActive(ctx, now)
	return model.ActiveBanPage{Items: records}, err
}
