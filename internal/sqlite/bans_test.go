package sqlite_test

import (
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/gi8lino/keycloak-warden/internal/application/bans"
	"github.com/gi8lino/keycloak-warden/internal/retry"
	"github.com/gi8lino/keycloak-warden/pkg/model"
)

func TestStoreApplyManualBan(t *testing.T) {
	t.Parallel()

	t.Run("persists manual ban across restart and expires it", func(t *testing.T) {
		t.Parallel()

		path := filepath.Join(t.TempDir(), "warden.db")
		ctx := t.Context()
		now := time.Now().UTC().Truncate(time.Millisecond)
		store, _ := openStore(t, path, "edge")
		service, err := bans.NewAdminService(store, testManualCatalog([]string{"edge"}), bans.Policy{})

		require.NoError(t, err)

		created, err := service.BanManual(
			ctx,
			bans.ManualBanRequest{
				IP:       netip.MustParseAddr("::ffff:203.0.113.7"),
				Duration: time.Minute,
				Reason:   "operator investigation",
			},
			now,
		)

		require.NoError(t, err)
		assert.Equal(t, "203.0.113.7", created.Decision.IP)
		assert.Equal(t, model.DecisionBanned, created.Decision.State)
		require.Len(t, created.Sources, 1)
		assert.Equal(t, model.SourceManual, created.Sources[0].Kind)
		require.NoError(t, store.Close())

		store, _ = openStore(t, path, "edge")
		defer store.Close() // nolint:errcheck

		service, err = bans.NewAdminService(store, testManualCatalog([]string{"edge"}), bans.Policy{})

		require.NoError(t, err)

		views, err := service.ListActive(ctx, now)

		require.NoError(t, err)
		require.Len(t, views, 1)
		assert.Equal(t, created.Decision.ID, views[0].Decision.ID)

		// An extension must not inadvertently shorten an active manual ban.
		updated, err := service.BanManual(ctx, bans.ManualBanRequest{
			IP:       netip.MustParseAddr("203.0.113.7"),
			Duration: 10 * time.Second,
			Reason:   "still investigating",
		}, now)

		require.NoError(t, err)
		assert.Equal(t, created.Decision.ExpiresAt, updated.Decision.ExpiresAt)
		assert.Equal(t, "still investigating", updated.Sources[0].Reason)

		released, err := bans.ExpireSources(ctx, store, created.Decision.ExpiresAt)
		require.NoError(t, err)
		require.Len(t, released, 1)
		assert.Equal(t, created.Decision.ID, released[0].ID)
		assert.Equal(t, model.DecisionUnbanned, released[0].State)

		released, err = bans.ExpireSources(ctx, store, created.Decision.ExpiresAt)
		require.NoError(t, err)
		assert.Empty(t, released, "expiration must only be reported once")

		views, err = service.ListActive(ctx, created.Decision.ExpiresAt)

		require.NoError(t, err)
		assert.Empty(t, views)

		view, err := service.GetDecision(ctx, created.Decision.ID, created.Decision.ExpiresAt)

		require.NoError(t, err)
		assert.Equal(t, model.DecisionUnbanned, view.Decision.State)
		assert.Empty(t, view.Sources)

		_, err = service.GetDecision(ctx, "does-not-exist", now)

		require.ErrorIs(t, err, bans.ErrNotFound)
	})

	t.Run("longer manual ban outlives automatic expiry", func(t *testing.T) {
		t.Parallel()

		store, ingestion := openStore(t, filepath.Join(t.TempDir(), "warden.db"), "edge")
		defer store.Close() // nolint:errcheck

		service, err := bans.NewAdminService(store, testManualCatalog([]string{"edge"}), bans.Policy{})

		require.NoError(t, err)

		ctx := t.Context()
		now := time.Now().UTC().Truncate(time.Millisecond)
		_, err = processDecision(ingestion, ctx, failed("first"), now)

		require.NoError(t, err)

		auto, err := processDecision(ingestion, ctx, failed("second"), now)

		require.NoError(t, err)
		require.NotNil(t, auto)

		manual, err := service.BanManual(ctx, bans.ManualBanRequest{
			IP:       netip.MustParseAddr(auto.IP),
			Duration: time.Hour,
			Reason:   "long ban",
		}, now)

		require.NoError(t, err)

		released, err := bans.ExpireSources(ctx, store, auto.ExpiresAt)
		require.NoError(t, err)
		assert.Empty(t, released, "a manual source still keeps the effective ban active")

		view, err := service.GetDecision(ctx, manual.Decision.ID, auto.ExpiresAt)

		require.NoError(t, err)
		assert.Equal(t, model.DecisionBanned, view.Decision.State)
		require.Len(t, view.Sources, 1)
		assert.Equal(t, model.SourceManual, view.Sources[0].Kind)
		assert.Equal(t, manual.Decision.ExpiresAt, view.Decision.ExpiresAt)
	})
}

func TestStoreReleaseSources(t *testing.T) {
	t.Parallel()

	t.Run("removes manual and automatic sources and resets observation generation", func(t *testing.T) {
		t.Parallel()

		store, ingestion := openStore(t, filepath.Join(t.TempDir(), "warden.db"), "edge")
		defer store.Close() // nolint:errcheck

		service, err := bans.NewAdminService(store, testManualCatalog([]string{"edge"}), bans.Policy{})

		require.NoError(t, err)

		ctx := t.Context()
		now := time.Now().UTC().Truncate(time.Millisecond)

		_, err = processDecision(ingestion, ctx, failed("first"), now)

		require.NoError(t, err)

		auto, err := processDecision(ingestion, ctx, failed("second"), now)

		require.NoError(t, err)
		require.NotNil(t, auto)

		manual, err := service.BanManual(ctx, bans.ManualBanRequest{
			IP:       netip.MustParseAddr(auto.IP),
			Duration: time.Hour,
			Reason:   "Incident",
		}, now)

		require.NoError(t, err)
		assert.Equal(t, auto.ID, manual.Decision.ID)
		require.Len(t, manual.Sources, 2)
		assert.Equal(t, model.SourceAutomatic, manual.Sources[0].Kind)
		assert.Equal(t, model.SourceManual, manual.Sources[1].Kind)

		unbanned, err := service.Release(ctx, manual.Decision.ID, model.ManualRouting{}, now.Add(time.Second))

		require.NoError(t, err)
		assert.Equal(t, model.DecisionUnbanned, unbanned.Decision.State)
		assert.Empty(t, unbanned.Sources)
		assert.Equal(t, manual.Decision.Revision+1, unbanned.Decision.Revision)

		job, err := store.Next(ctx, now.Add(time.Second))

		require.NoError(t, err)
		require.NotNil(t, job)
		assert.Equal(t, model.DecisionUnbanned, job.Decision.State, "the release must be queued")
		assert.Equal(t, unbanned.Decision.Revision, job.Decision.Revision)

		views, err := service.ListActive(ctx, now.Add(time.Second))

		require.NoError(t, err)
		assert.Empty(t, views)

		_, err = service.Release(ctx, manual.Decision.ID, model.ManualRouting{}, now.Add(2*time.Second))

		require.ErrorIs(t, err, bans.ErrNotFound)

		// Replayed IDs remain deduplicated, but new login failures start at zero.
		decision, err := processDecision(ingestion, ctx, failed("first"), now.Add(3*time.Second))

		require.NoError(t, err)
		assert.Nil(t, decision)

		decision, err = processDecision(ingestion, ctx, failed("third"), now.Add(3*time.Second))

		require.NoError(t, err)
		assert.Nil(t, decision)

		decision, err = processDecision(ingestion, ctx, failed("fourth"), now.Add(4*time.Second))

		require.NoError(t, err)
		require.NotNil(t, decision)
		assert.Equal(t, unbanned.Decision.ID, decision.ID)
		assert.Equal(t, unbanned.Decision.Revision+1, decision.Revision)
	})

	t.Run("removes a purely automatic ban", func(t *testing.T) {
		t.Parallel()

		store, ingestion := openStore(t, filepath.Join(t.TempDir(), "warden.db"), "edge")
		defer store.Close() // nolint:errcheck

		service, err := bans.NewAdminService(store, testManualCatalog([]string{"edge"}), bans.Policy{})

		require.NoError(t, err)

		ctx := t.Context()
		now := time.Now().UTC().Truncate(time.Millisecond)
		_, err = processDecision(ingestion, ctx, failed("first"), now)

		require.NoError(t, err)

		auto, err := processDecision(ingestion, ctx, failed("second"), now)

		require.NoError(t, err)
		require.NotNil(t, auto)

		result, err := service.Release(ctx, auto.ID, model.ManualRouting{}, now.Add(time.Second))

		require.NoError(t, err)
		assert.Equal(t, model.DecisionUnbanned, result.Decision.State)
		assert.Empty(t, result.Sources)

		job, err := store.Next(ctx, now.Add(time.Second))

		require.NoError(t, err)
		require.NotNil(t, job)
		assert.Equal(t, model.DecisionUnbanned, job.Decision.State)
	})

	t.Run("removes a purely manual ban", func(t *testing.T) {
		t.Parallel()

		store, _ := openStore(t, filepath.Join(t.TempDir(), "warden.db"), "edge")
		defer store.Close() // nolint:errcheck

		service, err := bans.NewAdminService(store, testManualCatalog([]string{"edge"}), bans.Policy{})

		require.NoError(t, err)

		now := time.Now().UTC().Truncate(time.Millisecond)
		created, err := service.BanManual(t.Context(), bans.ManualBanRequest{
			IP:       netip.MustParseAddr("203.0.113.10"),
			Duration: time.Hour,
			Reason:   "Incident",
		}, now)

		require.NoError(t, err)

		result, err := service.Release(t.Context(), created.Decision.ID, model.ManualRouting{}, now.Add(time.Second))

		require.NoError(t, err)
		assert.Equal(t, model.DecisionUnbanned, result.Decision.State)
		assert.Empty(t, result.Sources)
	})
}

func TestStoreListActive(t *testing.T) {
	t.Parallel()

	t.Run("identifies both automatic and manual ban sources", func(t *testing.T) {
		t.Parallel()

		store, ingestion := openStore(t, filepath.Join(t.TempDir(), "warden.db"), "edge")
		defer store.Close() // nolint:errcheck

		service, err := bans.NewAdminService(store, testManualCatalog([]string{"edge"}), bans.Policy{})

		require.NoError(t, err)

		now := time.Now().UTC().Truncate(time.Millisecond)
		_, err = processDecision(ingestion, t.Context(), failed("first"), now)

		require.NoError(t, err)

		_, err = processDecision(ingestion, t.Context(), failed("second"), now)

		require.NoError(t, err)

		_, err = service.BanManual(t.Context(), bans.ManualBanRequest{
			IP:       netip.MustParseAddr("203.0.113.1"),
			Duration: time.Hour,
			Reason:   "manual review",
		}, now)

		require.NoError(t, err)

		views, err := service.ListActive(t.Context(), now)

		require.NoError(t, err)
		require.Len(t, views, 1)
		require.Len(t, views[0].Sources, 2)
		assert.Equal(t, model.SourceAutomatic, views[0].Sources[0].Kind)
		assert.Equal(t, "edge", views[0].Sources[0].Destination)
		assert.Equal(t, model.SourceManual, views[0].Sources[1].Kind)
		assert.Equal(t, "edge", views[0].Sources[1].Destination)
		assert.Equal(t, "manual review", views[0].Sources[1].Reason)
	})
}

func TestRetiredDestination(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "warden.db")
	ctx := t.Context()
	store, _ := openStore(t, path, "old")
	service, err := bans.NewAdminService(store, testManualCatalog([]string{"old"}), bans.Policy{})

	require.NoError(t, err)

	now := time.Now()
	request := bans.ManualBanRequest{
		IP:       netip.MustParseAddr("203.0.113.40"),
		Duration: time.Hour,
		Reason:   "incident",
	}
	view, err := service.BanManual(ctx, request, now)

	require.NoError(t, err)

	_, err = service.Release(ctx, view.Decision.ID, model.ManualRouting{}, now)

	require.NoError(t, err)

	job, err := store.Next(ctx, now)

	require.NoError(t, err)
	require.NotNil(t, job)
	require.NoError(t, store.Finish(ctx, *job, nil, retry.DefaultMaxAttempts, now, 0))
	require.NoError(t, store.Close())

	store, _ = openStore(t, path, "new")
	defer store.Close() // nolint:errcheck

	service, err = bans.NewAdminService(store, testManualCatalog([]string{"new"}), bans.Policy{})

	require.NoError(t, err)

	view, err = service.BanManual(ctx, request, now)

	require.NoError(t, err)
	require.Len(t, view.Deliveries, 2)
	assert.Equal(t, "new", view.Deliveries[0].Destination)
	assert.Equal(t, model.DecisionUnbanned, view.Deliveries[1].State)

	job, err = store.Next(ctx, now)

	require.NoError(t, err)
	require.NotNil(t, job)
	assert.Equal(t, "new", job.Destination)
}

// TestIdempotentManualBan verifies that unchanged desired state does not schedule a new delivery.
func TestIdempotentManualBan(t *testing.T) {
	t.Parallel()

	store, _ := openStore(t, filepath.Join(t.TempDir(), "warden.db"), "edge")
	defer store.Close() // nolint:errcheck

	service, err := bans.NewAdminService(store, testManualCatalog([]string{"edge"}), bans.Policy{})
	require.NoError(t, err)

	now := time.Now().UTC().Truncate(time.Millisecond)
	request := bans.ManualBanRequest{
		IP:       netip.MustParseAddr("203.0.113.8"),
		Duration: time.Hour,
		Reason:   "incident",
	}
	first, err := service.BanManual(t.Context(), request, now)
	require.NoError(t, err)

	job, err := store.Next(t.Context(), now)
	require.NoError(t, err)
	require.NotNil(t, job)
	require.NoError(t, store.Finish(t.Context(), *job, nil, retry.DefaultMaxAttempts, now, 0))

	// Neither identical requests nor a reason-only change affect delivered fields.
	again, err := service.BanManual(t.Context(), request, now)
	require.NoError(t, err)
	assert.Equal(t, first.Decision, again.Decision)

	request.Reason = "still investigating"
	changedReason, err := service.BanManual(t.Context(), request, now)
	require.NoError(t, err)
	assert.Equal(t, first.Decision, changedReason.Decision)
	require.Len(t, changedReason.Sources, 1)
	assert.Equal(t, request.Reason, changedReason.Sources[0].Reason)

	pending, err := store.Next(t.Context(), now)
	require.NoError(t, err)
	assert.Nil(t, pending)

	// A real expiry extension must create a revision and a new delivery.
	request.Duration = 2 * time.Hour
	extended, err := service.BanManual(t.Context(), request, now)
	require.NoError(t, err)
	assert.Equal(t, first.Decision.Revision+1, extended.Decision.Revision)

	pending, err = store.Next(t.Context(), now)
	require.NoError(t, err)
	require.NotNil(t, pending)
	assert.Equal(t, extended.Decision.Revision, pending.Decision.Revision)
}

// TestExpiringShorterSourceIsNoOp verifies a surviving source keeps the same desired revision.
func TestExpiringShorterSourceIsNoOp(t *testing.T) {
	t.Parallel()

	store, ingestion := openStore(t, filepath.Join(t.TempDir(), "warden.db"), "edge")
	defer store.Close() // nolint:errcheck

	service, err := bans.NewAdminService(store, testManualCatalog([]string{"edge"}), bans.Policy{})
	require.NoError(t, err)

	now := time.Now().UTC().Truncate(time.Millisecond)
	_, err = processDecision(ingestion, t.Context(), failed("first"), now)
	require.NoError(t, err)

	_, err = processDecision(ingestion, t.Context(), failed("second"), now)
	require.NoError(t, err)

	manual, err := service.BanManual(t.Context(), bans.ManualBanRequest{
		IP:       netip.MustParseAddr("203.0.113.1"),
		Duration: time.Hour,
		Reason:   "extended review",
	}, now)
	require.NoError(t, err)
	assert.Len(t, manual.Sources, 2)

	// Automatic expiry removes a source but does not change the effective block.
	_, err = bans.ExpireSources(t.Context(), store, now.Add(16*time.Minute))
	require.NoError(t, err)

	remaining, err := service.GetDecision(t.Context(), manual.Decision.ID, now.Add(16*time.Minute))
	require.NoError(t, err)
	assert.Len(t, remaining.Sources, 1)
	assert.Equal(t, manual.Decision, remaining.Decision)

	// The final expiry creates one release and repeated maintenance is a no-op.
	_, err = bans.ExpireSources(t.Context(), store, now.Add(time.Hour))
	require.NoError(t, err)

	released, err := service.GetDecision(t.Context(), manual.Decision.ID, now.Add(time.Hour))
	require.NoError(t, err)
	assert.Equal(t, model.DecisionUnbanned, released.Decision.State)
	assert.Equal(t, manual.Decision.Revision+1, released.Decision.Revision)

	_, err = bans.ExpireSources(t.Context(), store, now.Add(time.Hour))
	require.NoError(t, err)

	again, err := service.GetDecision(t.Context(), manual.Decision.ID, now.Add(time.Hour))
	require.NoError(t, err)
	assert.Equal(t, released.Decision, again.Decision)
}
