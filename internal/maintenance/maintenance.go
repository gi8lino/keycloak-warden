// Package maintenance schedules SQLite pruning and query-planner optimization.
package maintenance

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/gi8lino/keycloak-warden/pkg/model"
)

const (
	// DefaultPruneInterval is the interval between database pruning runs.
	DefaultPruneInterval = 24 * time.Hour
	// DefaultOptimizeInterval runs periodic SQLite planner optimization daily.
	DefaultOptimizeInterval = 24 * time.Hour
	// MinInterval is the shortest supported operational maintenance interval.
	MinInterval = 5 * time.Minute
	// MaxInterval bounds operational intervals against accidental overflow.
	MaxInterval = 365 * 24 * time.Hour
	// MinObservationRetention preserves a full day of event observations.
	MinObservationRetention = 24 * time.Hour
	// DefaultIncidentRetention keeps incident history for thirty days.
	DefaultIncidentRetention = 30 * 24 * time.Hour
	// MinIncidentRetention is the shortest supported incident retention.
	MinIncidentRetention = 24 * time.Hour
	// MaxIncidentRetention is the longest supported incident retention.
	MaxIncidentRetention = 365 * 24 * time.Hour
	// retryInterval avoids rapid retries when SQLite maintenance encounters an error.
	retryInterval = 5 * time.Second
)

var (
	// ErrBusy indicates another maintenance operation is in progress.
	ErrBusy = errors.New("database maintenance is already running")
	// ErrInvalidOperation identifies an unsupported manually requested operation.
	ErrInvalidOperation = errors.New("invalid database maintenance operation")
)

// Operation identifies a supported SQLite maintenance action.
type Operation string

const (
	// OperationPrune deletes expired observations, incidents, terminal notifications and historical audit journals.
	OperationPrune Operation = "prune"
	// OperationOptimize refreshes SQLite query-planner statistics and reclaims free pages.
	OperationOptimize Operation = "optimize"
)

// Valid reports whether the state is a supported Operation state.
func (o Operation) Valid() bool {
	switch o {
	case OperationPrune, OperationOptimize:
		return true
	default:
		return false
	}
}

// Trigger identifies how a maintenance execution was initiated.
type Trigger string

const (
	// TriggerManual identifies an operator-requested execution.
	TriggerManual Trigger = "manual"
	// TriggerScheduled identifies an execution started by the scheduler.
	TriggerScheduled Trigger = "scheduled"
)

// Valid reports whether the state is a supported Trigger state.
func (t Trigger) Valid() bool {
	switch t {
	case TriggerManual, TriggerScheduled:
		return true
	default:
		return false
	}
}

// Schedule configures the independent database maintenance intervals.
type Schedule struct {
	// PruneInterval controls how often expired records are deleted.
	PruneInterval time.Duration
	// OptimizeInterval controls how often SQLite query-planner statistics are refreshed.
	OptimizeInterval time.Duration
}

// Validate rejects maintenance intervals outside the supported range.
func (s Schedule) Validate() error {
	if !validMaintenanceInterval(s.PruneInterval) {
		return fmt.Errorf("prune-interval must be between %s and %s", MinInterval, MaxInterval)
	}

	if !validMaintenanceInterval(s.OptimizeInterval) {
		return fmt.Errorf("optimize-interval must be between %s and %s", MinInterval, MaxInterval)
	}

	return nil
}

// validMaintenanceInterval checks the inclusive scheduling bounds for maintenance jobs.
func validMaintenanceInterval(interval time.Duration) bool {
	return interval >= MinInterval && interval <= MaxInterval
}

// Retention separates detection data from incident history.
type Retention struct {
	// Observations controls the lifetime of counting data.
	Observations time.Duration
	// Incidents controls the lifetime of incident, terminal notification and historical audit retention.
	Incidents time.Duration
}

// ValidateIncidentRetention rejects incident retention outside the supported range.
func ValidateIncidentRetention(retention time.Duration) error {
	if retention < MinIncidentRetention || retention > MaxIncidentRetention {
		return fmt.Errorf("incident-retention must be between %s and %s", MinIncidentRetention, MaxIncidentRetention)
	}

	return nil
}

// Store provides the independent SQLite maintenance operations.
type Store interface {
	// Prune deletes expired records and returns committed deletion counts by table.
	Prune(context.Context, time.Time, time.Time) (map[string]int64, error)
	// Optimize refreshes SQLite's query-planner statistics.
	Optimize(context.Context) error
}

// Runner owns the maintenance worker and serializes scheduled and manual operations.
type Runner struct {
	// cancel requests termination of ongoing or upcoming maintenance.
	cancel context.CancelFunc
	// done closes when maintenance releases the database.
	done chan struct{}
	// store executes bounded SQLite maintenance operations.
	store Store
	// startedAt records the worker launch timestamp.
	startedAt time.Time
	// schedule configures normal recurrence.
	schedule Schedule
	// retention determines how long observations, incidents, terminal notifications and historical audit journals remain available.
	retention Retention
	// logger records maintenance outcomes independently of HTTP access logging.
	logger *slog.Logger
	// executeMu prevents concurrent maintenance from overlapping.
	executeMu sync.Mutex
	// statusMu protects the most recent outcomes.
	statusMu sync.Mutex
	// pruneStatus is the database pruning status.
	pruneStatus model.TaskStatus
	// optimizeStatus is the planner optimization status.
	optimizeStatus model.TaskStatus
}

// Start schedules maintenance using a prevalidated schedule; SQLite is optimized separately on open.
func Start(
	parent context.Context,
	store Store,
	schedule Schedule,
	retention Retention,
	logger *slog.Logger,
) *Runner {
	ctx, cancel := context.WithCancel(parent)

	runner := &Runner{
		cancel:    cancel,
		done:      make(chan struct{}),
		startedAt: time.Now().UTC(),
		store:     store,
		schedule:  schedule,
		retention: retention,
		logger:    logger,
	}

	go runner.runUntilDone(ctx)

	return runner
}

// runUntilDone closes the worker completion channel only after maintenance has stopped.
func (r *Runner) runUntilDone(ctx context.Context) {
	defer close(r.done)

	r.run(ctx)
}

// Close cancels maintenance and waits for completion; repeated calls are safe.
func (r *Runner) Close() {
	r.cancel()
	<-r.done
}

// Snapshot returns the worker lifecycle and task history without querying SQLite.
func (r *Runner) Snapshot() model.Maintenance {
	r.statusMu.Lock()
	defer r.statusMu.Unlock()

	state := model.WorkerIdle
	select {
	case <-r.done:
		state = model.WorkerStopped
	default:
		if r.pruneStatus.Running || r.optimizeStatus.Running {
			state = model.WorkerProcessing
		}
	}

	return model.Maintenance{
		State:                state,
		StartedAt:            r.startedAt,
		Prune:                r.pruneStatus,
		Optimize:             r.optimizeStatus,
		PruneInterval:        r.schedule.PruneInterval.String(),
		OptimizeInterval:     r.schedule.OptimizeInterval.String(),
		ObservationRetention: r.retention.Observations.String(),
		IncidentRetention:    r.retention.Incidents.String(),
	}
}

// Trigger runs one operator-requested maintenance operation and returns ErrBusy on overlap.
func (r *Runner) Trigger(ctx context.Context, operation Operation) error {
	if !operation.Valid() {
		return ErrInvalidOperation
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	if !r.executeMu.TryLock() {
		return ErrBusy
	}
	defer r.executeMu.Unlock()

	return r.execute(ctx, operation, TriggerManual)
}

// execute records the outcome of an operation while executeMu is held.
func (r *Runner) execute(ctx context.Context, operation Operation, trigger Trigger) error {
	started := time.Now()
	now := started.UTC()
	r.statusMu.Lock()
	status := r.statusFor(operation)
	status.Running = true
	status.LastAttemptAt = &now
	r.statusMu.Unlock()

	var err error
	var deleted map[string]int64
	switch operation {
	case OperationPrune:
		deleted, err = r.store.Prune(ctx, now.Add(-r.retention.Observations), now.Add(-r.retention.Incidents))
	case OperationOptimize:
		err = r.store.Optimize(ctx)
	default:
		err = ErrInvalidOperation
	}

	r.statusMu.Lock()
	status.Running = false

	if err == nil {
		status.LastSuccessAt = new(time.Now().UTC())
		status.LastError = ""
	} else {
		status.LastError = err.Error()
	}

	r.statusMu.Unlock()

	r.logOutcome(operation, trigger, started, deleted, err)

	return err
}

// logOutcome records actual execution results without attributing callers from untrusted headers.
func (r *Runner) logOutcome(operation Operation, trigger Trigger, started time.Time, deleted map[string]int64, err error) {
	logger := r.logger.With(
		"operation", operation,
		"trigger", trigger,
		"duration_ms", float64(time.Since(started))/float64(time.Millisecond),
	)

	if err != nil {
		logger.Warn(
			"database maintenance failed",
			"event", "database_maintenance_failed",
			"outcome", "failed",
			"error", err,
		)
		return
	}

	if deleted != nil {
		logger = logger.With("deleted_rows", deleted)
	}

	logger.Info(
		"database maintenance completed",
		"event", "database_maintenance_completed",
		"outcome", "completed",
	)
}

// statusFor returns the protected status value; statusMu must be held.
func (r *Runner) statusFor(operation Operation) *model.TaskStatus {
	if operation == OperationPrune {
		return &r.pruneStatus
	}

	return &r.optimizeStatus
}

// run invokes scheduled maintenance independently and retries failures without terminating Warden.
func (r *Runner) run(ctx context.Context) {
	nextPrune := time.Time{}
	nextOptimize := time.Now().Add(r.schedule.OptimizeInterval)

	for ctx.Err() == nil {
		nextPrune = r.runIfDue(ctx, OperationPrune, nextPrune, r.schedule.PruneInterval)
		nextOptimize = r.runIfDue(ctx, OperationOptimize, nextOptimize, r.schedule.OptimizeInterval)

		deadline := nextPrune
		if nextOptimize.Before(deadline) {
			deadline = nextOptimize
		}

		waitUntil(ctx, deadline)
	}
}

// runIfDue serializes scheduled and manual work and schedules the next attempt from completion.
func (r *Runner) runIfDue(ctx context.Context, operation Operation, deadline time.Time, interval time.Duration) time.Time {
	if time.Now().Before(deadline) || ctx.Err() != nil {
		return deadline
	}

	r.executeMu.Lock()
	defer r.executeMu.Unlock()

	// Shutdown may have started while a manual operation held the lock.
	if ctx.Err() != nil {
		return deadline
	}

	if err := r.execute(ctx, operation, TriggerScheduled); err != nil {
		interval = retryInterval
	}

	return time.Now().Add(interval)
}

// waitUntil sleeps until the next maintenance deadline or cancellation.
func waitUntil(ctx context.Context, deadline time.Time) {
	timer := time.NewTimer(time.Until(deadline))
	defer timer.Stop()

	select {
	case <-ctx.Done():
	case <-timer.C:
	}
}
