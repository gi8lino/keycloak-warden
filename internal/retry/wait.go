package retry

import (
	"context"
	"time"
)

// WaitUntil sleeps until the deadline, a queued notification, or shutdown.
func WaitUntil(ctx context.Context, wakeup <-chan struct{}, deadline time.Time) {
	if deadline.IsZero() {
		// No scheduled jobs: wait for an explicit change or shutdown.
		select {
		case <-ctx.Done():
		case <-wakeup:
		}

		return
	}

	timer := time.NewTimer(time.Until(deadline))
	defer timer.Stop()

	select {
	case <-ctx.Done():
	case <-wakeup:
	case <-timer.C:
	}
}
