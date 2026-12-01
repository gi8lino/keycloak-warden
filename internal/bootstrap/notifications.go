package bootstrap

import (
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/gi8lino/keycloak-warden/internal/application/notifications"
	"github.com/gi8lino/keycloak-warden/internal/config"
	"github.com/gi8lino/keycloak-warden/internal/retry"
	"github.com/gi8lino/keycloak-warden/pkg/model"
)

// Notifications resolves named incident destinations separately from enforcement providers.
func Notifications(cfg config.Destinations) (map[string]notifications.Target, error) {
	if len(cfg.Cloudflare) != 0 {
		return nil, fmt.Errorf("notification destinations must be webhooks")
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	client, registry := providerDependencies()
	targets := make(map[string]notifications.Target)
	limit := effectiveMaxAttempts(cfg.MaxAttempts, retry.DefaultMaxAttempts)

	for _, name := range slices.Sorted(maps.Keys(cfg.Webhook)) {
		settings := cfg.Webhook[name]

		provider, err := buildWebhook(settings, client, registry, notificationSamples()...)
		if err != nil {
			return nil, fmt.Errorf("notification %q: %w", name, err)
		}

		targets[name] = notifications.Target{
			Provider:    provider,
			Identity:    webhookIdentity(provider),
			MaxAttempts: effectiveMaxAttempts(settings.MaxAttempts, limit),
		}
	}

	return targets, nil
}

// incidentSamples covers user and administrative events with optional ban fields.
func incidentSamples() []model.Incident {
	user := model.Incident{
		ID:        "018f1234-5678-7000-8000-000000000001",
		Rule:      "startup-check",
		EventKind: "user",
		EventType: "LOGIN_ERROR",
		IP:        "203.0.113.1",
		RealmID:   "example",
		Count:     5,
		Threshold: 5,
		At:        time.Unix(0, 0).UTC(),
		GroupBy:   "ip",
		GroupKey:  "203.0.113.1",
	}
	admin := model.Incident{
		ID:            "018f1234-5678-7000-8000-000000000002",
		Rule:          "startup-check",
		EventKind:     "admin",
		OperationType: "CREATE",
		ResourceType:  "USER",
		RealmID:       "example",
		Count:         1,
		Threshold:     1,
		At:            user.At,
		GroupBy:       "realm",
		GroupKey:      "example",
	}
	banned := user
	expires := user.At.Add(time.Minute)
	banned.BanUntil = &expires
	banned.EffectiveBanUntil = &expires
	banned.DecisionID = "startup-check"
	banned.DecisionRevision = 1
	observed := banned
	observed.ObserveOnly = true
	observed.DecisionID = ""
	observed.DecisionRevision = 0
	adminBan := admin
	adminBan.IP = user.IP
	adminBan.GroupBy = user.GroupBy
	adminBan.GroupKey = user.GroupKey
	adminBan.BanUntil = &expires
	adminBan.EffectiveBanUntil = &expires
	adminBan.DecisionID = "startup-check"
	adminBan.DecisionRevision = 1
	adminObserved := adminBan
	adminObserved.ObserveOnly = true
	adminObserved.DecisionID = ""
	adminObserved.DecisionRevision = 0

	return []model.Incident{
		user,
		admin,
		banned,
		observed,
		adminBan,
		adminObserved,
	}
}

// notificationSamples exercises every supported notification kind at startup.
func notificationSamples() []model.Notification {
	var samples []model.Notification
	for _, incident := range incidentSamples() {
		samples = append(samples, model.Notification{
			ID:       incident.ID,
			Kind:     model.NotificationIncident,
			At:       incident.At,
			Incident: &incident,
		})
	}
	at := time.Unix(0, 0).UTC()
	expires := at.Add(time.Hour)
	decision := model.Decision{
		ID:        "018f1234-5678-7000-8000-000000000001",
		IP:        "203.0.113.1",
		Revision:  1,
		State:     model.DecisionBanned,
		ExpiresAt: expires,
	}
	samples = append(samples, model.Notification{
		ID:   "018f1234-5678-7000-8000-000000000003",
		Kind: model.NotificationManualBan,
		At:   at,
		Manual: &model.ManualAction{
			Decision:       decision,
			Destinations:   []string{"edge"},
			Reason:         "startup check",
			RequestedUntil: &expires,
		},
	})
	decision.State = model.DecisionUnbanned
	decision.Revision++
	samples = append(samples, model.Notification{
		ID:   "018f1234-5678-7000-8000-000000000004",
		Kind: model.NotificationManualRelease,
		At:   at,
		Manual: &model.ManualAction{
			Decision:     decision,
			Destinations: []string{"edge"},
		},
	})

	return samples
}
