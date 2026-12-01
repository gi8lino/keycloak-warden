package webhook

import (
	"time"

	"github.com/gi8lino/keycloak-warden/pkg/model"
)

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

// expirySamples covers full and partial effective expiration.
func expirySamples() []model.Notification {
	at := time.Unix(3600, 0).UTC()
	decision := model.Decision{
		ID:        "018f1234-5678-7000-8000-000000000001",
		IP:        "203.0.113.1",
		Revision:  2,
		State:     model.DecisionUnbanned,
		ExpiresAt: at,
	}
	partial := decision
	partial.State = model.DecisionBanned
	partial.ExpiresAt = at.Add(time.Hour)
	return []model.Notification{
		{
			ID:   "018f1234-5678-7000-8000-000000000005",
			Kind: model.NotificationBanExpired,
			At:   at,
			Expiry: &model.Expiry{
				Decision:     decision,
				Destinations: []string{"edge"},
			},
		},
		{
			ID:   "018f1234-5678-7000-8000-000000000006",
			Kind: model.NotificationBanExpired,
			At:   at,
			Expiry: &model.Expiry{
				Decision:     partial,
				Destinations: []string{"edge"},
			},
		},
	}
}

// decisionSamples covers both desired states during template validation.
func decisionSamples() []model.Decision {
	return []model.Decision{
		{
			ID:        "startup-check",
			Revision:  1,
			IP:        "203.0.113.1",
			State:     model.DecisionBanned,
			ExpiresAt: time.Unix(0, 0).UTC(),
		},
		{
			ID:       "startup-check",
			Revision: 2,
			IP:       "203.0.113.1",
			State:    model.DecisionUnbanned,
		},
	}
}
