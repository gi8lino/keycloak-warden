ALTER TABLE notification_deliveries ADD COLUMN decision_id TEXT NOT NULL DEFAULT '';
ALTER TABLE notification_deliveries ADD COLUMN incident_id TEXT NOT NULL DEFAULT '';
ALTER TABLE notification_deliveries ADD COLUMN ip TEXT NOT NULL DEFAULT '';
ALTER TABLE notification_deliveries ADD COLUMN occurred_at INTEGER NOT NULL DEFAULT 0;

UPDATE notification_deliveries
SET decision_id = coalesce(json_extract(payload, '$.incident.decisionId'),
                           json_extract(payload, '$.manual.decision.id'),
                           json_extract(payload, '$.expiry.decision.id'), ''),
    incident_id = coalesce(json_extract(payload, '$.incident.id'), ''),
    ip = coalesce(json_extract(payload, '$.incident.ipAddress'),
                  json_extract(payload, '$.manual.decision.ipAddress'),
                  json_extract(payload, '$.expiry.decision.ipAddress'), ''),
    occurred_at = coalesce(cast(round(unixepoch(json_extract(payload, '$.at'), 'subsec') * 1000) AS INTEGER), next_at)
WHERE json_valid(payload);

CREATE INDEX notification_by_decision ON notification_deliveries(decision_id, occurred_at DESC);
