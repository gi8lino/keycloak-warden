ALTER TABLE notification_deliveries ADD COLUMN decision_id TEXT NOT NULL DEFAULT '';
ALTER TABLE notification_deliveries ADD COLUMN incident_id TEXT NOT NULL DEFAULT '';
ALTER TABLE notification_deliveries ADD COLUMN ip TEXT NOT NULL DEFAULT '';
ALTER TABLE notification_deliveries ADD COLUMN occurred_at INTEGER NOT NULL DEFAULT 0;

UPDATE notification_deliveries
SET
    decision_id = COALESCE(
        JSON_EXTRACT(payload, '$.incident.decisionId'),
        JSON_EXTRACT(payload, '$.manual.decision.id'),
        JSON_EXTRACT(payload, '$.expiry.decision.id'),
        ''
    ),
    incident_id = COALESCE(JSON_EXTRACT(payload, '$.incident.id'), ''),
    ip = COALESCE(
        JSON_EXTRACT(payload, '$.incident.ipAddress'),
        JSON_EXTRACT(payload, '$.manual.decision.ipAddress'),
        JSON_EXTRACT(payload, '$.expiry.decision.ipAddress'),
        ''
    ),
    occurred_at = COALESCE(
        CAST(ROUND(UNIXEPOCH(JSON_EXTRACT(payload, '$.at'), 'subsec') * 1000) AS INTEGER),
        next_at
    )
WHERE JSON_VALID(payload);

CREATE INDEX notification_by_decision
    ON notification_deliveries (decision_id, occurred_at DESC);
