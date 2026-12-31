-- Preserve notification history while adding timed release occurrences.

ALTER TABLE notification_identities
    ADD COLUMN send_resolved INTEGER NOT NULL DEFAULT 0
    CHECK (send_resolved IN (0, 1));

CREATE TABLE expiry_recipients (
    ip TEXT NOT NULL,
    destination TEXT NOT NULL,
    recipient TEXT NOT NULL REFERENCES notification_identities (name),
    PRIMARY KEY (ip, destination, recipient),
    FOREIGN KEY (ip, destination) REFERENCES deliveries (ip, destination) ON DELETE CASCADE
);

CREATE INDEX expiry_recipients_by_recipient ON expiry_recipients (recipient);

CREATE TEMP TABLE saved_notification_sequences AS
SELECT name, seq
FROM sqlite_sequence
WHERE name IN ('notification_deliveries', 'notification_retries');

CREATE TEMP TABLE saved_notification_attempts AS
SELECT *
FROM notification_attempts;

CREATE TEMP TABLE saved_notification_retries AS
SELECT *
FROM notification_retries;

CREATE TEMP TABLE saved_notification_deliveries AS
SELECT *
FROM notification_deliveries;

DROP TABLE notification_attempts;

DROP TABLE notification_retries;

DROP TABLE notification_deliveries;

CREATE TABLE notification_deliveries (
    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL UNIQUE,
    occurrence_id TEXT NOT NULL,
    kind TEXT NOT NULL
        CHECK (kind IN ('incident', 'manual-ban', 'manual-release', 'ban-expired')),
    destination TEXT NOT NULL REFERENCES notification_identities (name),
    payload TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    delay INTEGER NOT NULL DEFAULT 0 CHECK (delay >= 0),
    next_at INTEGER NOT NULL,
    completed_at INTEGER,
    state TEXT NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'delivered', 'exhausted')),
    identity TEXT,
    retry_baseline INTEGER NOT NULL DEFAULT 0
        CHECK (retry_baseline >= 0 AND retry_baseline <= attempts),
    CHECK (
        (state = 'pending' AND completed_at IS NULL)
        OR (state <> 'pending' AND completed_at IS NOT NULL)
    ),
    UNIQUE (occurrence_id, destination)
);

CREATE TABLE notification_attempts (
    delivery_id TEXT NOT NULL REFERENCES notification_deliveries (id) ON DELETE CASCADE,
    number INTEGER NOT NULL CHECK (number > 0),
    completed_at INTEGER NOT NULL,
    error TEXT,
    PRIMARY KEY (delivery_id, number)
);

CREATE TABLE notification_retries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    delivery_id TEXT NOT NULL REFERENCES notification_deliveries (id) ON DELETE CASCADE,
    previous_attempts INTEGER NOT NULL CHECK (previous_attempts >= 0),
    requested_at INTEGER NOT NULL,
    actor TEXT NOT NULL
);

INSERT INTO notification_deliveries
SELECT *
FROM saved_notification_deliveries;
DROP TABLE saved_notification_deliveries;

INSERT INTO notification_attempts
SELECT *
FROM saved_notification_attempts;
DROP TABLE saved_notification_attempts;

INSERT INTO notification_retries
SELECT *
FROM saved_notification_retries;
DROP TABLE saved_notification_retries;

DELETE FROM sqlite_sequence
WHERE name IN ('notification_deliveries', 'notification_retries');
INSERT INTO sqlite_sequence (name, seq)
SELECT name, seq
FROM saved_notification_sequences;
DROP TABLE saved_notification_sequences;

CREATE INDEX notification_ready
    ON notification_deliveries (next_at, sequence)
    WHERE state = 'pending';

CREATE INDEX notification_destination
    ON notification_deliveries (destination, sequence)
    WHERE state = 'pending';

CREATE INDEX notification_completed
    ON notification_deliveries (completed_at)
    WHERE state <> 'pending';
