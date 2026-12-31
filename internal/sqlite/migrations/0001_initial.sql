-- Initial SQLite schema for UUIDv7 entity identifiers.

CREATE TABLE ban_sources (
    ip TEXT NOT NULL REFERENCES decisions (ip) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK (kind IN ('automatic', 'manual')),
    destination TEXT NOT NULL CHECK (destination <> ''),
    expires INTEGER NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (ip, kind, destination)
);

CREATE TABLE "decision_revisions" (
    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    ip TEXT NOT NULL REFERENCES decisions (ip) ON DELETE CASCADE,
    revision INTEGER NOT NULL CHECK (revision > 0),
    state TEXT NOT NULL CHECK (state IN ('banned', 'unbanned')),
    expires INTEGER NOT NULL,
    changed_at INTEGER NOT NULL,
    sources_json TEXT NOT NULL,
    cause TEXT NOT NULL
        CHECK (cause IN ('automatic', 'manual', 'release', 'expiry', 'reconciled')),
    UNIQUE (ip, revision)
);

CREATE TABLE decisions (
    ip TEXT PRIMARY KEY,
    id TEXT NOT NULL UNIQUE,
    revision INTEGER NOT NULL,
    state TEXT NOT NULL DEFAULT 'unbanned' CHECK (state IN ('banned', 'unbanned')),
    expires INTEGER NOT NULL,
    failure_generation INTEGER NOT NULL DEFAULT 0,
    release_generation INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE ban_generations (
    ip TEXT NOT NULL REFERENCES decisions (ip) ON DELETE CASCADE,
    destination TEXT NOT NULL,
    generation INTEGER NOT NULL,
    PRIMARY KEY (ip, destination)
);

CREATE TABLE deliveries (
    ip TEXT NOT NULL REFERENCES decisions (ip),
    destination TEXT NOT NULL,
    revision INTEGER NOT NULL CHECK (revision > 0),
    state TEXT NOT NULL CHECK (state IN ('banned', 'unbanned')),
    expires INTEGER NOT NULL,
    acknowledged INTEGER NOT NULL DEFAULT 0,
    retry_at INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (ip, destination)
);

CREATE TABLE delivery_attempts (
    ip TEXT NOT NULL,
    revision INTEGER NOT NULL,
    destination TEXT NOT NULL,
    number INTEGER NOT NULL,
    completed_at INTEGER NOT NULL,
    error TEXT,
    PRIMARY KEY (ip, revision, destination, number),
    FOREIGN KEY (ip, revision, destination)
        REFERENCES delivery_history (ip, revision, destination) ON DELETE CASCADE
);

CREATE TABLE delivery_history (
    ip TEXT NOT NULL REFERENCES decisions (ip) ON DELETE CASCADE,
    revision INTEGER NOT NULL,
    destination TEXT NOT NULL,
    desired_state TEXT NOT NULL CHECK (desired_state IN ('banned', 'unbanned')),
    expires INTEGER NOT NULL,
    status TEXT NOT NULL
        CHECK (status IN ('pending', 'retrying', 'delivered', 'exhausted', 'superseded')),
    acknowledged_at INTEGER,
    superseded_by INTEGER,
    PRIMARY KEY (ip, revision, destination)
);

CREATE TABLE delivery_retries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip TEXT NOT NULL,
    revision INTEGER NOT NULL,
    destination TEXT NOT NULL,
    requested_at INTEGER NOT NULL,
    actor TEXT NOT NULL,
    previous_attempts INTEGER NOT NULL,
    FOREIGN KEY (ip, revision, destination)
        REFERENCES delivery_history (ip, revision, destination) ON DELETE CASCADE
);

CREATE TABLE destination_backoff (
    destination TEXT PRIMARY KEY,
    delay_ms INTEGER NOT NULL,
    retry_at INTEGER NOT NULL
);

CREATE TABLE "event_observations" (
    source TEXT NOT NULL,
    event_id TEXT NOT NULL,
    ip TEXT NOT NULL,
    received INTEGER NOT NULL,
    generation INTEGER NOT NULL DEFAULT 0,
    event_kind TEXT NOT NULL DEFAULT 'user' CHECK (event_kind IN ('user', 'admin')),
    event_type TEXT NOT NULL DEFAULT 'LOGIN_ERROR',
    realm_id TEXT NOT NULL DEFAULT '',
    identity_realm TEXT NOT NULL DEFAULT '',
    user_id TEXT NOT NULL DEFAULT '',
    operation_type TEXT NOT NULL DEFAULT '',
    resource_type TEXT NOT NULL DEFAULT '',
    event_error TEXT NOT NULL DEFAULT '',
    ban_eligible INTEGER NOT NULL DEFAULT 1 CHECK (ban_eligible IN (0, 1)),
    PRIMARY KEY (source, event_id)
);

CREATE TABLE incidents (
    id TEXT NOT NULL PRIMARY KEY,
    rule TEXT NOT NULL,
    source TEXT NOT NULL,
    event_id TEXT NOT NULL,
    event_kind TEXT NOT NULL CHECK (event_kind IN ('user', 'admin')),
    event_type TEXT NOT NULL,
    realm_id TEXT NOT NULL,
    actor_realm_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    client_id TEXT NOT NULL,
    ip TEXT NOT NULL,
    event_error TEXT NOT NULL,
    operation_type TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    resource_path TEXT NOT NULL,
    event_at INTEGER NOT NULL,
    observed_at INTEGER NOT NULL,
    count INTEGER NOT NULL,
    threshold INTEGER NOT NULL,
    ban_until INTEGER,
    ban_destinations TEXT NOT NULL DEFAULT '[]',
    observe_only INTEGER NOT NULL CHECK (observe_only IN (0, 1)),
    group_by TEXT NOT NULL DEFAULT '',
    group_key TEXT NOT NULL DEFAULT '',
    group_identity_realm TEXT NOT NULL DEFAULT '',
    distinct_by TEXT NOT NULL DEFAULT '',
    window TEXT NOT NULL DEFAULT '',
    effective_ban_until INTEGER,
    decision_id TEXT NOT NULL DEFAULT '',
    decision_revision INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE notification_attempts (
    delivery_id TEXT NOT NULL REFERENCES notification_deliveries (id) ON DELETE CASCADE,
    number INTEGER NOT NULL CHECK (number > 0),
    completed_at INTEGER NOT NULL,
    error TEXT,
    PRIMARY KEY (delivery_id, number)
);

CREATE TABLE notification_deliveries (
    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL UNIQUE,
    occurrence_id TEXT NOT NULL,
    kind TEXT NOT NULL
        CHECK (kind IN ('incident', 'manual-ban', 'manual-release')),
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

CREATE TABLE notification_identities (
    name TEXT PRIMARY KEY,
    identity TEXT NOT NULL
);

CREATE TABLE notification_retries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    delivery_id TEXT NOT NULL REFERENCES notification_deliveries (id) ON DELETE CASCADE,
    previous_attempts INTEGER NOT NULL CHECK (previous_attempts >= 0),
    requested_at INTEGER NOT NULL,
    actor TEXT NOT NULL
);

CREATE TABLE source_changes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip TEXT NOT NULL REFERENCES decisions (ip) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    destination TEXT NOT NULL,
    action TEXT NOT NULL CHECK (action IN ('added', 'updated', 'removed')),
    expires INTEGER NOT NULL,
    reason TEXT NOT NULL,
    changed_at INTEGER NOT NULL
);

CREATE TABLE target_identities (
    name TEXT PRIMARY KEY,
    identity TEXT NOT NULL
);
CREATE INDEX expiry ON decisions (state, expires);
CREATE INDEX ban_sources_by_expiry ON ban_sources (expires);
CREATE INDEX delivery_history_current_status
    ON delivery_history (status, ip, revision, destination);
CREATE INDEX source_changes_by_ip ON source_changes (ip, id DESC);
CREATE TRIGGER source_changes_insert AFTER INSERT ON ban_sources
BEGIN
    INSERT INTO source_changes (
        ip,
        kind,
        destination,
        action,
        expires,
        reason,
        changed_at
    )
    VALUES (
        NEW.ip,
        NEW.kind,
        NEW.destination,
        'added',
        NEW.expires,
        NEW.reason,
        UNIXEPOCH('subsec') * 1000
    );
END;
CREATE TRIGGER source_changes_update AFTER UPDATE OF expires, reason ON ban_sources
WHEN NEW.expires != OLD.expires OR NEW.reason != OLD.reason
BEGIN
    INSERT INTO source_changes (
        ip,
        kind,
        destination,
        action,
        expires,
        reason,
        changed_at
    )
    VALUES (
        NEW.ip,
        NEW.kind,
        NEW.destination,
        'updated',
        NEW.expires,
        NEW.reason,
        UNIXEPOCH('subsec') * 1000
    );
END;
CREATE TRIGGER source_changes_delete AFTER DELETE ON ban_sources
BEGIN
    INSERT INTO source_changes (
        ip,
        kind,
        destination,
        action,
        expires,
        reason,
        changed_at
    )
    VALUES (
        OLD.ip,
        OLD.kind,
        OLD.destination,
        'removed',
        OLD.expires,
        OLD.reason,
        UNIXEPOCH('subsec') * 1000
    );
END;
CREATE INDEX decision_revisions_recent
    ON decision_revisions (changed_at DESC, ip, revision DESC);
CREATE INDEX decision_revisions_by_state
    ON decision_revisions (state, changed_at DESC, ip, revision DESC);
CREATE INDEX delivery_retries_group ON delivery_retries (ip, revision, destination, id DESC);
CREATE INDEX event_observations_by_ip ON event_observations (ip, received);
CREATE INDEX event_observations_by_time ON event_observations (received);
CREATE INDEX event_observations_by_user ON event_observations (identity_realm, user_id, received);
CREATE INDEX event_observations_by_realm ON event_observations (realm_id, received);
CREATE INDEX incidents_by_time ON incidents (observed_at);
CREATE INDEX notification_ready
    ON notification_deliveries (next_at, sequence)
    WHERE state = 'pending';
CREATE INDEX notification_destination
    ON notification_deliveries (destination, sequence)
    WHERE state = 'pending';
CREATE INDEX notification_completed
    ON notification_deliveries (completed_at)
    WHERE state <> 'pending';
