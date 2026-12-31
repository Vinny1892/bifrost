-- Two-factor authentication: TOTP, recovery codes, passkeys and the
-- short-lived challenges between the steps of a ceremony.
CREATE TABLE IF NOT EXISTS user_totp (
    user_id      TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    secret       TEXT NOT NULL,              -- base32
    confirmed_at TEXT,                       -- NULL until the first code is confirmed
    last_step    INTEGER NOT NULL DEFAULT 0, -- last accepted 30 s step (anti-replay)
    failed       INTEGER NOT NULL DEFAULT 0,
    locked_until TEXT
);

CREATE TABLE IF NOT EXISTS recovery_codes (
    id        TEXT PRIMARY KEY,
    user_id   TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash TEXT NOT NULL,                 -- SHA-256 hex
    used_at   TEXT
);

CREATE TABLE IF NOT EXISTS passkeys (
    id           TEXT PRIMARY KEY,           -- credential id, base64url
    user_id      TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name         TEXT NOT NULL,
    passkey_json TEXT NOT NULL,              -- webauthn-rs `Passkey`, with counter
    created_at   TEXT NOT NULL,
    last_used_at TEXT
);

CREATE TABLE IF NOT EXISTS auth_challenges (
    id         TEXT PRIMARY KEY,             -- random 256-bit token
    user_id    TEXT REFERENCES users(id) ON DELETE CASCADE, -- NULL for passkey login
    kind       TEXT NOT NULL,                -- mfa | enroll | step_up | passkey_login | passkey_register
    state_json TEXT NOT NULL,
    attempts   INTEGER NOT NULL DEFAULT 0,
    expires_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_recovery_codes_user      ON recovery_codes (user_id);
CREATE INDEX IF NOT EXISTS idx_passkeys_user            ON passkeys (user_id);
CREATE INDEX IF NOT EXISTS idx_auth_challenges_expires  ON auth_challenges (expires_at);
