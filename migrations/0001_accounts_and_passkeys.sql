-- Minty Auth stores only what PRIVACY.md lists. Do not add columns here
-- without updating PRIVACY.md and the schema test in src/db.rs.
-- Dates are day precision on purpose: no timestamps on long-lived records.

CREATE TABLE accounts (
    user_handle BYTEA PRIMARY KEY CHECK (octet_length(user_handle) = 32),
    created_on  DATE NOT NULL DEFAULT CURRENT_DATE
);

CREATE TABLE passkeys (
    credential_id   BYTEA PRIMARY KEY
                    CHECK (octet_length(credential_id) BETWEEN 1 AND 1023),
    user_handle     BYTEA NOT NULL REFERENCES accounts (user_handle) ON DELETE CASCADE,
    public_key      BYTEA NOT NULL,
    sign_count      BIGINT NOT NULL CHECK (sign_count BETWEEN 0 AND 4294967295),
    transports      TEXT[] NOT NULL DEFAULT '{}',
    backup_eligible BOOLEAN NOT NULL,
    backed_up       BOOLEAN NOT NULL,
    nickname        TEXT CHECK (char_length(nickname) BETWEEN 1 AND 64),
    created_on      DATE NOT NULL DEFAULT CURRENT_DATE
);

CREATE INDEX passkeys_user_handle ON passkeys (user_handle);
