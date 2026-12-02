-- Sites (OpenID Connect clients) that may sign people in. Added only by the
-- operator through the admin commands. See PRIVACY.md before adding columns.

CREATE TABLE sites (
    client_id     TEXT PRIMARY KEY
                  CHECK (client_id ~ '^[A-Za-z0-9_-]{8,64}$'),
    name          TEXT NOT NULL CHECK (char_length(name) BETWEEN 1 AND 80),
    redirect_uris TEXT[] NOT NULL CHECK (cardinality(redirect_uris) BETWEEN 1 AND 20),
    -- Input to the per-site user ID. Never changed after creation, because
    -- changing it would give every person a new ID at this site.
    sector_id     TEXT NOT NULL CHECK (char_length(sector_id) BETWEEN 1 AND 255),
    -- SHA-256 of the client secret. NULL for public clients (PKCE only).
    secret_hash   BYTEA CHECK (secret_hash IS NULL OR octet_length(secret_hash) = 32),
    created_on    DATE NOT NULL DEFAULT CURRENT_DATE
);
