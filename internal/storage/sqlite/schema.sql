PRAGMA application_id = 0x5347504b;
PRAGMA user_version = 1;

CREATE TABLE users (
    provider TEXT NOT NULL,
    username TEXT NOT NULL,
    PRIMARY KEY (provider, username)
) STRICT;

-- A device points to exactly one version. A revoke version has no certificate.
-- Moving the pointer revokes the previous certificate without rewriting history.
CREATE TABLE devices (
    provider TEXT NOT NULL,
    username TEXT NOT NULL,
    device TEXT NOT NULL,
    generation INTEGER NOT NULL,
    PRIMARY KEY (provider, username, device),
    FOREIGN KEY (provider, username) REFERENCES users,
    FOREIGN KEY (provider, username, device, generation)
        REFERENCES operations (provider, username, device, generation)
        DEFERRABLE INITIALLY DEFERRED
) STRICT;

CREATE TABLE operations (
    id TEXT PRIMARY KEY,
    provider TEXT NOT NULL,
    username TEXT NOT NULL,
    device TEXT NOT NULL,
    generation INTEGER NOT NULL CHECK (generation > 0),
    action TEXT NOT NULL CHECK (action IN ('issue', 'reissue', 'revoke')),
    der BLOB,
    fingerprint BLOB UNIQUE,
    CHECK (
        (action = 'revoke' AND der IS NULL AND fingerprint IS NULL) OR
        (action <> 'revoke' AND der IS NOT NULL AND fingerprint IS NOT NULL AND length(fingerprint) = 32)
    ),
    FOREIGN KEY (provider, username, device) REFERENCES devices,
    UNIQUE (provider, username, device, generation)
) STRICT;
