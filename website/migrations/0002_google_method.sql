-- Allow a first-class 'google' auth method again (Google sign-in restored
-- alongside passkey/GitHub/wallet). SQLite cannot alter a CHECK constraint,
-- so recreate auth_methods with the widened type list, preserving all rows,
-- indexes and the UNIQUE(type, subject) invariant.

PRAGMA foreign_keys=OFF;

CREATE TABLE auth_methods_new (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id),
  type TEXT NOT NULL CHECK (type IN ('passkey', 'github', 'wallet', 'google', 'google_legacy')),
  subject TEXT NOT NULL,
  credential_id TEXT,
  public_key TEXT,
  counter INTEGER NOT NULL DEFAULT 0,
  display TEXT,
  created_at TEXT NOT NULL,
  last_used_at TEXT,
  revoked_at TEXT,
  UNIQUE (type, subject)
);

INSERT INTO auth_methods_new (id, user_id, type, subject, credential_id, public_key, counter, display, created_at, last_used_at, revoked_at)
SELECT id, user_id, type, subject, credential_id, public_key, counter, display, created_at, last_used_at, revoked_at FROM auth_methods;

DROP TABLE auth_methods;

ALTER TABLE auth_methods_new RENAME TO auth_methods;

CREATE UNIQUE INDEX auth_methods_credential_unique
  ON auth_methods(credential_id) WHERE credential_id IS NOT NULL;
CREATE INDEX auth_methods_user_idx ON auth_methods(user_id, revoked_at);

PRAGMA foreign_keys=ON;
