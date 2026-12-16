-- code account system: users, auth methods, sessions, payments ledger.
-- Applied via `wrangler d1 migrations apply code-auth --remote`.

CREATE TABLE users (
  id TEXT PRIMARY KEY,
  email TEXT,
  display_name TEXT,
  referral_code TEXT NOT NULL UNIQUE,
  referred_by TEXT REFERENCES users(id),
  google_migration_pending INTEGER NOT NULL DEFAULT 0,
  recovery_hold_until TEXT,
  disabled_at TEXT,
  created_at TEXT NOT NULL
);
CREATE UNIQUE INDEX users_email_unique ON users(email) WHERE email IS NOT NULL;

CREATE TABLE auth_methods (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id),
  type TEXT NOT NULL CHECK (type IN ('passkey', 'github', 'wallet', 'google_legacy')),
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
CREATE UNIQUE INDEX auth_methods_credential_unique
  ON auth_methods(credential_id) WHERE credential_id IS NOT NULL;
CREATE INDEX auth_methods_user_idx ON auth_methods(user_id, revoked_at);

CREATE TABLE webauthn_challenges (
  id TEXT PRIMARY KEY,
  purpose TEXT NOT NULL CHECK (purpose IN ('register', 'login', 'link', 'stepup')),
  user_id TEXT REFERENCES users(id),
  challenge TEXT NOT NULL,
  user_handle TEXT,
  rp_user_id_json TEXT,
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE oauth_states (
  id TEXT PRIMARY KEY,
  provider TEXT NOT NULL,
  state_hash TEXT NOT NULL UNIQUE,
  nonce TEXT NOT NULL,
  code_verifier TEXT NOT NULL,
  user_id TEXT REFERENCES users(id),
  ref_code TEXT,
  ip_hash TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  consumed_at TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE siwe_nonces (
  nonce TEXT PRIMARY KEY,
  address TEXT NOT NULL,
  chain_id INTEGER NOT NULL,
  domain TEXT NOT NULL,
  uri TEXT NOT NULL,
  session_key_hash TEXT NOT NULL,
  ip_hash TEXT NOT NULL,
  issued_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  consumed_at TEXT,
  user_id TEXT REFERENCES users(id)
);

CREATE TABLE sessions (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id),
  family_id TEXT NOT NULL,
  scope TEXT NOT NULL DEFAULT 'full' CHECK (scope IN ('full', 'migrate')),
  access_hash TEXT NOT NULL UNIQUE,
  csrf_hash TEXT,
  device_fp_hash TEXT,
  ip_hash TEXT NOT NULL,
  ua_hash TEXT,
  created_at TEXT NOT NULL,
  access_expires_at TEXT NOT NULL,
  refresh_expires_at TEXT NOT NULL,
  last_used_at TEXT NOT NULL,
  stepped_up_at TEXT,
  revoked_at TEXT
);
CREATE INDEX sessions_user_idx ON sessions(user_id, revoked_at);
CREATE INDEX sessions_family_idx ON sessions(family_id, revoked_at);

CREATE TABLE refresh_tokens (
  id TEXT PRIMARY KEY,
  family_id TEXT NOT NULL,
  user_id TEXT NOT NULL REFERENCES users(id),
  token_hash TEXT NOT NULL UNIQUE,
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'replaced', 'revoked')),
  replaced_by TEXT,
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL,
  used_at TEXT
);
CREATE INDEX refresh_family_idx ON refresh_tokens(family_id, status);

CREATE TABLE stepup_grants (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id),
  method_type TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  consumed_at TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE audit_log (
  id TEXT PRIMARY KEY,
  user_id TEXT,
  event TEXT NOT NULL,
  ip_hash TEXT,
  meta_json TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX audit_user_idx ON audit_log(user_id, created_at);

CREATE TABLE rate_counters (
  bucket TEXT PRIMARY KEY,
  count INTEGER NOT NULL,
  window_start INTEGER NOT NULL
);

CREATE TABLE subscriptions (
  user_id TEXT PRIMARY KEY REFERENCES users(id),
  plan TEXT NOT NULL,
  status TEXT NOT NULL,
  period_start TEXT NOT NULL,
  period_end TEXT NOT NULL,
  provider TEXT NOT NULL,
  provider_ref TEXT,
  updated_at TEXT NOT NULL
);

CREATE TABLE referrals (
  user_id TEXT PRIMARY KEY REFERENCES users(id),
  referrer_user_id TEXT NOT NULL REFERENCES users(id),
  created_at TEXT NOT NULL,
  UNIQUE (user_id)
);

CREATE TABLE ledger_entries (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id),
  kind TEXT NOT NULL,
  currency TEXT NOT NULL CHECK (currency IN ('EUR', 'USDC', 'USDT')),
  amount_minor INTEGER NOT NULL,
  eur_cents INTEGER NOT NULL,
  fee_bps INTEGER NOT NULL DEFAULT 0,
  fee_minor INTEGER NOT NULL DEFAULT 0,
  affiliate_user_id TEXT REFERENCES users(id),
  affiliate_minor INTEGER NOT NULL DEFAULT 0,
  affiliate_status TEXT,
  plan TEXT,
  months INTEGER,
  chain TEXT,
  tx_hash TEXT,
  log_index INTEGER,
  stripe_event_id TEXT UNIQUE,
  status TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE UNIQUE INDEX ledger_chain_tx_unique
  ON ledger_entries(chain, tx_hash, log_index)
  WHERE chain IS NOT NULL AND tx_hash IS NOT NULL AND log_index IS NOT NULL;
CREATE INDEX ledger_user_idx ON ledger_entries(user_id, created_at);

CREATE TABLE crypto_invoices (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id),
  plan TEXT NOT NULL,
  months INTEGER NOT NULL,
  chain TEXT NOT NULL,
  token TEXT NOT NULL,
  token_address TEXT NOT NULL,
  recipient TEXT NOT NULL,
  deposit_index INTEGER NOT NULL UNIQUE,
  amount_base_units TEXT NOT NULL,
  eur_cents INTEGER NOT NULL,
  quote_eur_per_token TEXT NOT NULL,
  from_block INTEGER,
  expires_at TEXT NOT NULL,
  status TEXT NOT NULL,
  paid_base_units TEXT NOT NULL DEFAULT '0',
  payer_address TEXT,
  tx_hash TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX crypto_invoice_user_idx ON crypto_invoices(user_id, created_at);

CREATE TABLE processed_stripe_events (
  event_id TEXT PRIMARY KEY,
  event_type TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE recovery_requests (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id),
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'cancelled', 'applied')),
  token_hash TEXT NOT NULL UNIQUE,
  execute_at TEXT NOT NULL,
  created_at TEXT NOT NULL,
  decided_at TEXT
);
CREATE INDEX recovery_user_idx ON recovery_requests(user_id, status);
