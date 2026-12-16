# Threat model — web accounts & payments

Scope: `website/functions/` auth, session, account and payment flows
(Cloudflare Pages Functions + D1), the standalone login/checkout/account
pages, Stripe Checkout/webhooks, and USDC/USDT crypto invoices.
Method: STRIDE per flow, followed by the implemented countermeasures and
the test that covers each row (`website/test/security.test.ts`, 19 tests;
`website/test/helpers.ts` provides a local D1-compatible harness with
stubbed providers).

## Assets

- User accounts and their linked credentials (passkeys, GitHub, wallets)
- Session/refresh tokens and step-up grants
- Entitlements (plan access) and the append-only ledger
- Treasury deposit addresses/xpub, Stripe restricted key, webhook secret
- Audit log integrity

## STRIDE

### Spoofing

| Threat | Countermeasure | Covered by |
|---|---|---|
| Password-style credential stuffing / phishing of passwords | No passwords exist; passkeys are origin-bound (RP ID + origin allowlist), UV required | passkey challenge tests |
| Cloned authenticator reused | Signature counter monotonicity; regression revokes credential + all sessions, audits `passkey_clone_detected` | code path + audit (counter logic) |
| Fake wallet signature / replayed SIWE message | Server nonce single-use (atomic consume), 5-min expiry, bound to session cookie hash + IP hash; message reconstructed from DB row and compared byte-exact; EIP-1271/EIP-6492 via viem | `siwe: strict message, sign, replay rejected` |
| OAuth state fixation / CSRF login | PKCE S256, hashed single-use state with expiry, exact redirect URI, nonce | `github callback: state required, single-use` |
| Forged Stripe webhook | Raw-body HMAC verification with timestamp tolerance; event claimed idempotently before granting | `stripe webhook: bad signature rejected` |
| Google account takeover into real account | Migration only: Google token audience-checked, flag-gated, yields `migrate` scope that can only link a new method; Google then permanently disabled | `google migration: flag-gated, migrate scope` |

### Tampering

| Threat | Countermeasure | Covered by |
|---|---|---|
| Client tampers plan/price/amount | Server price table only (`lib/plans.ts`); webhook re-checks amount+currency+status, mismatch → `held_review` without entitlement | `stripe webhook: amount mismatch held` |
| Fake token contract / wrong chain/ decimals | Allowlisted USDC/USDT contracts per chain; transfer events decoded and classified by contract/from/to/amount | log decode + fake-token tests |
| Double-spend of one tx across invoices | Uniqueness enforced by `chain + tx_hash + log_index` claims | invoice idempotency tests |
| Session token tampering | Server-side token hashes; tampered/unknown tokens → 401 | session tests |
| Audit log forgery | Append-only inserts, no update/delete endpoints; events carry no secrets | security-log endpoint review |
| HTML/JS injection into new pages | Strict CSP (no inline script/style), all dynamic text via `textContent`, QR SVG only from server generator with `<svg` prefix check | `_headers` + local smoke |

### Repudiation

| Threat | Countermeasure | Covered by |
|---|---|---|
| User denies linking/removing a method | Step-up grant (5 min, single-use, consumed atomically) required; every link/unlink/login audited with method type | methods/stepup tests |
| "I paid but got nothing" disputes | Ledger append-only with provider refs (tx hash / Stripe event), invoice state machine (`waiting → confirming → paid/underpaid/expired/reorged_hold`) | crypto + stripe tests |
| Chargeback after entitlement granted | `charge.dispute.created` webhook suspends subscription immediately | dispute test |

### Information disclosure

| Threat | Countermeasure | Covered by |
|---|---|---|
| Tokens in logs/URLs | Tokens only in `__Host-` HttpOnly cookies; hashes at rest; errors uniform (`{code,message}`), no enumeration (recovery always 202) | recovery + session tests |
| Email/method enumeration | Recovery returns identical 202 for unknown emails; method labels masked (wallet shows address only) | recovery tests |
| Secret leakage via env/client | Secrets only in Pages secrets; client config endpoint exposes only public Turnstile site key + RP ID + Reown project id | code review + `.env.example` |
| Private keys on server | Only xpub server-side; deposit derivation is public-key only; treasury is an external hardware multisig | deposit derivation test |

### Denial of service

| Threat | Countermeasure | Covered by |
|---|---|---|
| Auth endpoint flooding | D1-counter rate limits per IP/account/endpoint with retry-after | rate limiter test |
| Bot sign-up attempts | Turnstile on public auth endpoints, fail-closed | code review; live widget unverified |
| Webhook retry storms | Idempotent claim-first processing; failures return 500 for provider retry only before durable state | stripe tests |
| RPC disagreement stalls invoices | Dual-RPC comparison; disagreement audits and holds instead of granting | disagreement test |
| Depeg market abuse | >1% deviation pauses crypto checkout (`depeg_paused`) | depeg test |

### Elevation of privilege

| Threat | Countermeasure | Covered by |
|---|---|---|
| `migrate`-scoped session calling paid APIs | Scope gate in `getSession` → 403 `migration_required` for full-scope endpoints (chat completion enforced) | wallet-link promotion test |
| Linking attacker's method to victim account | Link requires full session + CSRF + single-use step-up grant from an existing method + proof of new method; session user must match grant user | stepup/methods tests |
| Refresh-token reuse → session fixation | Rotation marks old token `replaced`; any reuse revokes the entire family and audits `refresh_reuse_detected` | rotation/reuse test |
| CSRF on state-changing endpoints | Double-submit `x-csrf-token` (HttpOnly sessions, readable CSRF cookie) + strict Origin + SameSite=Strict | logout/CSRF test |
| Screening bypass via new address | Screening fail-closed: no verdict = `blocked` hold; sanctions-list provider required in production config | invoice refresh tests |

## Residual risks (accepted / release gates)

- Live Stripe, live RPCs, hardware passkeys, production Turnstile/GitHub
  OAuth and the screening provider are not yet exercised end-to-end
  (staging run with real provider accounts is a release gate).
- WalletConnect/Reown modal is not bundled; wallet flows use injected
  wallets (`window.ethereum`). `REOWN_PROJECT_ID` is plumbed through
  `/auth-config` for a future modal integration.
- Solana is intentionally unsupported (no allowlisted contracts);
  only EVM chains (Ethereum, Base, Arbitrum, Polygon) are accepted.
- Single-operator secret custody is the biggest residual risk until
  the two-person rule and hardware-key account protection in
  `SECURITY.md` § OPERATOR CHECKLIST are in place.
