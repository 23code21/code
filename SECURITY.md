# SECURITY.md

> **Status: design documentation for a pre-release system.** The mechanisms
> below exist in `crates/core/src/`. They have unit tests. They have **not**
> passed an independent security audit, and the escape/injection suites have
> **not** been run against a real adversary. Do not describe Milo as
> "audited", "certified", or "enterprise-grade secure" until those exist.
> See [STATUS.md](STATUS.md) §5.
>
> **Verified against source, 17.10.2026.** Three claims below were
> checked and found to overstate what the code does. Nothing here is
> removed - the corrections are appended to each claim so the original
> wording stays auditable.
>
> 1. **"Every threat names a mitigation module and a verification
>    module."** The `verification` field is a stored `;`-separated list
>    of labels. **`validate()` still never resolves it** - it rejects
>    only an *empty* verification, and `exit_gate()` reads status alone,
>    so a non-empty label proves someone typed a label, not that a test
>    exists, let alone that it is green. That part of this correction
>    still stands.
>
>    **What changed on 17.10.2026, later the same day:** the sentence
>    claiming *"12 resolve to nothing anywhere in the workspace"* is now
>    **false and is withdrawn**. Measured then: the canonical model
>    carried 32 `escape_suite::`/`injection_suite::` references, **22**
>    after the twelve dangling ones were rewritten to cite tests that
>    exist, and **0** unresolvable references remain. Separately, the
>    test `threat_model::tests::every_mitigation_symbol_actually_exists`
>    now resolves *every* mitigation and verification reference across
>    *every* module, understands case labels registered with computed
>    names, and asserts that at least 50 references were checked. So
>    "this crate does not check" is also withdrawn.
>
>    Two further facts that survive: `escape_suite.rs` still contains
>    **zero** `#[test]` functions - its names are runtime *case labels*
>    - so a reference to one proves a case is registered, not that it
>    passes. And `threat_model::VERIFICATION_TOKENS_NOT_RESOLVABLE` is
>    now an **empty list**; it records that the twelve gaps were closed
>    at the source rather than excused in an allowlist.
> 2. **The `Sandbox` step of the chain below is not applied in
>    production.** `sandbox::apply` has **no production caller**: its
>    only appearances are a `lib.rs` doc comment, a mitigation *string*
>    in `threat_model.rs`, and a `reqwest::RequestBuilder::apply` that
>    is unrelated. `agent_wiring_v2.rs` states this in its own
>    `IsolationClaim`: *"no OS sandbox applied (sandbox::apply has no
>    production caller)"*. The other nine steps are unaffected.
> 3. **The MicroVM row names a file that is never called.**
>    `microvm_firecracker.rs` has exactly one non-comment reference
>    workspace-wide - the `pub mod microvm_firecracker;` declaration -
>    and zero `microvm_firecracker::` uses. The **live** VM path is
>    `microvm_orchestrator.rs`, which is wired into `main.rs`,
>    `kernel.rs`, `commands.rs`, `cloud_agents.rs` and
>    `embedded_kernel.rs`, with the backend chosen at boot from
>    `firecracker | qemu | container | mock` (`bootstrap.rs`) and the
>    binary taken from `FIRECRACKER_BIN`. Tests drive it with
>    `BackendKind::Mock` (`kernel.rs`). The row should name
>    `microvm_orchestrator.rs`, not `microvm_firecracker.rs`.
>
> The pre-release caveat at the top of this file is accurate and was not
> weakened. These three are narrower: each names a specific mechanism as
> more complete than it is, rather than overclaiming the whole system.

---

## 1. Threat model

The machine-checkable source of truth is `crates/core/src/threat_model.rs`
(B01 of the Phase-1 Security Boundary):

* Every threat names a **mitigation module** and a **verification module**.
  `validate()` rejects a threat with either field empty.
* `exit_gate()` returns `Ok` only when every threat is `Mitigated` or
  explicitly `Accepted`. `Partial` and `Unmitigated` block the gate.
* The in-crate default model covers the Zero-Trust Execution Fabric:
  capability, policy, network, secret, sandbox, audit, and the ticket chain.

The model is deterministic (same fields → same hash), bounded, and
`panic!`/`unwrap`-free outside tests. Read that file before this one if
you want the enforceable version; this document is the human summary.

**In scope:** malicious repository content, prompt injection via MCP /
browser / tool output, sandbox escape, secret exfiltration, DNS rebinding,
redirect and proxy bypass, dependency confusion, evidence forgery,
privilege escalation across tenant boundaries.

**Out of scope (explicit residual risk):** physical access, compromised
build machines, side-channel attacks on shared hardware, social
engineering of operators. These are documented as accepted, not mitigated.

## 2. Execution chain

Every tool call traverses, in order:

```
REQUEST → Kill-Switch → Capability → Policy → Budget → Network → Secret
        → Sandbox → EXEC → AUDIT
```

Model output can **never** override deterministic policy. The chain is
fail-closed: a missing check is a denial, and a denial is logged.

## 3. Isolation levels

| Level | Backend | Strength | When used |
|---|---|---|---|
| Mock | `MockBackend` | none — test double | unit/integration tests |
| OS sandbox | `sandbox/linux.rs`, `windows.rs`, `macos.rs` | namespaces + seccomp on Linux; documented-weaker equivalents elsewhere | local runs |
| MicroVM | `microvm_firecracker.rs` + KVM | hardware virtualization | strict/production |

**Never claim the three are equivalent.** The local sandbox is explicitly
weaker than strict cloud mode; the code and the docs say so, and any
marketing copy must say so too.

* `--sandbox strict` is a refusal, not an annotation. A memory/process
  limit the operator **explicitly required** and that the platform did
  not enforce drops the run to `InProcess` and makes a fail-closed
  policy refuse it. A limit that is only a *default* stays
  informational: it is recorded, visible in the signed headline, and it
  does not decide the verdict. (EB-008,
  `docs/verification/finding-eb008-required-limits-not-enforced.md`.)

## 4. Capabilities and tickets

* Every mutation needs an `ExecutionTicket`: scoped, single-use,
  time-bounded, revocable. No ticket → no mutation (`execution_ticket.rs`,
  `authorized_executor.rs`).
* Destructive calls without approval are refused with "refusing
  destructive"; consented/ticketed paths go through `execute_approved`.
* Path handling is fail-closed: `safe_join` rejects control characters,
  leading tildes, and dot-only evasions (`...`, `....//`); capability glob
  `*` never crosses `/` (`**` does), so command scopes containing `/`
  require `**`.
* Ticket lifetimes are refused, never silently clamped — clamping *up*
  would have extended tickets past their grant.

## 5. Secrets

* Agents never receive master secrets. `secret_broker.rs` issues short-lived
  `SecretHandle`s; `SecretValue` zeroizes on drop.
* Canonical config (`bootstrap.rs`) never reads `std::env` itself, so the
  audit surface for "where do secrets enter" is one file.
* Precise boundary (16.10.2026): prompt text sent to cloud providers is
  NOT pre-screened by `secret_scan` in the Agent path — `secret_scan`,
  `DataClass`, and the `SecretContentToCloud` policy rule exist and are
  unit-tested, and `redact_secrets` covers logs/evidence/UI renders, but
  no production caller screens outbound prompts before the cloud send
  (STATUS.md INCOMPLETE item, same class as the context-trust gap).
  Do not claim prompt-level exfiltration screening until that wiring
  lands with compiler proof.
* Redaction applies to logs, evidence, and UI. Secret-leak tests exist;
  tenant separation (org/workspace/repo/execution/secrets/logs) is enforced.
* `.env` is gitignored. A committed `.env` is treated as a leak, not a
  mistake — rotate the key.

## 6. Untrusted content

External content — repository files, READMEs, issues, MCP output, web
pages, tool output — is **untrusted by default**. Instruction hierarchy:

```
System-Policy > Operator > Mission > Tool-Output
```

Mechanisms (honest integration state, 16.10.2026): the `content_trust`
label vocabulary (`TrustLevel`, source defaults, conservative merge)
and the `taint` engine (labels, sinks, sanitizers, policy check) are
IMPLEMENTED; live wiring is partial — `agent_wiring_v2` records user
messages in a `TrustGraph` (config-gated), but the context-merge path
does not yet consult the lattice (STATUS.md INCOMPLETE item, needs a
compiler-proven follow-up). What IS enforced today: commands in repo
files never auto-execute, all file access crosses `safe_join`, and
secret values never enter logs/evidence/UI (redaction before render).

Suites: `escape_suite`, `injection_suite`, MCP isolation,
browser isolation, network boundary. The proof sanitizer neutralizes
`<|...|>` special tokens; browser audit flags sensitive `--user-data-dir`
paths at both layers.

## 7. Kill switch

`kill_switch.rs`: `KillLevel` with `current_level()`, `is_engaged()`, and
`check() -> Result<(), KillSwitchEngaged>`. Every stage of the execution
chain consults it, and a failed `check()` is a refusal, not a warning.

**What engaging it would do:** it revokes capabilities immediately;
in-flight work is cancelled, not drained.

**What can engage it today: nothing in the shipped product.** Every
`engage`/`engage_soft`/`engage_hard` call site is inside a `#[cfg(test)]`
module, so the switch is a library API for an embedding host. The CLI
and the desktop expose no actuator — no command, no key binding, no
signal handler, no file, no environment variable. Read this section as
"the check is everywhere", not as "a user can pull the emergency
brake". The missing actuator is recorded as EB-007 in
`docs/verification/finding-eb007-kill-switch-no-actuator.md`, together
with the options and their trade-offs; it is a product decision (who
may stop all work), not a bug.

## 8. Provenance and audit

* Artifacts are signed and hash-chained (`report_hash`). Provenance
  entries carry run id, file path, before/after hashes, prompt hash,
  and policy hash in a tamper-evident chain; run attestations carry
  builder id/version, model id/provider, workspace/prompt/policy/
  invariants hashes, counters, and isolation claims. No record type
  carries a toolchain fingerprint or environment digest today —
  those remain open (no SLSA-Level claim beyond the recorded
  `slsa_level` enum value).
* The audit log is tamper-evident and secret-redacted, exportable for
  external review.
* Untrusted producers cannot self-certify: `effective_strength` downgrades
  their claims (`weak`), and the markdown renderer proves it.

## 9. Network

* Egress policy is enforced at the VM/firewall/proxy layer in strict mode.
  The in-process URL check (`network_policy.rs`) is defense-in-depth only —
  never the sole boundary.
* Explicitly tested: DNS rebinding, redirects, IPv4/IPv6, private ranges,
  cloud metadata endpoints, proxy bypass.

## 10. Dependencies

`deny.toml` enforces advisories, bans, licence allow-list, and source
allow-list. `cargo audit` and `cargo deny` run in CI. A dependency outside
the allow-list fails the build. The dedicated SBOM export exists
(`dependency_audit::export_sbom` + `milo sbom`, deterministic CycloneDX
1.5, real workspace artifact in `docs/verification/`) — audit judges,
SBOM inventories, and both share one discovery path so they cannot
disagree on package inventory.

## 11. Reporting a vulnerability

Email **engineering@milo.local** with:

1. Affected component and version (`milo --version`, commit hash).
2. Reproduction steps, ideally as a failing test.
3. Impact assessment (what can an attacker achieve?).
4. Whether the issue is already publicly known.

Do **not** open a public issue for a suspected vulnerability. Expect an
acknowledgement within 2 business days. There is no bug-bounty program;
that decision is recorded here so nobody assumes one exists.

## 12. What has NOT been done

* No independent/external security audit.
* No adversarial test against a real attacker.
* No fuzzing campaign beyond the in-tree harnesses.
* No production signing keys provisioned.
* Windows/macOS sandbox equivalence unproven (documented as weaker).
* A timed-out subprocess is killed as a **whole tree** on Windows: the
  child is put into a kill-on-close job object, so the timeout reaches
  every descendant instead of only the direct child. On Unix the tree is
  killed through the process group; that half has not been run on the
  machine these changes were measured on. (EB-005,
  `docs/verification/finding-eb005-process-tree-kill.md`.)
* The kill switch has no actuator in the shipped binaries: every
  `engage`/`engage_soft`/`engage_hard` call site is inside
  `#[cfg(test)]`, so engaging it is currently only reachable from tests.
  (EB-007, `docs/verification/finding-eb007-kill-switch-no-actuator.md`.)

Each of these is a release gate (§8 of the v4 roadmap). Until all are
green, security claims stay inside this repository.

---

## Web accounts & payments (added 16.12.2026)

Scope: `website/functions/` (Cloudflare Pages Functions + D1), the
standalone auth/checkout/account pages, and the Stripe/crypto payment
flows. The desktop core above is unchanged by this section.

### Design guarantees (implemented + unit-tested, 19/19 in `website/test/security.test.ts`)

- **Authentication:** passkeys/WebAuthn (resident keys, user verification
  required, clone/counter detection revokes the credential and all
  sessions), GitHub OAuth (Authorization Code + PKCE S256, single-use
  state, exact redirect URI, scope `read:user`), wallet sign-in via
  SIWE/EIP-4361 (server-issued single-use nonce, 5 min, bound to session
  cookie + IP hash, EIP-1271/EIP-6492 supported). No passwords exist.
  Google is removed for new users; legacy Google accounts get a
  one-time migration (flag-gated): one Google sign-in creates a
  `migrate`-scoped session that can only link a passkey/wallet, after
  which Google is permanently disabled for that account.
- **Sessions:** `__Host-` cookies, `HttpOnly`, `Secure`,
  `SameSite=Strict`. Access token 10 min, rotating single-use refresh
  tokens (30 days, 90-day absolute family cap) with reuse detection
  revoking the whole family. 30-min idle timeout, server-side
  revocation, device list, sign-out-everywhere. Double-submit CSRF
  (`x-csrf-token` vs hashed server copy). Strict Origin allowlist.
- **Link/unlink/recovery:** linking or removing a method requires
  step-up re-authentication with an already-linked method (passkey,
  wallet signature, or fresh GitHub OAuth) plus proof of the new
  method; at least two methods must remain. No email-based auto-merge.
  Recovery is delayed 48 h, notifies all linked methods, and can be
  cancelled; applying it yields a `migrate`-scoped session only.
- **Abuse controls:** per-IP/account/endpoint rate limits (D1 counters),
  Cloudflare Turnstile on public auth endpoints (fail-closed when
  unconfigured), uniform errors, constant-time comparisons, audit log
  without secrets or PII beyond user ids.
- **Card payments:** server-side Stripe Checkout only; amounts come
  from the server price table (`website/functions/lib/plans.ts`),
  never the client. Webhooks verify the raw-body signature, claim
  events idempotently before granting, re-check amount/currency/status,
  and only then grant entitlement. Disputes auto-suspend the plan.
- **Crypto payments:** USDC/USDT only on allowlisted contracts
  (Ethereum/Base/Arbitrum/Polygon). Payments are verified from transfer
  events via two independent RPCs, never from client claims. Each
  invoice gets a unique deposit address derived server-side from an
  xpub (no private keys on the server); funds are swept to a hardware
  multisig treasury (operational procedure, see runbook). Per-chain
  confirmation thresholds, reorg detection puts invoices on hold and
  suspends the entitlement, underpayments are held for top-up,
  overpayments credited, duplicates rejected by
  `chain + tx_hash + log_index`. EUR price locked 15 min; checkout
  pauses automatically if USDC/USDT depegs >1% from EUR. Screening is
  fail-closed (unknown/error = `blocked`, held for review).
- **Ledger:** one append-only double-entry ledger for card and crypto
  (identical 25% platform fee and 10% affiliate economics; integer
  minor units everywhere; affiliate payouts above the manual-approval
  threshold are held). Payment-wallet connection never requests token
  approvals; checkout shows a plain transfer (exact amount, token,
  network, recipient, QR) — spending approvals are not part of the flow.
- **Kill switches:** `CARD_PAUSED` / `CRYPTO_PAUSED` env flags stop the
  respective checkout path immediately (fail-closed).
- **Transport/browser:** strict CSP via `public/_headers` (no inline
  scripts/styles, no `unsafe-eval`, `frame-ancestors 'none'`), HSTS
  preload, COOP/CORP, `nosniff`, strict referrer and permissions
  policies. Exact-pinned dependencies with lockfile; CI runs typecheck,
  tests and `npm audit`.

### OPERATOR CHECKLIST — required before accepting real money

These are configuration/operational steps that cannot be verified from
code and must be completed in the provider dashboards:

1. Hardware-key/MFA protection on Cloudflare, GitHub, Stripe, domain
   registrar and DNS accounts; registrar lock + DNSSEC + CAA records.
2. GitHub: branch protection on `main`, signed commits, secret scanning
   + push protection, Dependabot enabled.
3. Secrets provisioned only as Pages secrets (names in
   `website/.env.example`): `JWT_SECRET`, `AUTH_HASH_PEPPER` (distinct,
   ≥32 random bytes), `TURNSTILE_SECRET_KEY`, `GITHUB_CLIENT_SECRET`,
   `STRIPE_SECRET_KEY` (restricted key), `STRIPE_WEBHOOK_SECRET`,
   `TREASURY_XPUB`, screening + email webhook credentials. Two-person
   rule for rotating secrets and for treasury payout addresses.
4. Turnstile site key/secret pair created; `TURNSTILE_SITE_KEY` set as
   a var so the login page renders the widget (auth fails closed
   without the secret).
5. Stripe: live products/prices matching the server table, webhook
   endpoint for Checkout completion + disputes, Radar rules, test/live
   key separation verified in a test-mode checkout first.
6. Crypto: treasury Safe multisig 3-of-5 hardware wallets + timelock
   deployed; sweep procedure tested with a small amount; screening
   provider (Chainalysis/TRM/Elliptic class) connected via
   `SCREENING_API_URL`/`SCREENING_API_KEY`; two-person approval for
   affiliate payouts above the manual threshold.
7. Monitoring/alerts on: webhook failures, `blocked`/`held_review`
   ledger entries, refresh-reuse events, depeg pauses, rate-limit
   spikes. Backups: D1 export schedule tested (restore drill).

### Incident runbook (short)

- **Suspected credential compromise:** revoke the method
  (`auth_methods.revoked_at`), revoke all user sessions
  (`sign_out_everywhere` audit path), force step-up before any relink.
- **Payment fraud wave:** set `CARD_PAUSED=true` and/or
  `CRYPTO_PAUSED=true` (separate switches), then review `ledger_entries`
  by `status` (`held_review`, `pending_hold`) before resuming.
- **Secret leak:** rotate the affected secret in the provider dashboard
  first, then deploy; invalidate sessions if `JWT_SECRET`/
  `AUTH_HASH_PEPPER` leaked (constant-time hashes rotate with them).
- **Treasury concern:** pause sweeps, move only via the multisig
  timelock; never export keys to a server.
- **Reorg/loss event:** affected invoices enter `reorged_hold` and
  entitlements suspend automatically; reconcile ledger vs chain/RPC
  before manual release.

### Not yet verified (honest residuals)

Live Stripe checkout/webhooks, live chain RPC agreement, real passkey
ceremonies on hardware authenticators, production Turnstile/GitHub OAuth
round-trips, and the screening provider have **not** been exercised
end-to-end in this environment. The logic is covered by unit tests
against a local D1-compatible harness with stubbed providers; a
test-mode staging run with real provider accounts is a release gate.
