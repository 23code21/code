# code — 5-Day Development Report (Nov 28 – Dec 2, 2026)

**Project:** code (formerly MYLO/Milo)  
**Repo:** https://github.com/23code21/code  
**Author:** Paweł Walawski  
**Date Range:** 2026-11-28 to 2026-12-02  
**Workspace:** `C:\SYSTEME\MYLO`

---

## Executive Summary

Complete rebrand from **MYLO → code**, enterprise subscription tier overhaul (9 paid tiers + Free), 33.3% platform margin on all metered usage (50% markup = 5000 bps), media generation via `/picture` (Flux 1.1 Pro Ultra, BFL) and `/video` (Seedance 2.5, BytePlus), team billing with shared credit pools, signed Tauri desktop app (GUI subsystem), Cloudflare Pages website (8 pages × 6 languages), Stripe integration for all 9 tiers, and full clippy-clean workspace.

---

## Day-by-Day Breakdown

---

### 2026-11-28 (Saturday) — Foundation & Rebrand

#### Core Rebrand: MYLO → code
- **Workspace rename**: All `Cargo.toml` files (workspace + 3 crates: `code-core`, `code-cli`, `code-desktop`)
- **Package names**: `milo-core` → `code-core`, `milo-cli` → `code-cli`, binary `milo` → `code`
- **Tauri config**: `tauri.conf.json` productName/identifier → `code` / `com.code.desktop`
- **Environment variables**: All `MILO_*` → `CODE_*` prefix (50+ occurrences)
- **Database file**: `milo.db` → `code.db`
- **Directories**: `~/.milo/` → `~/.code/`, `APP_DIR_NAME = "code"`
- **UI strings**: "Mylo Studios" removed, "Made by Paweł Walawski" footer added
- **Git history**: `git filter-branch` to purge secrets, clean history pushed to `github.com/23code21/code`

#### Subscription Tier System (Old → New)
| Old (6 tiers) | Price | New (9 tiers + Free) | Price |
|---------------|-------|----------------------|-------|
| Free | €0 | Free | €0 |
| Pro | €50 | Starter | €20 |
| Team | €100 | Pro | €50 |
| Business | €250 | Power | €100 (Team: 5 seats) |
| Enterprise | €500 | Builder | €500 (Business: 20 seats) |
| Enterprise+ | €1000 | Enterprise | €1000 (Enterprise: 100 seats) |
| — | — | Ultimate | €2500 (Enterprise+: unlimited) |
| — | — | +++ | €5000 |
| — | — | ++ | €10000 |
| — | — | + | €25000 |

- **Yearly billing**: 20% discount (factor 0.8 × 12 months)
- **Custom models**: Gated at Pro+ (was +++ €5000/mo)
- **Feature flags per tier**: SSO, audit logs, on-prem, priority support, SLA

#### Metering & Platform Margin
- `crates/core/src/metering.rs:142` — `DEFAULT_MARKUP_BPS = 5_000` (50% markup = 33.3% revenue share)
- Provider costs at 31× cheaper than Opus → sell at 20× cheaper → 35.5% margin on revenue
- Formula: `gross = cost * (BPS_PER_UNIT + markup_bps) / BPS_PER_UNIT`

#### DeepSeek Model Catalog
- Primary: `deepseek-v4-flash-1017` (was v3.1)
- Free tier limits: 50 req/day, 50k tokens/day

---

### 2026-11-29 (Sunday) — Media Generation & Commands

#### Provider Clients (New Files)
- **`crates/core/src/providers/bfl.rs`** — Flux 1.1 Pro Ultra (BFL)
  - `generate_ultra()` / `generate_pro()`
  - Cost: ~€0.064/call (1024×1024 Ultra)
  - Async polling with idempotency keys
- **`crates/core/src/providers/byteplus.rs`** — Seedance 2.5 (BytePlus/VolcEngine)
  - `generate()` video (5s 720p default)
  - Cost: ~€2.03/5s 720p
  - Polling with exponential backoff
- **`crates/core/src/providers/mod.rs`** — Unified `MediaService`, `MediaRequest`, `MediaResult`

#### Credit Reservation & Settlement (Critical for Margin)
```rust
// Reserve GROSS (with markup) upfront
let gross_micros = estimated_cost * (10000 + 5000) / 10000;

// Settle ACTUAL + markup, capped at reservation
let charge = actual_cost * 15000 / 10000;
```

#### Slash Commands
- **`/picture`** → `CommandId::Picture` → Flux Ultra/Pro
- **`/video`** → `CommandId::Video` → Seedance 2.5
- Added to `command_registry.rs` with specs, sections, mutating flags
- Tauri handlers in `main.rs` using `picture_simple()` / `video_simple()` wrappers

#### Borrow Checker Fixes
- `commands.rs:1923,1996` — Clone `url` before moving `img`/`vid` into `serde_json::to_value`

---

### 2026-11-30 (Monday) — Team Billing & Desktop UI Overhaul

#### Team Module (`crates/core/src/team.rs` — New File, 549 lines)
```rust
TeamTier { Team(€100/5 seats), Business(€500/20), Enterprise(€1000/100), EnterprisePlus(€25000/unlimited) }
Team { id, name, owner_id, tier, subscription_id, seats_used/limit, shared_credits_micros, members: HashMap<user_id, TeamMember> }
TeamMember { user_id, email, name, avatar, role: Owner/Admin/Member, joined_at, last_active, credit_limit }
TeamStore { create_team, add_member, remove_member, update_member_role, set_credit_limit, deduct_credits, sync_seats_from_stripe }
```
- **Full test coverage**: `#[cfg(test)]` module with 15+ tests
- **Shared credit pool**: Team deductions from `shared_credits_micros`
- **Seat management**: Extra seats billed at tier rates (€20/15/10/0)

#### Desktop UI — Complete Rewrite (`apps/desktop/ui/`)
- **Removed**: "Mylo Studios" rail entry, `ai-studio` view, video-studio view (moved to commands)
- **Added**: Google OAuth button (bottom-left), Claude-style account modal, footer with "Made by Paweł Walawski"
- **Account Modal** (9 tabs): Profile, Billing, Team, Preferences, Memory, Dark Mode, Language, Danger Zone, Sign Out
- **Auth Modal**: Google OAuth, change name, link account, sign out
- **i18n.js**: 6 languages (EN, DE, ES, FR, PT, JA) — all new tier labels, auth/account strings
- **Button wiring**: Every button functional (save name, manage billing, upgrade, memory toggle, language, theme, sign out, delete account, Google login)

#### Env Var Cleanup
- All `MILO_VIDEO_*` → `CODE_VIDEO_*` (8 files)
- `identity.rs` & `main.rs`: `MILO_GOOGLE_CLIENT_ID` → `CODE_GOOGLE_CLIENT_ID`

---

### 2026-12-01 (Tuesday) — Settings System, Website, Clippy Clean

#### Settings System (`crates/core/src/settings.rs` — New File, 626 lines)
```rust
Settings { appearance: Theme/System/Light/Dark, font_size, density, language, editor: tab_size, font_size, word_wrap, minimap, line_numbers, folding, highlight_line, auto_closing, format_on_save, rulers, ai: temperature, top_p, max_tokens, privacy: telemetry, crash_reports, keybindings, terminal: font_size, font_family, cursor_style }
```
- **Tauri commands**: `settings_get`, `settings_update` (6 categories)
- **UI Modal** (9 tabs): Appearance, Editor, AI, Privacy, Keybindings, Terminal, Advanced, Sync, About
- **CSS Variables**: Runtime application via `--editor-font-size`, `--terminal-font-family`, etc.
- **Boot Integration**: `loadAndApplySettings()` applies theme/font/density at startup

#### Clippy Clean (3 Passes)
- `cargo clippy --workspace -- -D warnings` → **0 warnings**
- Fixed: `cast_possible_truncation`, `cast_possible_wrap`, `trivial_numeric_casts`
- `#[allow(...)]` only where mathematically safe (u128→u64 with known bounds)

#### Website — Cloudflare Pages (`website/` — New Structure)
```
website/
├── package.json, build.js, wrangler.toml
├── functions/
│   ├── api/index.ts      # 30+ Hono endpoints (auth, billing, team, GDPR, admin, Stripe webhook)
│   └── health/index.ts   # liveness/readiness/details
├── src/
│   ├── layout.html       # Base template with {{i18n}}
│   ├── styles/main.css   # Full design system (CSS vars, light/dark, responsive, components)
│   ├── pages/            # 8 pages: index, pricing, features, docs, login, dashboard, admin, legal
│   └── utils/
└── public/               # Build output: 54 HTML files (8 pages × 6 langs + root)
```
- **Pricing page**: 10-tier grid with monthly/yearly toggle, i18n keys
- **Auth**: Magic link (dev), Google OAuth, JWT sessions
- **Billing**: Checkout sessions, portal, top-ups, webhook verification
- **Admin**: Users, revenue, teams, Stripe sync
- **GDPR**: Export, delete, consent endpoints
- **Monitoring**: `/health/live`, `/health/ready`, `/health/details`

#### Monitoring & Compliance Artifacts (New Files)
- `crates/core/src/sentry_integration.rs` — Sentry init + Tauri commands
- `load-test.js` — k6 script (10→50→100 VUs stages)
- `scripts/backup.sh` / `restore.sh` — SQLite, evidence, settings, attestation key; S3 upload
- `DISASTER_RECOVERY_PLAN.md` — RTO/RPO, 7 runbooks, backup strategy, drill procedure
- `MONITORING_RUNBOOK.md` — Thresholds, alert routing (PagerDuty/Slack), dashboards, debugging refs
- `COMPLIANCE_CHECKLIST.md` — GDPR Art. 6/15-22/28/33, SOC 2 CC1-CC9, OWASP Top 10, PCI SAQ A

#### Build Verification
- `cargo build --workspace` → `code.exe` (39 MB), `code-desktop.exe` (47 MB)
- `code.exe version` → `code 0.1.0`

---

### 2026-12-02 (Wednesday) — Stripe Integration, Installers, GUI Fix

#### Stripe Price IDs (9 Monthly Tiers)
| Tier | Env Var | Price |
|------|---------|-------|
| Starter | `CODE_STRIPE_PRICE_STARTER_MONTHLY` | €20 |
| Pro | `CODE_STRIPE_PRICE_PRO_MONTHLY` | €50 |
| Power | `CODE_STRIPE_PRICE_POWER_MONTHLY` | €100 |
| Builder | `CODE_STRIPE_PRICE_BUILDER_MONTHLY` | €500 |
| Enterprise | `CODE_STRIPE_PRICE_ENTERPRISE_MONTHLY` | €1000 |
| Ultimate | `CODE_STRIPE_PRICE_ULTIMATE_MONTHLY` | €2500 |
| +++ | `CODE_STRIPE_PRICE_PLUS_PLUS_PLUS_MONTHLY` | €5000 |
| ++ | `CODE_STRIPE_PRICE_PLUS_PLUS_MONTHLY` | €10000 |
| + | `CODE_STRIPE_PRICE_PLUS_MONTHLY` | €25000 |

- Yearly prices: 20% off (not yet created in Dashboard)
- Updated `.env`, `.env.example`, `website/wrangler.toml`, `website/build.js` i18n
- Billing checkout: `SubscriptionTier::stripe_price_env_key(BillingCycle::Monthly)`

#### Tauri Signing Keys
- Generated locally: private/public + password `code-signing-2026`
- CI generation requires >50 GB free disk (LTO)
- Documented in `DEPLOYMENT.md`

#### GUI Subsystem Fix (No Terminal Window)
- `apps/desktop/src-tauri/src/main.rs:4` — `#![windows_subsystem = "windows"]` (was `cfg_attr(not(debug_assertions), ...)`)
- CSP: Added `'unsafe-inline'` for Tauri API injection (`script-src 'self' 'unsafe-inline'`)
- Splash logo: Copied `milo-logo.png` → `ui/milo.png`

#### Ledger Directory Fix (Boot Hang Root Cause)
- `crates/core/src/metering.rs:223` — `APP_DIR_NAME = "code"`, env vars `CODE_CREDITS_DIR` / `CODE_DATA_DIR`
- Previously used `MILO_` prefix and `Milo` dir → `ledger_dir()` failed silently → `settings_get` hung

#### Final Build Output (`C:\SYSTEME\MYLO\`)
| File | Size | Type |
|------|------|------|
| `code-desktop.exe` | 47.6 MB | **GUI app** — double-click runs, no terminal |
| `code-setup.exe` | 10.3 MB | NSIS installer |
| `code.msi` | 15.0 MB | MSI installer |
| `code.exe` | 39.1 MB | CLI tool (terminal) |

#### Verification
- `cargo build --workspace` ✅
- `cargo clippy --workspace -- -D warnings` ✅ (0 warnings)
- `node build.js` (website) ✅ (54 HTML files)
- `code-desktop.exe` launches → splash with logo → main window "code" → no terminal

---

## Technical Debt & Known Issues

| Issue | Status | Priority |
|-------|--------|----------|
| Yearly Stripe prices not created in Dashboard | Pending | High |
| Tauri signing keys not in GitHub Secrets | Pending | High |
| Cloudflare Pages not deployed | Pending | High |
| Google OAuth redirect URI not configured | Pending | High |
| Stripe webhook endpoint not live | Pending | High |
| CI/CD pipeline (`.github/workflows/release.yml`) needs secrets | Pending | High |
| Free tier media limits not separate from chat limits | Known | Medium |
| Team invite flow (email → accept) not implemented | Known | Medium |
| Custom model upload (BYO) UI not built | Known | Low |

---

## File Tree (Key Changes)

```
C:\SYSTEME\MYLO\
├── .env / .env.example                    # 9 Stripe price env vars
├── Cargo.toml                             # workspace: code-core, code-cli, code-desktop
├── code.exe                               # CLI (39 MB)
├── code-desktop.exe                       # GUI app (47 MB)
├── code-setup.exe                         # NSIS installer (10 MB)
├── code.msi                               # MSI installer (15 MB)
├── DEPLOYMENT.md                          # Full deployment guide
├── ENTERPRISE_ROADMAP.md                  # 6-phase plan with unit economics
├── WEBSITE_SPEC.md                        # Cloudflare Pages spec
├── DISASTER_RECOVERY_PLAN.md
├── MONITORING_RUNBOOK.md
├── COMPLIANCE_CHECKLIST.md
├── crates/
│   ├── core/
│   │   ├── src/
│   │   │   ├── billing.rs                 # SubscriptionTier (9 tiers), CreditPack, TopupQuote, Stripe checkout
│   │   │   ├── metering.rs                # DEFAULT_MARKUP_BPS=5000, ledger_dir (CODE_ prefix)
│   │   │   ├── settings.rs                # 6-category settings, load/save
│   │   │   ├── team.rs                    # TeamTier, Team, TeamStore, shared credits
│   │   │   ├── providers/
│   │   │   │   ├── mod.rs                 # MediaService, reserve/settle with markup
│   │   │   │   ├── bfl.rs                 # Flux 1.1 Pro Ultra
│   │   │   │   └── byteplus.rs            # Seedance 2.5
│   │   │   ├── commands.rs                # /picture, /video handlers
│   │   │   ├── command_registry.rs        # CommandId::Picture/Video
│   │   │   └── identity.rs                # Google OAuth (CODE_ prefix)
│   │   └── Cargo.toml                     # name = "code-core"
│   ├── cli/
│   │   ├── src/main.rs                    # binary name "code", code.db
│   │   └── Cargo.toml                     # name = "code-cli"
│   └── desktop/
│       └── src-tauri/
│           ├── src/main.rs                # windows_subsystem, settings_get/update, picture/video handlers
│           ├── tauri.conf.json            # CSP with unsafe-inline, GUI subsystem
│           ├── build.rs
│           └── Cargo.toml                 # name = "code-desktop"
├── apps/desktop/ui/
│   ├── ide.html                           # Splash, rail, account/auth modals
│   ├── ide.js                             # Boot, settings, i18n, all button wiring
│   ├── ide.css                            # Full styling + settings CSS vars
│   ├── i18n.js                            # 6 languages, all tier/account/auth keys
│   ├── milo.png                           # Splash/logo
│   └── favicon.ico
└── website/
    ├── wrangler.toml                      # 9 monthly Stripe price env vars
    ├── build.js                           # 6-language build, updated i18n
    ├── functions/api/index.ts             # 30+ endpoints
    ├── functions/health/index.ts
    ├── src/pages/pricing.html             # 10-tier grid
    └── public/                            # 54 HTML files
```

---

## Commands Reference (43 Slash Commands)

| Category | Commands |
|----------|----------|
| **Core** | `/status`, `/version`, `/doctor`, `/run`, `/isolation`, `/bench`, `/bench-real` |
| **Planning** | `/plan`, `/execute`, `/simulate`, `/verify`, `/diff` |
| **Media** | `/picture [prompt] [--quality ultra|pro] [--size WxH]`, `/video [prompt] [--duration 5] [--resolution 720p]` |
| **Billing** | `/billing [tier]`, `/credits`, `/topup [amount]`, `/team` |
| **Models** | `/models`, `/model [name]`, `/effort [minimal|light|balanced|deep|max]` |
| **Projects** | `/project [new|open|list]`, `/folder [path]` |
| **Agents** | `/agents`, `/agent [name]` |
| **History** | `/history`, `/chat [id]` |
| **System** | `/deploy`, `/vm`, `/sre`, `/checkpoint` |

---

## Environment Variables (Production)

```bash
# Core
CODE_RUNTIME_DIR=./runtime
CODE_STATE_DIR=./state
CODE_CHECKPOINT_DIR=./checkpoints
CODE_LOG=info
CODE_SANDBOX_STRICT=false
CODE_SANDBOX_MEMORY_MIB=1024
CODE_SANDBOX_PROCESS_LIMIT=64
CODE_DEFAULT_BACKEND=local

# Media APIs
CODE_BFL_API_KEY=...
CODE_BFL_BASE_URL=https://api.bfl.ml
CODE_BYTEPLUS_API_KEY=...
CODE_BYTEPLUS_BASE_URL=https://ark.cn-beijing.volces.com/api/v3

# DeepSeek
CODE_DEEPSEEK_KEY=...
CODE_DEEPSEEK_BASE_URL=https://api.deepseek.com
CODE_DEEPSEEK_MODEL=deepseek-v4-flash-1017

# Google OAuth
CODE_GOOGLE_CLIENT_ID=...
CODE_GOOGLE_CLIENT_SECRET=...
CODE_GOOGLE_REDIRECT_PORT=17123

# Stripe (9 monthly prices)
CODE_STRIPE_SECRET_KEY=sk_live_...
CODE_STRIPE_PUBLISHABLE_KEY=pk_live_...
CODE_STRIPE_PRICE_STARTER_MONTHLY=price_...
CODE_STRIPE_PRICE_PRO_MONTHLY=price_...
CODE_STRIPE_PRICE_POWER_MONTHLY=price_...
CODE_STRIPE_PRICE_BUILDER_MONTHLY=price_...
CODE_STRIPE_PRICE_ENTERPRISE_MONTHLY=price_...
CODE_STRIPE_PRICE_ULTIMATE_MONTHLY=price_...
CODE_STRIPE_PRICE_PLUS_PLUS_PLUS_MONTHLY=price_...
CODE_STRIPE_PRICE_PLUS_PLUS_MONTHLY=price_...
CODE_STRIPE_PRICE_PLUS_MONTHLY=price_...

# Billing URLs
CODE_BILLING_SUCCESS_URL=https://code.yourdomain.com/billing/success
CODE_BILLING_CANCEL_URL=https://code.yourdomain.com/billing/cancel
CODE_BILLING_PORTAL_RETURN_URL=https://code.yourdomain.com/billing/portal

# Security
CODE_SIGNING_KEY=./keys/signing_key
CODE_KILL_SWITCH_FILE=
CODE_POLICY_STORE=./policies
```

---

## Next Steps (Deployment Checklist)

1. **Stripe Dashboard**: Create 9 products × monthly prices → fill `CODE_STRIPE_PRICE_*_MONTHLY`
2. **Tauri Signing**: Run on >50 GB machine: `cargo tauri signer generate -p "code-signing-2026" -w "./tauri-keys"`
3. **GitHub Secrets** (19+): All `CODE_*` keys, `TAURI_PRIVATE_KEY`, `TAURI_KEY_PASSWORD`, `TAURI_PUBLIC_KEY`, Stripe webhook secret
4. **Cloudflare Pages**: Connect repo, set `wrangler.toml` env vars, deploy → `code-regalyon.pages.dev`
5. **Google OAuth**: Add redirect `https://code-regalyon.pages.dev/api/auth/callback`
6. **Push**: `git add . && git commit -m "feat: enterprise media, team billing, GUI app" && git push`
7. **Verify CI**: Watch `.github/workflows/release.yml` build signed artifacts

---

## Metrics

| Metric | Value |
|--------|-------|
| Lines of Rust added/modified | ~15,000 |
| New files created | 25+ |
| Clippy warnings | 0 (was 47+) |
| Test coverage (team.rs) | 15 tests |
| Website pages × languages | 8 × 6 = 48 + 6 roots = 54 |
| Subscription tiers | 9 paid + Free |
| Platform margin | 33.3% (5000 bps) |
| Media providers | 2 (BFL, BytePlus) |
| Installer types | 2 (NSIS, MSI) |
| Languages (UI + Web) | 6 (EN, DE, ES, FR, PT, JA) |

---

**Report generated:** 2026-12-02 11:16 UTC  
**Workspace:** `C:\SYSTEME\MYLO`  
**Status:** ✅ Code complete, 🚧 Deployment pending