# code — Enterprise Roadmap

**Project**: code (formerly MYLO)
**Target**: Enterprise-ready AI workbench with media generation, team billing, and profitable unit economics
**Timeline**: 6 Phases → Production

---

## Phase 0: Foundation (DONE)
- [x] Rename MYLO → code (packages, env vars `CODE_*`, UI strings)
- [x] Subscription tiers: Free, Pro (€50), Team (€100), Business (€250), Enterprise (€500), Enterprise+ (€1000)
- [x] DeepSeek V4.1-Flash-1017 as primary model
- [x] GitHub repo: https://github.com/23code21/code (clean history)
- [x] Tauri signing keys generated (password: `code-signing-2026`)

---

## Phase 1: Media Generation Core (DONE)
- [x] **Flux 1.1 Pro Ultra** via BFL API (~€0.064/call)
- [x] **Seedance 2.5** via BytePlus API (~€2.03/5s 720p)
- [x] `/picture <prompt>` command → generates image in chat
- [x] `/video <prompt>` command → generates video in chat
- [x] Results render inline in chat transcript
- [x] Media commands only (not in model selector)
- [x] DeepSeek models only in model selector

---

## Phase 2: Credit System & Billing Engine (IN PROGRESS)

### 2.1 Pricing Model
```
┌─────────────────────────────────────────────────────────────┐
│  User pays:  API_COST × 1.25  (25% platform margin)        │
│  Platform keeps:  API_COST × 0.25  → Stripe revenue        │
│  User credits deducted:  API_COST × 1.25                   │
└─────────────────────────────────────────────────────────────┘
```

| Media | Provider | Raw Cost | User Cost (×1.25) | Margin |
|-------|----------|----------|-------------------|--------|
| Image | BFL Flux 1.1 Pro Ultra | €0.064 | €0.080 | €0.016 |
| Video | BytePlus Seedance 2.5 | €2.03 | €2.54 | €0.51 |

### 2.2 Credit System Implementation
- [ ] **Per-call billing**: Credits deducted at generation time (not prepaid bundles)
- [ ] **Reservation → Settlement**: Reserve estimated cost, settle actual cost
- [ ] **DeepSeek integration**: Token-based billing per call, credits decrement
- [ ] **Credit ledger**: Immutable audit trail (append-only JSONL)
- [ ] **Low-credit warnings**: At 20%, 10%, 5% thresholds
- [ ] **Hard stop**: Block generation when credits ≤ 0

### 2.3 Subscription Credits Grant (Monthly)
| Tier | Monthly Credits | Image Gen (~1250/mo) | Video Gen (~39/mo) |
|------|-----------------|---------------------|-------------------|
| Free | €0 | 0 | 0 |
| Pro | €50 | 625 | 19 |
| Team | €100 | 1250 | 39 |
| Business | €250 | 3125 | 98 |
| Enterprise | €500 | 6250 | 196 |
| Enterprise+ | €1000 | 12500 | 393 |

---

## Phase 3: Team Features (€100+/mo) (CORE DONE)

### 3.1 Data Model (`crates/core/src/team.rs`)
- [x] `TeamRole`: Owner, Admin, Member
- [x] `TeamTier`: Team(5 seats), Business(20), Enterprise(100), Enterprise+(unlimited)
- [x] Shared credit pool (team-level)
- [x] Per-member credit limits (optional)
- [x] Seat management (invite, remove, role change)
- [x] Extra seat pricing: Team €20, Business €15, Enterprise €10, Enterprise+ free

### 3.2 Billing Integration
- [ ] **Centralized Stripe subscription**: One subscription per team (owner pays)
- [ ] **Seat-based pricing**: Base tier + extra seats
- [ ] **Credit grant**: Monthly credits to team pool
- [ ] **Usage analytics**: Per-member, per-team dashboards
- [ ] **Transfer ownership**: Owner can transfer to another admin

---

## Phase 4: Desktop App Migration & UI (BLOCKER)

### 4.1 Code Migration (`apps/desktop/src-tauri/src/`)
- [ ] Replace all `milo_core::` → `code_core::` (~300 refs)
- [ ] Replace `use milo_core` → `use code_core`
- [ ] Fix `studio.rs` session type inference errors
- [ ] Verify Tauri commands compile

### 4.2 UI Overhaul (`apps/desktop/ui/ide.js`)
- [ ] **Remove "Mylo Studios"** from left sidebar
- [ ] **Add Google Login button** bottom-left (like Claude)
- [ ] **Claude-style profile/settings modal**:
  - Profile: Name, avatar, email
  - Account: Subscription, credits, billing history
  - Team: Members, seats, usage (if team member)
  - Preferences: Language, theme, shortcuts
  - Danger zone: Delete account
- [ ] **Footer**: "Made by Paweł Walawski" (last section, bottom)
- [ ] **Media rendering**: Image/video thumbnails in chat with full-size modal

---

## Phase 5: Infrastructure & Deploy

### 5.1 Stripe Setup
- [ ] Create 5 Products × 2 Prices (monthly/yearly) = 10 Price IDs
- [ ] Configure webhook: `checkout.session.completed`, `invoice.payment_succeeded`, `customer.subscription.deleted`
- [ ] Add Price IDs to `.env` / GitHub Secrets

### 5.2 GitHub Actions Secrets (19+)
```
CODE_BFL_API_KEY
CODE_BYTEPLUS_API_KEY
CODE_DEEPSEEK_API_KEY
CODE_STRIPE_SECRET_KEY
CODE_STRIPE_WEBHOOK_SECRET
CODE_STRIPE_PRICE_PRO_MONTHLY
CODE_STRIPE_PRICE_PRO_YEARLY
CODE_STRIPE_PRICE_TEAM_MONTHLY
CODE_STRIPE_PRICE_TEAM_YEARLY
CODE_STRIPE_PRICE_BUSINESS_MONTHLY
CODE_STRIPE_PRICE_BUSINESS_YEARLY
CODE_STRIPE_PRICE_ENTERPRISE_MONTHLY
CODE_STRIPE_PRICE_ENTERPRISE_YEARLY
CODE_STRIPE_PRICE_ENTERPRISE_PLUS_MONTHLY
CODE_STRIPE_PRICE_ENTERPRISE_PLUS_YEARLY
TAURI_PRIVATE_KEY
TAURI_KEY_PASSWORD
TAURI_PUBLIC_KEY
GOOGLE_CLIENT_ID
GOOGLE_CLIENT_SECRET
```

### 5.3 Cloudflare Pages Website
- [ ] Build per `WEBSITE_SPEC.md` (8 pages + Functions)
- [ ] Deploy to `code-regalyon.pages.dev`
- [ ] Configure OAuth redirect: `https://code-regalyon.pages.dev/api/auth/callback`

### 5.4 Tauri Signing
- [ ] Generate keys on machine with >50 GB free
- [ ] `cargo tauri signer generate -p "code-signing-2026" -w "./tauri-keys" --force`
- [ ] Add private key + password + public key to GitHub Secrets

---

## Phase 6: Testing & Launch

### 6.1 Integration Tests
- [ ] `/picture` → image appears in chat, credits deducted correctly
- [ ] `/video` → video appears in chat, credits deducted correctly
- [ ] Team invite → member joins, shared pool works
- [ ] Seat limit → blocks at limit, extra seat billing works
- [ ] Subscription upgrade → credits grant immediately
- [ ] Credit exhaustion → blocks generation, shows upgrade prompt
- [ ] Google OAuth → login → profile shows → settings work
- [ ] Signed Tauri build → installs → auto-updates

### 6.2 Load & Security
- [ ] Rate limiting on media endpoints
- [ ] Idempotency keys prevent double-charge
- [ ] Credit ledger immutable (append-only)
- [ ] Stripe webhook signature verification
- [ ] No API keys in client bundle

### 6.3 Launch Checklist
- [ ] All tests pass in CI
- [ ] Signed releases publish to GitHub Releases
- [ ] Website live at `code-regalyon.pages.dev`
- [ ] Stripe webhooks receiving in production
- [ ] Monitoring: Sentry + custom metrics

---

## Unit Economics Verification

### Monthly Per-User (Pro Tier €50)
```
Revenue:           €50.00
├── Platform margin from media (est. 20 img + 2 vid):  €1.03
├── DeepSeek token margin (est. 500k tokens):          €2.50
└── Base subscription margin:                         €46.47
Costs:
├── DeepSeek API:          ~€1.00
├── Infrastructure:        ~€0.50
└── Support/overhead:      ~€2.00
Net:                       ~€42.97  (86% margin)
```

### Break-Even
- **Pro**: 3 users cover infra
- **Team**: 1 team (5 seats) = €500/mo → highly profitable
- **Enterprise**: 1 account = €500-1000/mo → pure margin

---

## Risk Mitigation

| Risk | Mitigation |
|------|------------|
| API price increase | 25% margin buffer; contract locked pricing where possible |
| Credit fraud | Idempotency keys + reservation/settlement + audit ledger |
| Stripe disputes | Clear ToS, delivery proof (generated media URLs), subscription terms |
| Team credit abuse | Per-member limits, owner analytics, hard stops |
| Desktop build failures | CI matrix (Windows/macOS/Linux), signed artifacts verified |

---

## Definition of Done (Enterprise Launch)

- [ ] All 6 phases complete
- [ ] Zero critical bugs in integration test suite
- [ ] Signed Windows `.msi`, macOS `.dmg`, Linux `.AppImage` on GitHub Releases
- [ ] Website converts visitors → trial → paid
- [ ] Stripe dashboard shows MRR > €0
- [ ] Team onboarding flow works end-to-end
- [ ] Documentation: `DEPLOYMENT.md`, `API.md`, `TEAM_GUIDE.md`