# code Website Specification — Cloudflare Pages Deployment

**Domain:** `code-regalyon.pages.dev` (custom domain: `code-regalyon.com` later)
**Target:** Marketing + Auth + Billing portal (like claude.ai / anthropic.com)
**Stack:** Static HTML/CSS/JS + Cloudflare Pages Functions (Workers) for server-side logic
**Backend:** Existing Rust Tauri app (`code-core`, `code-desktop`) — website calls same APIs

---

## 1. PROJECT STRUCTURE

```
website/
├── public/                    # Static assets (served as-is)
│   ├── index.html             # Landing page (marketing)
│   ├── pricing.html           # Pricing / subscription tiers
│   ├── docs.html              # Documentation
│   ├── blog.html              # Blog / changelog
│   ├── login.html             # Sign in / register
│   ├── callback.html          # OAuth callback handler
│   ├── dashboard.html         # User dashboard (auth required)
│   ├── billing.html           # Billing portal (auth required)
│   ├── settings.html          # Account settings (auth required)
│   ├── 404.html               # Not found
│   ├── _headers               # Cloudflare headers config
│   ├── _redirects             # SPA redirects
│   ├── assets/
│   │   ├── css/
│   │   │   ├── main.css       # Design system + global styles
│   │   │   ├── landing.css    # Landing page styles
│   │   │   ├── pricing.css    # Pricing page styles
│   │   │   ├── dashboard.css  # Dashboard styles
│   │   │   ├── auth.css       # Login/callback styles
│   │   │   └── components.css # Reusable components
│   │   ├── js/
│   │   │   ├── main.js        # App bootstrap, router, auth state
│   │   │   ├── api.js         # Backend API client
│   │   │   ├── auth.js        # Google OAuth + session management
│   │   │   ├── billing.js     # Stripe checkout + portal
│   │   │   ├── i18n.js        # Translations (reuse from desktop)
│   │   │   ├── components.js  # Reusable UI components
│   │   │   └── utils.js       # Helpers (format, validate, etc.)
│   │   ├── fonts/
│   │   │   └── inter-var.woff2
│   │   ├── images/
│   │   │   ├── logo.svg
│   │   │   ├── hero-illustration.svg
│   │   │   ├── feature-*.svg
│   │   │   └── social/
│   │   └── favicon/
│   │       ├── favicon.ico
│   │       ├── favicon-16x16.png
│   │       ├── favicon-32x32.png
│   │       ├── apple-touch-icon.png
│   │       └── manifest.json
├── functions/                 # Cloudflare Pages Functions (Workers)
│   ├── api/
│   │   ├── auth/
│   │   │   ├── google.ts      # OAuth initiate + callback
│   │   │   ├── session.ts     # Get/refresh session
│   │   │   └── logout.ts      # Destroy session
│   │   ├── billing/
│   │   │   ├── checkout.ts    # Create Stripe checkout session
│   │   │   ├── portal.ts      # Create Stripe billing portal session
│   │   │   ├── webhook.ts     # Stripe webhook handler
│   │   │   └── status.ts      # Get billing status
│   │   ├── user/
│   │   │   ├── profile.ts     # Get/update profile
│   │   │   └── usage.ts       # Get usage stats
│   │   └── health.ts          # Health check
│   ├── _middleware.ts         # Auth guard, CORS, security headers
│   └── [[path]].ts            # SPA fallback (serve index.html)
├── wrangler.toml              # Cloudflare Pages config
├── package.json               # Dev dependencies (tailwind, etc.)
├── tailwind.config.js         # Tailwind config (optional)
├── tsconfig.json              # TypeScript config for functions
└── README.md                  # This file
```

---

## 2. CLOUDFLARE PAGES CONFIGURATION

### `wrangler.toml`

```toml
name = "code-website"
compatibility_date = "2026-11-30"
pages_build_output_dir = "public"

[env.production]
vars = { ENVIRONMENT = "production" }

[[env.production.kv_namespaces]]
binding = "SESSIONS"
id = "your-kv-namespace-id"  # Create in Cloudflare dashboard

[env.preview]
vars = { ENVIRONMENT = "preview" }

[[env.preview.kv_namespaces]]
binding = "SESSIONS"
id = "your-preview-kv-namespace-id"
```

### Required Cloudflare Resources

1. **KV Namespace** — `SESSIONS` (for auth sessions)
2. **Environment Variables** (Pages → Settings → Environment variables):

| Variable | Value | Description |
|----------|-------|-------------|
| `CODE_GOOGLE_CLIENT_ID` | `xxx.apps.googleusercontent.com` | From Google Cloud Console |
| `CODE_GOOGLE_CLIENT_SECRET` | `xxx` | From Google Cloud Console |
| `CODE_GOOGLE_REDIRECT_URI` | `https://code-regalyon.pages.dev/callback` | Production callback |
| `CODE_STRIPE_SECRET_KEY` | `sk_live_xxx` / `sk_test_xxx` | Stripe secret key |
| `CODE_STRIPE_PUBLISHABLE_KEY` | `pk_live_xxx` / `pk_test_xxx` | Stripe publishable key |
| `CODE_STRIPE_WEBHOOK_SECRET` | `whsec_xxx` | Stripe webhook secret |
| `CODE_STRIPE_PRICE_PLUSPLUSPLUS_MONTHLY` | `price_xxx` | +++ monthly |
| `CODE_STRIPE_PRICE_PLUSPLUSPLUS_YEARLY` | `price_xxx` | +++ yearly |
| `CODE_STRIPE_PRICE_PLUSPLUS_MONTHLY` | `price_xxx` | ++ monthly |
| `CODE_STRIPE_PRICE_PLUSPLUS_YEARLY` | `price_xxx` | ++ yearly |
| `CODE_STRIPE_PRICE_PLUS_MONTHLY` | `price_xxx` | + monthly |
| `CODE_STRIPE_PRICE_PLUS_YEARLY` | `price_xxx` | + yearly |
| `CODE_BILLING_SUCCESS_URL` | `https://code-regalyon.pages.dev/billing/success` | After checkout |
| `CODE_BILLING_CANCEL_URL` | `https://code-regalyon.pages.dev/pricing` | Cancel checkout |
| `CODE_BILLING_PORTAL_RETURN_URL` | `https://code-regalyon.pages.dev/dashboard` | After portal |
| `SESSION_SECRET` | `random-64-char-string` | For session signing |
| `API_BASE_URL` | `https://api.code-regalyon.com` | Your Rust backend API |

---

## 3. DESIGN SYSTEM (Claude-like)

### Colors (CSS Custom Properties)

```css
:root {
  /* Brand */
  --color-brand: #0066ff;
  --color-brand-hover: #0052cc;
  --color-brand-light: #e6f0ff;
  --color-brand-dark: #0044aa;

  /* Neutral */
  --color-bg: #ffffff;
  --color-bg-secondary: #f7f8fa;
  --color-bg-tertiary: #edf0f5;
  --color-text: #1a1d21;
  --color-text-secondary: #5c6370;
  --color-text-muted: #9aa4b2;
  --color-border: #e1e4eb;
  --color-border-strong: #d0d5dd;

  /* Semantic */
  --color-success: #027a48;
  --color-success-bg: #ecfdf3;
  --color-warning: #b54708;
  --color-warning-bg: #fff4ed;
  --color-error: #b42318;
  --color-error-bg: #fef3f2;

  /* Tier colors */
  --tier-free: #6b7280;
  --tier-plus: #f59e0b;       /* amber */
  --tier-plusplus: #ec4899;    /* pink */
  --tier-plusplusplus: #8b5cf6; /* violet */

  /* Spacing */
  --space-1: 4px;
  --space-2: 8px;
  --space-3: 12px;
  --space-4: 16px;
  --space-5: 24px;
  --space-6: 32px;
  --space-8: 48px;
  --space-10: 64px;
  --space-12: 96px;

  /* Typography */
  --font-sans: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
  --font-mono: 'JetBrains Mono', 'Fira Code', monospace;
  --text-xs: 0.75rem;    /* 12px */
  --text-sm: 0.875rem;   /* 14px */
  --text-base: 1rem;     /* 16px */
  --text-lg: 1.125rem;   /* 18px */
  --text-xl: 1.25rem;    /* 20px */
  --text-2xl: 1.5rem;    /* 24px */
  --text-3xl: 2rem;      /* 32px */
  --text-4xl: 2.5rem;    /* 40px */
  --text-5xl: 3.5rem;    /* 56px */

  /* Radius */
  --radius-sm: 4px;
  --radius-md: 8px;
  --radius-lg: 12px;
  --radius-xl: 16px;
  --radius-full: 9999px;

  /* Shadows */
  --shadow-sm: 0 1px 2px rgba(16, 24, 40, 0.05);
  --shadow-md: 0 4px 6px -1px rgba(16, 24, 40, 0.1), 0 2px 4px -1px rgba(16, 24, 40, 0.06);
  --shadow-lg: 0 10px 15px -3px rgba(16, 24, 40, 0.1), 0 4px 6px -2px rgba(16, 24, 40, 0.05);
  --shadow-xl: 0 20px 25px -5px rgba(16, 24, 40, 0.1), 0 10px 10px -5px rgba(16, 24, 40, 0.04);

  /* Transitions */
  --transition-fast: 150ms ease;
  --transition-base: 200ms ease;
  --transition-slow: 300ms ease;

  /* Z-index */
  --z-dropdown: 100;
  --z-sticky: 200;
  --z-modal: 300;
  --z-popover: 400;
  --z-toast: 500;
}
```

### Dark Mode

```css
@media (prefers-color-scheme: dark) {
  :root {
    --color-bg: #0f1115;
    --color-bg-secondary: #171a1f;
    --color-bg-tertiary: #1f2329;
    --color-text: #f2f4f7;
    --color-text-secondary: #98a2b3;
    --color-text-muted: #6b7280;
    --color-border: #2d333b;
    --color-border-strong: #3d4451;
    --color-brand-light: #1e3a5f;
    --shadow-sm: 0 1px 2px rgba(0, 0, 0, 0.3);
    --shadow-md: 0 4px 6px -1px rgba(0, 0, 0, 0.4), 0 2px 4px -1px rgba(0, 0, 0, 0.3);
    --shadow-lg: 0 10px 15px -3px rgba(0, 0, 0, 0.4), 0 4px 6px -2px rgba(0, 0, 0, 0.3);
    --tier-free: #9ca3af;
    --tier-plus: #fbbf24;
    --tier-plusplus: #f472b6;
    --tier-plusplusplus: #a78bfa;
  }
}
```

---

## 4. CORE PAGES — DETAILED SPEC

### 4.1 `index.html` — Landing Page

**URL:** `/` (also `/index.html`)

**Sections:**
1. **Hero** — Headline "What should code build?", subtext, CTA buttons (Download, Sign in), trust indicators
2. **Features** — 4-5 cards: Local-first, Model choice, Studios, Agents, Security
3. **Model Showcase** — DeepSeek V4.1-Flash-1017, Free tier, Local models
4. **Pricing Preview** — 3 tiers (+++, ++, +) with "View pricing" link
5. **Social Proof** — GitHub stars, Discord, testimonials
6. **Footer** — Links, legal, social

**Key Elements:**
```html
<!-- Hero CTA -->
<a href="/pricing" class="btn btn-primary btn-lg" data-i18n="hero.get_started">Get started free</a>
<a href="https://github.com/23code21/code/releases" class="btn btn-secondary btn-lg">Download for Desktop</a>

<!-- Model badges -->
<span class="badge badge-free" data-i18n="model.free">Free</span>
<span class="badge badge-cloud" data-i18n="model.cloud">Cloud</span>
<span class="badge badge-subscriber" data-i18n="model.subscriber">Subscriber</span>
```

**Data Attributes for JS:**
- `data-tier="free|plus|plusplus|plusplusplus"` on pricing cards
- `data-model="deepseek-v4-flash-1017|llama3.2|..."` on model cards

---

### 4.2 `pricing.html` — Pricing Page

**URL:** `/pricing`

**Structure:**
1. **Header** — "Simple, honest pricing"
2. **Tier Toggle** — Monthly / Yearly (20% off)
3. **Three Tier Cards** (side by side on desktop, stacked mobile):

| Tier | Monthly | Yearly | Credits/mo | DeepSeek Value | Custom Models | Priority Support |
|------|---------|--------|------------|----------------|---------------|------------------|
| Free | €0 | €0 | 0 | — | ❌ | ❌ |
| + | €25,000 | €240,000 | 250,000 cr | 187,500 cr | ✅ | ✅ |
| ++ | €10,000 | €96,000 | 100,000 cr | 75,000 cr | ✅ | ✅ |
| +++ | €5,000 | €48,000 | 50,000 cr | 37,500 cr | ✅ | ✅ |

**Each Card Contains:**
- Tier badge (color-coded)
- Price (large, with `/mo` or `/yr`)
- Credits granted
- Feature list (checkmarks)
- CTA button: "Start free trial" (Free) / "Subscribe" (paid)
- `data-tier`, `data-cycle` attributes

4. **Credit Packs Section** — One-time top-ups (€5, €10, €25, €50, €100)
5. **FAQ Accordion** — 6-8 common questions
6. **CTA Banner** — "Ready to build?" → Sign in

**JS Behavior:**
- Toggle updates all prices via `SubscriptionTier.effective_price_cents(cycle)`
- "Subscribe" → `POST /api/billing/checkout` with `tier` + `cycle`
- Success → redirect to `CODE_BILLING_SUCCESS_URL`

---

### 4.3 `login.html` — Authentication

**URL:** `/login`

**Modes:**
- `?mode=login` (default)
- `?mode=register`
- `?redirect=/dashboard` (post-auth redirect)

**Form Fields:**
- Email (required)
- Password (required, min 8 chars)
- Name (register only)
- [ ] Remember me
- Forgot password link
- Divider: "or continue with"
- Google button (primary OAuth)
- GitHub button (future)
- Terms/Privacy links

**Google OAuth Flow:**
1. User clicks "Continue with Google"
2. JS calls `GET /api/auth/google?redirect=/dashboard`
3. Worker redirects to Google OAuth consent
4. Google redirects to `/callback?code=xxx&state=xxx`
5. `callback.html` exchanges code → tokens, creates session
6. Redirect to `redirect` param or `/dashboard`

**Session Storage:**
- HttpOnly Secure cookie: `code_session` (JWT signed with `SESSION_SECRET`)
- KV backup: `session:{sessionId}` → `{userId, email, tier, expiresAt}`

---

### 4.4 `callback.html` — OAuth Callback

**URL:** `/callback`

**Minimal HTML — just loading spinner:**
```html
<!doctype html>
<html><head><meta charset="utf-8"><title>Signing in…</title>
<style>body{display:flex;align-items:center;justify-content:center;height:100vh;font-family:var(--font-sans)}.spinner{width:32px;height:32px;border:3px solid var(--color-border);border-top-color:var(--color-brand);border-radius:50%;animation:spin 1s linear infinite}@keyframes spin{to{transform:rotate(360deg)}}</style>
</head><body><div class="spinner" aria-label="Signing in"></div>
<script src="/assets/js/auth.js"></script>
<script>handleCallback()</script></body></html>
```

**`auth.js::handleCallback()`:**
1. Read `code`, `state`, `error` from URLSearchParams
2. If error → show error, link to `/login`
3. POST `/api/auth/google/callback` with `{code, state}`
4. On success → set cookie, redirect to `state.redirect` or `/dashboard`

---

### 4.5 `dashboard.html` — User Dashboard

**URL:** `/dashboard` (auth required)

**Layout:** Sidebar + Main content

**Sidebar:**
- Logo + "code"
- Navigation: Overview, Chats, Studios, Projects, Agents, Settings
- User avatar + name + tier badge
- Sign out

**Main Content (tabs):**
1. **Overview** — Credits balance, subscription status, usage chart, quick actions
2. **Chats** — List recent chats, "New chat" button
3. **Studios** — Video generations, credits used
4. **Projects** — Linked folders, GitHub repos
5. **Agents** — Custom agents, usage
6. **Settings** → links to `settings.html`

**Data Loaded via API:**
- `GET /api/user/profile` → `{name, email, avatar, tier, credits, subscription}`
- `GET /api/user/usage` → `{daily, monthly, byModel}`

---

### 4.6 `billing.html` — Billing Portal

**URL:** `/billing` (auth required)

**Sections:**
1. **Current Plan** — Tier badge, billing cycle, next renewal, credits balance
2. **Subscription Management**
   - Upgrade/downgrade buttons (call `/api/billing/checkout`)
   - "Manage in Stripe" → `/api/billing/portal` → redirect to Stripe portal
   - Cancel subscription (confirm modal)
3. **Credit Packs** — Grid of 5 packs, "Buy" → checkout
4. **Custom Top-up** — Input €5–€10,000, live quote, "Buy"
5. **Purchase History** — Table: Date, Description, Credits, Amount, Status
6. **Invoices** — Link to Stripe portal for PDF invoices

**JS:**
- `billing.js` handles all checkout/portal flows
- Poll `/api/billing/status` after checkout for updates

---

### 4.7 `settings.html` — Account Settings

**URL:** `/settings` (auth required)

**Tabs:**
1. **Profile** — Name, avatar upload, language (6 langs from i18n.js)
2. **Security** — Change password, 2FA (future), linked accounts (Google, GitHub)
3. **Preferences** — Theme (light/dark/system), default model, working strength
4. **Notifications** — Email preferences
5. **Danger Zone** — Delete account

---

### 4.8 `docs.html` / `blog.html` — Content Pages

**Static markdown → HTML at build time** (or use Cloudflare Pages' built-in markdown rendering)

**Structure:** Sidebar navigation + content area

---

## 5. API CLIENT (`assets/js/api.js`)

```javascript
// Base configuration
const API_BASE = '/api';  // Cloudflare Functions

class ApiClient {
  constructor() {
    this.base = API_BASE;
    this.csrfToken = null;
  }

  async request(path, options = {}) {
    const headers = {
      'Content-Type': 'application/json',
      ...options.headers
    };

    // Add auth cookie automatically (HttpOnly)
    // CSRF for mutating requests
    if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(options.method?.toUpperCase())) {
      headers['X-CSRF-Token'] = await this.getCsrfToken();
    }

    const res = await fetch(`${this.base}${path}`, {
      ...options,
      headers,
      credentials: 'include'  // Critical for HttpOnly cookies
    });

    if (res.status === 401) {
      // Session expired, try refresh
      const refreshed = await this.refreshSession();
      if (refreshed) return this.request(path, options);
      window.location.href = `/login?redirect=${encodeURIComponent(window.location.pathname)}`;
      return;
    }

    if (!res.ok) {
      const error = await res.json().catch(() => ({ message: res.statusText }));
      throw new ApiError(res.status, error.message || 'Request failed');
    }

    return res.json();
  }

  // Auth
  async getSession() { return this.request('/auth/session'); }
  async refreshSession() { return this.request('/auth/refresh', { method: 'POST' }); }
  async logout() { return this.request('/auth/logout', { method: 'POST' }); }

  // Billing
  async getBillingStatus() { return this.request('/billing/status'); }
  async createCheckout(tier, cycle) { return this.request('/billing/checkout', { method: 'POST', body: JSON.stringify({ tier, cycle }) }); }
  async createPortalSession() { return this.request('/billing/portal', { method: 'POST' }); }
  async getPurchaseHistory(limit = 50) { return this.request(`/billing/history?limit=${limit}`); }

  // User
  async getProfile() { return this.request('/user/profile'); }
  async updateProfile(data) { return this.request('/user/profile', { method: 'PATCH', body: JSON.stringify(data) }); }
  async getUsage() { return this.request('/user/usage'); }
}

window.api = new ApiClient();
```

---

## 6. AUTHENTICATION (`assets/js/auth.js`)

```javascript
// Session management
const AUTH_COOKIE = 'code_session';

async function getSession() {
  try {
    const res = await fetch('/api/auth/session', { credentials: 'include' });
    if (!res.ok) return null;
    return await res.json();  // { user: {...}, tier: '+++', credits: 50000000, ... }
  } catch { return null; }
}

function setAuthState(session) {
  window.currentSession = session;
  document.body.dataset.auth = session ? 'true' : 'false';
  document.body.dataset.tier = session?.tier || 'free';
  
  // Update UI elements
  document.querySelectorAll('[data-auth-required]').forEach(el => {
    el.style.display = session ? '' : 'none';
  });
  document.querySelectorAll('[data-auth-hidden]').forEach(el => {
    el.style.display = session ? 'none' : '';
  });
  
  // Update tier badges
  document.querySelectorAll('[data-tier-badge]').forEach(el => {
    el.textContent = session?.tier || 'Free';
    el.className = `badge badge-${(session?.tier || 'free').toLowerCase()}`;
  });
  
  // Update credits display
  document.querySelectorAll('[data-credits]').forEach(el => {
    el.textContent = formatCredits(session?.credits || 0);
  });
}

// Initialize on page load
document.addEventListener('DOMContentLoaded', async () => {
  const session = await getSession();
  setAuthState(session);
  
  // Listen for storage events (multi-tab sync)
  window.addEventListener('storage', (e) => {
    if (e.key === 'code_auth_update') {
      getSession().then(setAuthState);
    }
  });
});

// Google OAuth initiate
function startGoogleOAuth(redirect = '/dashboard') {
  window.location.href = `/api/auth/google?redirect=${encodeURIComponent(redirect)}`;
}

// Callback handler (used by callback.html)
async function handleCallback() {
  const params = new URLSearchParams(window.location.search);
  const code = params.get('code');
  const state = params.get('state');
  const error = params.get('error');
  
  if (error) {
    showError(error);
    return;
  }
  
  try {
    const res = await fetch('/api/auth/google/callback', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      credentials: 'include',
      body: JSON.stringify({ code, state })
    });
    
    if (res.ok) {
      const redirect = new URLSearchParams(state || '').get('redirect') || '/dashboard';
      window.location.href = redirect;
    } else {
      showError('Authentication failed');
    }
  } catch {
    showError('Network error');
  }
}

function showError(message) {
  document.body.innerHTML = `
    <div style="display:flex;align-items:center;justify-content:center;height:100vh;flex-direction:column;gap:16px">
      <h1>Sign in failed</h1>
      <p>${message}</p>
      <a href="/login" class="btn btn-primary">Try again</a>
    </div>
  `;
}

function formatCredits(micros) {
  const credits = micros / 100000;
  return `${credits.toLocaleString()} cr`;
}

window.auth = { getSession, setAuthState, startGoogleOAuth, handleCallback, formatCredits };
```

---

## 7. BILLING (`assets/js/billing.js`)

```javascript
async function startCheckout(tier, cycle = 'monthly') {
  try {
    const res = await api.createCheckout(tier, cycle);
    if (res.url) {
      window.location.href = res.url;  // Redirect to Stripe Checkout
    }
  } catch (e) {
    showToast('Failed to start checkout: ' + e.message, 'error');
  }
}

async function openBillingPortal() {
  try {
    const res = await api.createPortalSession();
    if (res.url) {
      window.location.href = res.url;
    }
  } catch (e) {
    showToast('Failed to open billing portal: ' + e.message, 'error');
  }
}

async function pollBillingStatus(afterCheckout = false) {
  if (afterCheckout) {
    // Show loading state
    showToast('Verifying payment…', 'info');
  }
  
  for (let i = 0; i < 10; i++) {
    await new Promise(r => setTimeout(r, 2000));
    try {
      const status = await api.getBillingStatus();
      auth.setAuthState({ ...window.currentSession, ...status });
      if (afterCheckout) {
        showToast('Subscription active!', 'success');
        setTimeout(() => window.location.reload(), 1500);
      }
      return status;
    } catch { /* keep polling */ }
  }
  
  if (afterCheckout) showToast('Payment verification timed out. Refresh to check.', 'warning');
}

// Usage on billing.html
document.addEventListener('DOMContentLoaded', () => {
  document.querySelectorAll('[data-checkout-tier]').forEach(btn => {
    btn.addEventListener('click', () => {
      const tier = btn.dataset.checkoutTier;
      const cycle = document.querySelector('[name="billing-cycle"]:checked')?.value || 'monthly';
      startCheckout(tier, cycle);
    });
  });
  
  document.querySelector('[data-open-portal]')?.addEventListener('click', openBillingPortal);
  
  // Poll after checkout return
  if (new URLSearchParams(window.location.search).get('checkout') === 'success') {
    pollBillingStatus(true);
  }
});
```

---

## 8. CLOUDFLARE FUNCTIONS — BACKEND LOGIC

### 8.1 `functions/_middleware.ts` — Auth Guard

```typescript
import { Hono } from 'hono';
import { jwtVerify, SignJWT } from 'jose';
import { getIronSession } from 'iron-session';

interface Env {
  SESSIONS: KVNamespace;
  SESSION_SECRET: string;
  CODE_GOOGLE_CLIENT_ID: string;
  CODE_GOOGLE_CLIENT_SECRET: string;
  CODE_GOOGLE_REDIRECT_URI: string;
  CODE_STRIPE_SECRET_KEY: string;
  CODE_STRIPE_WEBHOOK_SECRET: string;
  // ... all other env vars
}

interface SessionData {
  userId: string;
  email: string;
  name: string;
  avatar?: string;
  tier: 'free' | '+' | '++' | '+++';
  credits: number;
  stripeCustomerId?: string;
  stripeSubscriptionId?: string;
  subscriptionStatus?: string;
  subscriptionPeriodEnd?: number;
  createdAt: number;
  expiresAt: number;
}

const app = new Hono<{ Bindings: Env }>();

// JWT secret key
async function getSecretKey(env: Env) {
  const encoder = new TextEncoder();
  return await crypto.subtle.importKey(
    'raw',
    encoder.encode(env.SESSION_SECRET),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign', 'verify']
  );
}

// Create session token
async function createSessionToken(data: SessionData, env: Env) {
  const key = await getSecretKey(env);
  return new SignJWT({ ...data })
    .setProtectedHeader({ alg: 'HS256' })
    .setIssuedAt()
    .setExpirationTime('30d')
    .sign(key);
}

// Verify session token
async function verifySessionToken(token: string, env: Env) {
  const key = await getSecretKey(env);
  try {
    const { payload } = await jwtVerify(token, key);
    return payload as unknown as SessionData;
  } catch {
    return null;
  }
}

// Cookie options
const COOKIE_OPTIONS = {
  httpOnly: true,
  secure: true,
  sameSite: 'lax' as const,
  path: '/',
  maxAge: 60 * 60 * 24 * 30  // 30 days
};

// Auth middleware
async function authMiddleware(c: any, next: any) {
  const cookie = c.req.header('Cookie') || '';
  const match = cookie.match(/code_session=([^;]+)/);
  const token = match?.[1];
  
  if (token) {
    const session = await verifySessionToken(token, c.env);
    if (session && session.expiresAt > Date.now()) {
      c.set('session', session);
      // Extend expiry on activity
      if (session.expiresAt - Date.now() < 7 * 24 * 60 * 60 * 1000) {
        const newToken = await createSessionToken({ ...session, expiresAt: Date.now() + 30 * 24 * 60 * 60 * 1000 }, c.env);
        c.header('Set-Cookie', `code_session=${newToken}; ${Object.entries(COOKIE_OPTIONS).map(([k,v])=>k+'='+v).join('; ')}`);
      }
    }
  }
  
  return next();
}

// Require auth
async function requireAuth(c: any, next: any) {
  const session = c.get('session');
  if (!session) {
    return c.json({ error: 'Authentication required' }, 401);
  }
  return next();
}

app.use('*', authMiddleware);

// CORS for API routes
app.use('/api/*', async (c, next) => {
  c.header('Access-Control-Allow-Origin', 'https://code-regalyon.pages.dev');
  c.header('Access-Control-Allow-Credentials', 'true');
  c.header('Access-Control-Allow-Methods', 'GET,POST,PATCH,DELETE,OPTIONS');
  c.header('Access-Control-Allow-Headers', 'Content-Type, X-CSRF-Token');
  if (c.req.method === 'OPTIONS') return c.newResponse(null, 204);
  return next();
});

export default app;
```

---

### 8.2 `functions/api/auth/google.ts` — OAuth Initiate

```typescript
import { Hono } from 'hono';

const app = new Hono<{ Bindings: Env }>();

// GET /api/auth/google?redirect=/dashboard
app.get('/google', async (c) => {
  const redirect = c.req.query('redirect') || '/dashboard';
  const state = btoa(JSON.stringify({ redirect, timestamp: Date.now() }));
  
  const params = new URLSearchParams({
    client_id: c.env.CODE_GOOGLE_CLIENT_ID,
    redirect_uri: c.env.CODE_GOOGLE_REDIRECT_URI,
    response_type: 'code',
    scope: 'openid email profile',
    state,
    access_type: 'offline',
    prompt: 'consent'
  });
  
  return c.redirect(`https://accounts.google.com/o/oauth2/v2/auth?${params.toString()}`);
});

// POST /api/auth/google/callback
app.post('/google/callback', async (c) => {
  const { code, state } = await c.req.json();
  
  if (!code) return c.json({ error: 'Missing code' }, 400);
  
  // Exchange code for tokens
  const tokenRes = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      code,
      client_id: c.env.CODE_GOOGLE_CLIENT_ID,
      client_secret: c.env.CODE_GOOGLE_CLIENT_SECRET,
      redirect_uri: c.env.CODE_GOOGLE_REDIRECT_URI,
      grant_type: 'authorization_code'
    })
  });
  
  const tokens = await tokenRes.json();
  if (!tokenRes.ok) return c.json({ error: tokens.error_description }, 400);
  
  // Get user info
  const userRes = await fetch('https://www.googleapis.com/oauth2/v2/userinfo', {
    headers: { Authorization: `Bearer ${tokens.access_token}` }
  });
  const user = await userRes.json();
  
  // Look up or create user in your Rust backend
  // For now, create session directly
  const sessionData = {
    userId: user.id,
    email: user.email,
    name: user.name,
    avatar: user.picture,
    tier: 'free' as const,
    credits: 0,
    createdAt: Date.now(),
    expiresAt: Date.now() + 30 * 24 * 60 * 60 * 1000
  };
  
  const token = await createSessionToken(sessionData, c.env);
  
  // Parse redirect from state
  let redirect = '/dashboard';
  try { redirect = JSON.parse(atob(state || '')).redirect || '/dashboard'; } catch {}
  
  // Set cookie and redirect
  c.header('Set-Cookie', `code_session=${token}; ${Object.entries(COOKIE_OPTIONS).map(([k,v])=>k+'='+v).join('; ')}`);
  return c.redirect(redirect);
});

export default app;
```

---

### 8.3 `functions/api/billing/checkout.ts` — Stripe Checkout

```typescript
import { Hono } from 'hono';
import Stripe from 'stripe';

const app = new Hono<{ Bindings: Env }>();

app.post('/checkout', requireAuth, async (c) => {
  const session = c.get('session');
  const { tier, cycle } = await c.req.json();
  
  if (!['+++', '++', '+'].includes(tier)) {
    return c.json({ error: 'Invalid tier' }, 400);
  }
  if (!['monthly', 'yearly'].includes(cycle)) {
    return c.json({ error: 'Invalid cycle' }, 400);
  }
  
  const stripe = new Stripe(c.env.CODE_STRIPE_SECRET_KEY, { apiVersion: '2024-04-10' });
  
  // Get or create Stripe customer
  let customerId = session.stripeCustomerId;
  if (!customerId) {
    const customer = await stripe.customers.create({
      email: session.email,
      name: session.name,
      metadata: { userId: session.userId }
    });
    customerId = customer.id;
    // TODO: Save customerId to user profile (call Rust backend or KV)
  }
  
  // Map tier+cycle to Price ID env var
  const priceEnvKey = `CODE_STRIPE_PRICE_${tier.replace(/\+/g, 'PLUS').toUpperCase()}_${cycle.toUpperCase()}`;
  const priceId = c.env[priceEnvKey];
  
  if (!priceId) {
    return c.json({ error: 'Price not configured' }, 500);
  }
  
  const checkoutSession = await stripe.checkout.sessions.create({
    customer: customerId,
    mode: 'subscription',
    line_items: [{ price: priceId, quantity: 1 }],
    success_url: `${c.env.CODE_BILLING_SUCCESS_URL}?session_id={CHECKOUT_SESSION_ID}`,
    cancel_url: c.env.CODE_BILLING_CANCEL_URL,
    metadata: { userId: session.userId, tier, cycle },
    subscription_data: { metadata: { userId: session.userId, tier, cycle } }
  });
  
  return c.json({ url: checkoutSession.url });
});

export default app;
```

---

### 8.4 `functions/api/billing/webhook.ts` — Stripe Webhook

```typescript
import { Hono } from 'hono';
import Stripe from 'stripe';

const app = new Hono<{ Bindings: Env }>();

app.post('/webhook', async (c) => {
  const body = await c.req.text();
  const signature = c.req.header('Stripe-Signature');
  
  if (!signature) return c.json({ error: 'Missing signature' }, 400);
  
  const stripe = new Stripe(c.env.CODE_STRIPE_SECRET_KEY, { apiVersion: '2024-04-10' });
  
  let event: Stripe.Event;
  try {
    event = stripe.webhooks.constructEvent(body, signature, c.env.CODE_STRIPE_WEBHOOK_SECRET);
  } catch (err) {
    console.error('Webhook signature verification failed:', err);
    return c.json({ error: 'Invalid signature' }, 400);
  }
  
  // Handle events
  switch (event.type) {
    case 'checkout.session.completed': {
      const session = event.data.object as Stripe.Checkout.Session;
      if (session.mode === 'subscription') {
        // Subscription created - grant initial credits
        await grantSubscriptionCredits(session, c.env);
      }
      break;
    }
    case 'invoice.payment_succeeded': {
      const invoice = event.data.object as Stripe.Invoice;
      if (invoice.subscription) {
        // Renewal - grant credits for new period
        await grantSubscriptionCredits(invoice, c.env);
      }
      break;
    }
    case 'customer.subscription.deleted':
    case 'customer.subscription.updated': {
      const sub = event.data.object as Stripe.Subscription;
      // Update user tier/status in backend
      await updateUserSubscription(sub, c.env);
      break;
    }
  }
  
  return c.json({ received: true });
});

async function grantSubscriptionCredits(source: any, env: Env) {
  const userId = source.metadata?.userId || source.customer_details?.metadata?.userId;
  const tier = source.metadata?.tier || source.lines?.data[0]?.plan?.metadata?.tier;
  const cycle = source.metadata?.cycle || source.lines?.data[0]?.plan?.metadata?.cycle || 'monthly';
  
  if (!userId || !tier) return;
  
  // Call Rust backend to grant credits
  // POST to your Tauri backend API or use a shared database
  await fetch(`${env.API_BASE_URL}/internal/billing/grant`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${env.INTERNAL_API_KEY}` },
    body: JSON.stringify({ userId, tier, cycle, source: 'stripe_webhook' })
  });
}

async function updateUserSubscription(sub: Stripe.Subscription, env: Env) {
  const userId = sub.metadata?.userId;
  if (!userId) return;
  
  await fetch(`${env.API_BASE_URL}/internal/billing/subscription`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${env.INTERNAL_API_KEY}` },
    body: JSON.stringify({ userId, status: sub.status, periodEnd: sub.current_period_end })
  });
}

export default app;
```

---

### 8.5 `functions/api/billing/portal.ts` — Stripe Portal

```typescript
import { Hono } from 'hono';
import Stripe from 'stripe';

const app = new Hono<{ Bindings: Env }>();

app.post('/portal', requireAuth, async (c) => {
  const session = c.get('session');
  
  if (!session.stripeCustomerId) {
    return c.json({ error: 'No Stripe customer' }, 400);
  }
  
  const stripe = new Stripe(c.env.CODE_STRIPE_SECRET_KEY, { apiVersion: '2024-04-10' });
  
  const portalSession = await stripe.billingPortal.sessions.create({
    customer: session.stripeCustomerId,
    return_url: c.env.CODE_BILLING_PORTAL_RETURN_URL
  });
  
  return c.json({ url: portalSession.url });
});

export default app;
```

---

## 9. DEPLOYMENT CHECKLIST

### Pre-deploy
- [ ] Create Cloudflare Pages project connected to GitHub repo
- [ ] Set build command: `echo "static site"` (no build step)
- [ ] Set output directory: `public`
- [ ] Create KV namespace `SESSIONS` (production + preview)
- [ ] Add all 19+ environment variables in Pages dashboard
- [ ] Configure custom domain `code-regalyon.com` (optional)

### Stripe Dashboard
- [ ] Create 3 products: `+++`, `++`, `+`
- [ ] Add 2 prices each (monthly + yearly 20% off)
- [ ] Copy 6 Price IDs to env vars
- [ ] Create webhook endpoint: `https://code-regalyon.pages.dev/api/billing/webhook`
- [ ] Subscribe to events: `checkout.session.completed`, `invoice.payment_succeeded`, `customer.subscription.deleted`, `customer.subscription.updated`
- [ ] Copy webhook secret to `CODE_STRIPE_WEBHOOK_SECRET`

### Google Cloud Console
- [ ] Create OAuth 2.0 Client ID (Web application)
- [ ] Authorized redirect URI: `https://code-regalyon.pages.dev/callback`
- [ ] Copy Client ID + Secret to env vars

### Post-deploy
- [ ] Test `/login` → Google OAuth → `/dashboard`
- [ ] Test `/pricing` → Subscribe (test mode) → `/billing`
- [ ] Test Stripe webhook with CLI: `stripe listen --forward-to https://code-regalyon.pages.dev/api/billing/webhook`
- [ ] Verify session persists across tabs
- [ ] Test logout

---

## 10. INTEGRATION WITH RUST BACKEND

Your Tauri app (`code-core`) already has:
- `billing.rs` — credit ledger, Stripe webhook verification, subscription logic
- `bootstrap.rs` — env var definitions (`CODE_*`)
- `model_catalog.rs` — tier gating for custom models

**Website needs to call Rust backend for:**
1. `GET /api/user/profile` → returns `BillingStatus` from `billing::status()`
2. `POST /api/billing/checkout` → calls `billing::create_checkout_session()`
3. `POST /api/billing/portal` → calls `billing::create_portal_session()`
4. `POST /internal/billing/grant` (webhook) → calls `billing::grant()`
5. `PATCH /internal/billing/subscription` (webhook) → updates `BillingState`

**Options:**
- **Option A:** Expose `code-core` as HTTP API (add `axum`/`actix-web` server binary)
- **Option B:** Shared database (PostgreSQL/SQLite) — both read/write `billing.json` equivalent
- **Option C:** Tauri sidecar — website calls local Tauri app via custom protocol (desktop only)

**Recommended:** Option A — build a lightweight HTTP API server from `code-core` and deploy on Cloudflare Workers / Fly.io / Railway. The website Functions call this API.

---

## 11. FILES TO CREATE — SUMMARY

| File | Purpose |
|------|---------|
| `public/index.html` | Landing page |
| `public/pricing.html` | Pricing with tier toggle |
| `public/login.html` | Auth forms |
| `public/callback.html` | OAuth callback |
| `public/dashboard.html` | User dashboard |
| `public/billing.html` | Billing management |
| `public/settings.html` | Account settings |
| `public/docs.html` | Documentation |
| `public/_headers` | Security headers |
| `public/_redirects` | SPA routing |
| `public/assets/css/main.css` | Design system |
| `public/assets/css/*.css` | Page-specific styles |
| `public/assets/js/main.js` | Router, bootstrap |
| `public/assets/js/api.js` | API client |
| `public/assets/js/auth.js` | Auth state |
| `public/assets/js/billing.js` | Stripe flows |
| `public/assets/js/i18n.js` | Translations (reuse) |
| `functions/_middleware.ts` | Auth, CORS, security |
| `functions/api/auth/google.ts` | OAuth initiate/callback |
| `functions/api/auth/session.ts` | Get/refresh session |
| `functions/api/auth/logout.ts` | Destroy session |
| `functions/api/billing/checkout.ts` | Create checkout |
| `functions/api/billing/portal.ts` | Create portal session |
| `functions/api/billing/webhook.ts` | Stripe webhook handler |
| `functions/api/billing/status.ts` | Get billing status |
| `functions/api/billing/history.ts` | Purchase history |
| `functions/api/user/profile.ts` | Get/update profile |
| `functions/api/user/usage.ts` | Usage stats |
| `functions/[[path]].ts` | SPA fallback |
| `wrangler.toml` | Cloudflare config |
| `package.json` | Dev deps |

---

## 12. QUICK START COMMANDS

```bash
# 1. Create project structure
mkdir -p website/public/assets/{css,js,fonts,images,favicon}
mkdir -p website/functions/api/{auth,billing,user}

# 2. Initialize npm for dev tools
cd website
npm init -y
npm install -D tailwindcss @tailwindcss/typography wrangler
npx tailwindcss init

# 3. Develop locally
npx wrangler pages dev public --binding SESSIONS=your-kv-id

# 4. Deploy
npx wrangler pages deploy public --project-name=code-website
```

---

This specification gives your AI everything needed to build a production-ready, Claude-style website on Cloudflare Pages that integrates perfectly with your existing Rust backend, Stripe billing, Google OAuth, and tier system.