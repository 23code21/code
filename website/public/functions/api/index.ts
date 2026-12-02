import { Hono } from 'hono';
import { cors } from 'hono/cors';
import { jwt } from 'hono/jwt';
import Stripe from 'stripe';

type Bindings = {
  STRIPE_SECRET_KEY: string;
  STRIPE_WEBHOOK_SECRET: string;
  GOOGLE_CLIENT_ID: string;
  GOOGLE_CLIENT_SECRET: string;
  CODE_API_URL: string;
  JWT_SECRET: string;
  ADMIN_EMAILS: string; // comma-separated
};

const app = new Hono<{ Bindings: Bindings }>();

app.use('*', cors({
  origin: ['https://code-regalyon.pages.dev', 'http://localhost:8788'],
  allowMethods: ['GET', 'POST', 'PATCH', 'DELETE', 'OPTIONS'],
  allowHeaders: ['Content-Type', 'Authorization'],
  credentials: true,
}));

// JWT middleware
const authMiddleware = async (c, next) => {
  const auth = c.req.header('Authorization');
  if (!auth?.startsWith('Bearer ')) {
    return c.json({ error: 'Unauthorized' }, 401);
  }
  const token = auth.slice(7);
  try {
    const payload = await verifyJWT(token, c.env.JWT_SECRET);
    c.set('user', payload);
    await next();
  } catch {
    return c.json({ error: 'Invalid token' }, 401);
  }
};

const adminMiddleware = async (c, next) => {
  const user = c.get('user');
  const adminEmails = c.env.ADMIN_EMAILS.split(',').map(e => e.trim().toLowerCase());
  if (!adminEmails.includes(user.email.toLowerCase())) {
    return c.json({ error: 'Forbidden' }, 403);
  }
  await next();
};

// JWT helpers
async function signJWT(payload, secret) {
  const header = btoa(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const body = btoa(JSON.stringify({ ...payload, exp: Math.floor(Date.now() / 1000) + 7 * 24 * 3600 }));
  const signature = await crypto.subtle.sign('HMAC', await crypto.subtle.importKey('raw', new TextEncoder().encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']), new TextEncoder().encode(`${header}.${body}`));
  return `${header}.${body}.${btoa(String.fromCharCode(...new Uint8Array(signature)))}`;
}

async function verifyJWT(token, secret) {
  const [header, body, sig] = token.split('.');
  const expectedSig = await crypto.subtle.sign('HMAC', await crypto.subtle.importKey('raw', new TextEncoder().encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']), new TextEncoder().encode(`${header}.${body}`));
  if (sig !== btoa(String.fromCharCode(...new Uint8Array(expectedSig)))) throw new Error('Invalid signature');
  const payload = JSON.parse(atob(body));
  if (payload.exp < Math.floor(Date.now() / 1000)) throw new Error('Expired');
  return payload;
}

// ============================================================
// AUTH ENDPOINTS
// ============================================================

app.get('/api/auth/me', authMiddleware, async (c) => {
  const user = c.get('user');
  return c.json({
    id: user.sub,
    email: user.email,
    name: user.name,
    lang: user.lang || 'en',
    theme: user.theme || 'system',
    plan: user.plan || 'free',
    is_admin: user.is_admin || false,
  });
});

app.post('/api/auth/email', async (c) => {
  const { email } = await c.req.json();
  if (!email || !email.includes('@')) return c.json({ error: 'Invalid email' }, 400);
  
  // In production: send magic link via email service
  // For now, create a token and return it (dev only)
  const token = await signJWT({ sub: `user_${Date.now()}`, email, name: email.split('@')[0] }, c.env.JWT_SECRET);
  return c.json({ token, message: 'Magic link sent (dev mode - token returned directly)' });
});

app.get('/api/auth/google', async (c) => {
  const redirectUri = `${new URL(c.req.url).origin}/api/auth/google/callback`;
  const scope = 'openid email profile';
  const url = `https://accounts.google.com/o/oauth2/v2/auth?client_id=${c.env.GOOGLE_CLIENT_ID}&redirect_uri=${encodeURIComponent(redirectUri)}&response_type=code&scope=${encodeURIComponent(scope)}&access_type=offline&prompt=consent`;
  return c.redirect(url);
});

app.get('/api/auth/google/callback', async (c) => {
  const code = c.req.query('code');
  if (!code) return c.text('Authorization code missing', 400);
  
  const redirectUri = `${new URL(c.req.url).origin}/api/auth/google/callback`;
  const tokenRes = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      code,
      client_id: c.env.GOOGLE_CLIENT_ID,
      client_secret: c.env.GOOGLE_CLIENT_SECRET,
      redirect_uri: redirectUri,
      grant_type: 'authorization_code',
    }),
  });
  
  const tokens = await tokenRes.json();
  if (!tokenRes.ok) return c.text('Token exchange failed', 400);
  
  const userInfoRes = await fetch('https://www.googleapis.com/oauth2/v2/userinfo', {
    headers: { Authorization: `Bearer ${tokens.access_token}` },
  });
  const userInfo = await userInfoRes.json();
  
  const jwt = await signJWT({
    sub: `google_${userInfo.id}`,
    email: userInfo.email,
    name: userInfo.name,
    picture: userInfo.picture,
  }, c.env.JWT_SECRET);
  
  // Redirect to frontend with token
  return c.redirect(`/login?token=${jwt}`);
});

app.patch('/api/auth/profile', authMiddleware, async (c) => {
  const { name, lang, theme } = await c.req.json();
  const user = c.get('user');
  
  // In production: update in database
  const newToken = await signJWT({ ...user, name, lang, theme }, c.env.JWT_SECRET);
  return c.json({ token: newToken, message: 'Profile updated' });
});

app.delete('/api/auth/account', authMiddleware, async (c) => {
  // In production: delete from database, cancel Stripe subscription
  return c.json({ message: 'Account deleted' });
});

app.post('/api/auth/logout', async (c) => {
  // Stateless JWT - client just deletes token
  return c.json({ message: 'Logged out' });
});

// ============================================================
// BILLING ENDPOINTS
// ============================================================

const stripe = new Stripe('', { apiVersion: '2024-04-10' });

function getStripe(c) {
  return new Stripe(c.env.STRIPE_SECRET_KEY, { apiVersion: '2024-04-10' });
}

app.get('/api/billing/plan', authMiddleware, async (c) => {
  const user = c.get('user');
  // In production: fetch from database
  return c.json({
    tier: user.plan || 'free',
    cycle: 'monthly',
    price: user.plan === 'free' ? 0 : 5000, // cents
    status: 'active',
  });
});

app.get('/api/billing/credits', authMiddleware, async (c) => {
  const user = c.get('user');
  // In production: fetch from database
  return c.json({
    balance: 10000,
    total: 10000,
    free_tier_used: 0,
    free_tier_limit: 50,
  });
});

app.get('/api/billing/activity', authMiddleware, async (c) => {
  const limit = parseInt(c.req.query('limit') || '10');
  // In production: fetch from database
  return c.json(Array.from({ length: Math.min(limit, 5) }, (_, i) => ({
    id: `act_${Date.now()}_${i}`,
    command: ['/plan', '/execute', '/picture', '/video', '/verify'][i % 5],
    cost_micros: [100000, 250000, 8000, 2540000, 0][i % 5],
    tokens: [1500, 3200, 0, 0, 0][i % 5],
    timestamp: new Date(Date.now() - i * 3600000).toISOString(),
    status: 'succeeded',
  })));
});

app.get('/api/billing/invoices', authMiddleware, async (c) => {
  // In production: fetch from Stripe
  return c.json([
    { id: 'in_1', date: new Date(Date.now() - 86400000).toISOString(), description: 'Pro Plan - Monthly', amount: 5000, status: 'paid' },
    { id: 'in_2', date: new Date(Date.now() - 86400000 * 30).toISOString(), description: 'Pro Plan - Monthly', amount: 5000, status: 'paid' },
  ]);
});

app.post('/api/billing/checkout', authMiddleware, async (c) => {
  const { plan, cycle } = await c.req.json();
  const user = c.get('user');
  const s = getStripe(c);
  
  const priceId = c.env[`STRIPE_PRICE_${plan.toUpperCase()}_${cycle.toUpperCase()}`];
  if (!priceId) return c.json({ error: 'Price not configured' }, 400);
  
  const session = await s.checkout.sessions.create({
    mode: 'subscription',
    customer_email: user.email,
    line_items: [{ price: priceId, quantity: 1 }],
    success_url: `${new URL(c.req.url).origin}/dashboard?session_id={CHECKOUT_SESSION_ID}`,
    cancel_url: `${new URL(c.req.url).origin}/pricing`,
    metadata: { user_id: user.sub, plan, cycle },
  });
  
  return c.json({ url: session.url });
});

app.post('/api/billing/portal', authMiddleware, async (c) => {
  const user = c.get('user');
  const s = getStripe(c);
  
  // In production: get customer ID from database
  const session = await s.billingPortal.sessions.create({
    customer: `cus_${user.sub}`,
    return_url: `${new URL(c.req.url).origin}/dashboard`,
  });
  
  return c.json({ url: session.url });
});

app.post('/api/billing/topup', authMiddleware, async (c) => {
  const { credits } = await c.req.json();
  const user = c.get('user');
  const s = getStripe(c);
  
  const amount = credits * 100; // €0.01 per credit = 1 cent per credit
  
  const session = await s.checkout.sessions.create({
    mode: 'payment',
    customer_email: user.email,
    line_items: [{
      price_data: {
        currency: 'eur',
        unit_amount: amount,
        product_data: { name: `${credits} Credits Top-up` },
      },
      quantity: 1,
    }],
    success_url: `${new URL(c.req.url).origin}/dashboard?topup=success`,
    cancel_url: `${new URL(c.req.url).origin}/dashboard`,
    metadata: { user_id: user.sub, type: 'topup', credits: credits.toString() },
  });
  
  return c.json({ url: session.url });
});

// Stripe webhook
app.post('/api/stripe/webhook', async (c) => {
  const sig = c.req.header('Stripe-Signature');
  const body = await c.req.text();
  const s = getStripe(c);
  
  let event;
  try {
    event = s.webhooks.constructEvent(body, sig, c.env.STRIPE_WEBHOOK_SECRET);
  } catch (err) {
    return c.text(`Webhook Error: ${err.message}`, 400);
  }
  
  // Handle events
  switch (event.type) {
    case 'checkout.session.completed': {
      const session = event.data.object;
      if (session.metadata?.type === 'topup') {
        // Add credits to user account
        console.log(`Topup: ${session.metadata.credits} credits for user ${session.metadata.user_id}`);
      } else if (session.mode === 'subscription') {
        // Activate subscription
        console.log(`Subscription started: ${session.metadata.plan} for user ${session.metadata.user_id}`);
      }
      break;
    }
    case 'customer.subscription.updated':
    case 'customer.subscription.deleted': {
      const sub = event.data.object;
      console.log(`Subscription ${event.type}: ${sub.id}`);
      break;
    }
    case 'invoice.payment_succeeded': {
      const inv = event.data.object;
      console.log(`Invoice paid: ${inv.id}`);
      break;
    }
  }
  
  return c.json({ received: true });
});

// ============================================================
// TEAM ENDPOINTS
// ============================================================

app.get('/api/team/members', authMiddleware, async (c) => {
  const user = c.get('user');
  // In production: fetch from database
  return c.json([
    { id: user.sub, email: user.email, name: user.name, role: 'owner', joined_at: new Date().toISOString() },
  ]);
});

app.post('/api/team/invite', authMiddleware, async (c) => {
  const { email, role } = await c.req.json();
  const user = c.get('user');
  
  // In production: create invite in database, send email
  console.log(`Invite sent to ${email} as ${role} by ${user.email}`);
  return c.json({ message: 'Invite sent' });
});

app.patch('/api/team/members/:email', authMiddleware, async (c) => {
  const { role } = await c.req.json();
  // In production: update in database
  return c.json({ message: 'Role updated' });
});

app.delete('/api/team/members/:email', authMiddleware, async (c) => {
  // In production: remove from database
  return c.json({ message: 'Member removed' });
});

// ============================================================
// GDPR ENDPOINTS
// ============================================================

app.get('/api/gdpr/export', authMiddleware, async (c) => {
  const user = c.get('user');
  
  const data = {
    account: {
      id: user.sub,
      email: user.email,
      name: user.name,
      lang: user.lang,
      theme: user.theme,
      created_at: new Date().toISOString(),
    },
    billing: {
      plan: user.plan,
      credits_balance: 10000,
      invoices: [],
    },
    usage: [],
    teams: [],
  };
  
  return new Response(JSON.stringify(data, null, 2), {
    headers: {
      'Content-Type': 'application/json',
      'Content-Disposition': `attachment; filename="code-data-export-${Date.now()}.json"`,
    },
  });
});

app.delete('/api/gdpr/delete', authMiddleware, async (c) => {
  // In production: queue deletion job
  return c.json({ message: 'Deletion queued. Account will be deleted within 30 days.' });
});

// ============================================================
// ADMIN ENDPOINTS
// ============================================================

app.get('/api/admin/me', authMiddleware, adminMiddleware, async (c) => {
  return c.json({ is_admin: true });
});

app.get('/api/admin/stats', authMiddleware, adminMiddleware, async (c) => {
  return c.json({
    total_users: 1247,
    active_users_30d: 892,
    total_teams: 156,
    mrr_cents: 4560000,
  });
});

app.get('/api/admin/users', authMiddleware, adminMiddleware, async (c) => {
  return c.json([
    { id: '1', email: 'user1@example.com', name: 'User One', plan: 'pro', team_name: 'Acme Corp', last_active: new Date().toISOString(), status: 'active', plan_status: 'active' },
    { id: '2', email: 'user2@example.com', name: 'User Two', plan: 'team', team_name: 'Acme Corp', last_active: new Date(Date.now() - 86400000).toISOString(), status: 'active', plan_status: 'active' },
  ]);
});

app.get('/api/admin/revenue', authMiddleware, adminMiddleware, async (c) => {
  return c.json({
    mrr_cents: 4560000,
    arr_cents: 54720000,
    churn_rate: 2.3,
    ltv_cents: 1250000,
    by_plan: [
      { plan: 'free', users: 800, mrr_cents: 0, pct: 0 },
      { plan: 'pro', users: 300, mrr_cents: 1500000, pct: 33 },
      { plan: 'team', users: 100, mrr_cents: 1000000, pct: 22 },
      { plan: 'business', users: 30, mrr_cents: 750000, pct: 16 },
      { plan: 'enterprise', users: 15, mrr_cents: 750000, pct: 16 },
      { plan: 'enterprise_plus', users: 2, mrr_cents: 560000, pct: 12 },
    ],
    recent_transactions: [
      { date: new Date().toISOString(), user_email: 'new@customer.com', type: 'subscription', amount_cents: 5000, status: 'paid' },
    ],
  });
});

app.get('/api/admin/teams', authMiddleware, adminMiddleware, async (c) => {
  return c.json([
    { id: '1', name: 'Acme Corp', tier: 'team', owner_email: 'owner@acme.com', member_count: 5, seat_limit: 5, credits_balance: 50000, status: 'active' },
  ]);
});

app.get('/api/admin/health', authMiddleware, adminMiddleware, async (c) => {
  return c.json({
    api_latency_p95_ms: 142,
    error_rate: 0.12,
    uptime_30d: 99.97,
    deploys_30d: 23,
    recent_errors: [
      { time: new Date(Date.now() - 3600000).toISOString(), endpoint: '/api/billing/checkout', message: 'Stripe rate limit', count: 3 },
    ],
    recent_deploys: [
      { time: new Date(Date.now() - 86400000).toISOString(), version: 'v1.2.3', commit_sha: 'abc1234', status: 'success' },
    ],
  });
});

app.post('/api/admin/impersonate/:userId', authMiddleware, adminMiddleware, async (c) => {
  const userId = c.req.param('userId');
  // In production: generate impersonation token
  return c.json({ message: `Impersonating ${userId}`, redirect: '/dashboard' });
});

// ============================================================
// HEALTH CHECK
// ============================================================

app.get('/api/health', (c) => {
  return c.json({ status: 'ok', timestamp: new Date().toISOString(), version: '1.0.0' });
});

export default app;