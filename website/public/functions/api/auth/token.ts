// Exchanges a Google ID token (from the desktop OAuth flow) for a
// backend JWT. The desktop signs in with Google directly, then posts
// the id_token here; we verify it with Google's tokeninfo endpoint
// (audience, expiry, verified email) and mint the same HS256 JWT the
// rest of the backend issues (functions/api/index.ts signJWT scheme:
// standard base64 segments, 7-day expiry). The returned token is the
// user's virtual API key toward /api/v1/chat/completions.

type Env = {
  JWT_SECRET?: string;
  GOOGLE_CLIENT_ID?: string;
};

async function signJwt(payload: Record<string, any>, secret: string): Promise<string> {
  const header = btoa(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const body = btoa(
    JSON.stringify({ ...payload, exp: Math.floor(Date.now() / 1000) + 7 * 24 * 3600 }),
  );
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const signature = await crypto.subtle.sign(
    'HMAC',
    key,
    new TextEncoder().encode(`${header}.${body}`),
  );
  return `${header}.${body}.${btoa(String.fromCharCode(...new Uint8Array(signature)))}`;
}

function jsonError(status: number, message: string): Response {
  return Response.json({ error: { message } }, { status });
}

export const onRequestPost: PagesFunction<Env> = async ({ request, env }) => {
  if (!env.JWT_SECRET) return jsonError(503, 'auth not configured');

  let body: any;
  try {
    body = await request.json();
  } catch {
    return jsonError(400, 'invalid JSON body');
  }
  const idToken = typeof body?.id_token === 'string' ? body.id_token : '';
  if (!idToken || idToken.length > 8192) return jsonError(400, 'missing id_token');

  const infoRes = await fetch(
    `https://oauth2.googleapis.com/tokeninfo?id_token=${encodeURIComponent(idToken)}`,
  );
  if (!infoRes.ok) return jsonError(401, 'invalid id_token');
  const claims: any = await infoRes.json();

  if (env.GOOGLE_CLIENT_ID && claims.aud !== env.GOOGLE_CLIENT_ID) {
    return jsonError(401, 'id_token audience mismatch');
  }
  const now = Math.floor(Date.now() / 1000);
  if (!claims.exp || Number(claims.exp) < now) return jsonError(401, 'id_token expired');
  if (claims.email_verified !== true && claims.email_verified !== 'true') {
    return jsonError(401, 'email not verified');
  }
  if (!claims.sub || !claims.email) return jsonError(401, 'id_token missing identity');

  const sub = `google_${claims.sub}`;
  const token = await signJwt(
    { sub, email: claims.email, name: claims.name || claims.email.split('@')[0] },
    env.JWT_SECRET,
  );
  return Response.json({
    token,
    user: { sub, email: claims.email, name: claims.name || null },
  });
};
