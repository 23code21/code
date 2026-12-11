// Desktop OAuth pass-through: /google-login
//
// The Google console registers this exact URI for the desktop app's
// OAuth client (https://code-regalyon.pages.dev/google-login).
// Google redirects here with ?code=&state= after consent; the
// desktop app listens on its loopback capture (127.0.0.1:17123), so
// we hand the parameters straight back to it. The code is NOT
// exchanged here — the desktop app performs the token exchange
// itself with the identical redirect_uri, which is what Google
// requires. No secret is handled by this function.

export const onRequestGet: PagesFunction = async ({ request }) => {
  const incoming = new URL(request.url);
  const target = new URL('http://127.0.0.1:17123/callback');
  for (const key of ['code', 'state', 'error', 'error_description']) {
    const value = incoming.searchParams.get(key);
    if (value) target.searchParams.set(key, value);
  }
  return Response.redirect(target.toString(), 302);
};
