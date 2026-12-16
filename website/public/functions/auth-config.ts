import type { Env } from './lib/core';

export const onRequestGet: PagesFunction<Env> = async ({ env }) => {
  const config = {
    turnstileSiteKey: env.TURNSTILE_SITE_KEY ?? '',
    reownProjectId: env.REOWN_PROJECT_ID ?? '',
    googleClientId: env.GOOGLE_CLIENT_ID ?? '',
    rpId: env.WEBAUTHN_RP_ID ?? 'code-regalyon.pages.dev',
  };
  const body = `window.CODE_AUTH_CONFIG=${JSON.stringify(config)};\n`;
  return new Response(body, {
    headers: {
      'Content-Type': 'application/javascript; charset=utf-8',
      'Cache-Control': 'public, max-age=60',
    },
  });
};
