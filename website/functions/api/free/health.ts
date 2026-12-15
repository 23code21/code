// Free-tier health: reports which upstream the proxy would use and
// the configured limits. Reveals no secrets; safe to probe openly.

type Env = {
  GROQ_API_KEY?: string;
  FREE_REQ_PER_DAY?: string;
  FREE_TOK_PER_DAY?: string;
  FREE_KV?: unknown;
  AI?: unknown;
};

export const onRequestGet: PagesFunction<Env> = async ({ env }) => {
  const upstream = env.GROQ_API_KEY ? 'groq' : env.AI ? 'workers-ai' : 'none';
  return Response.json({
    ok: upstream !== 'none' && !!env.FREE_KV,
    upstream,
    model: env.GROQ_API_KEY ? 'llama-3.1-8b-instant' : 'llama-3.1-8b',
    limits: {
      requests_per_day: parseInt(env.FREE_REQ_PER_DAY || '50', 10) || 50,
      tokens_per_day: parseInt(env.FREE_TOK_PER_DAY || '200000', 10) || 200000,
    },
  });
};
