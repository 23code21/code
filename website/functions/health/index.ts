export const onRequestGet: PagesFunction = async () =>
  Response.json({ status: 'ok', timestamp: new Date().toISOString() });
