const denied = () =>
  Response.json({ error: { code: 'not_found', message: 'Not found.' } }, { status: 404 });

export const onRequestGet: PagesFunction = async () => denied();
export const onRequestPost: PagesFunction = async () => denied();
export const onRequestPut: PagesFunction = async () => denied();
export const onRequestPatch: PagesFunction = async () => denied();
export const onRequestDelete: PagesFunction = async () => denied();
