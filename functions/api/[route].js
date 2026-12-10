// Cloudflare Pages Function: /api/status, /api/investigar, /api/urlscan (lógica em web/api/_core.js)
import { handle } from '../../web/api/_core.js';

export async function onRequest(context) {
  return handle(context.request, context.env, context.params.route);
}
