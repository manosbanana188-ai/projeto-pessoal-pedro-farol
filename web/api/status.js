// Vercel Function: /api/status (lógica em _core.js)
import { handle } from './_core.js';
export async function GET(request) { return handle(request, process.env, 'status'); }
