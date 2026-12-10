// Vercel Function: /api/investigar (lógica em _core.js)
import { handle } from './_core.js';
export async function POST(request) { return handle(request, process.env, 'investigar'); }
