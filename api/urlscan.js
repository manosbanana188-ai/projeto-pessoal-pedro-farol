// Vercel Function: /api/urlscan (lógica em _core.js)
import { handle } from './_core.js';
export async function GET(request) { return handle(request, process.env, 'urlscan'); }
export async function POST(request) { return handle(request, process.env, 'urlscan'); }
