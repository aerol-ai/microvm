// /llms.txt: what AerolVM is and where each docs page lives, for AI tools.
// Built by src/utils/llms.ts from src/llms/summary.md and the docs pages.
import type { APIRoute } from 'astro'

import { buildLlmsTxt } from '../utils/llms'

export const GET: APIRoute = async ({ site }) =>
  new Response(await buildLlmsTxt(site), { headers: { 'Content-Type': 'text/plain; charset=utf-8' } })
