// /llms-full.txt: every docs page as Markdown in one file, for AI tools that
// read the whole site at once. Built by src/utils/llms.ts.
import type { APIRoute } from 'astro'

import { buildLlmsFullTxt } from '../utils/llms'

export const GET: APIRoute = async ({ site }) =>
  new Response(await buildLlmsFullTxt(site), { headers: { 'Content-Type': 'text/plain; charset=utf-8' } })
