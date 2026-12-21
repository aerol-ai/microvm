// Builds /llms.txt and /llms-full.txt (https://llmstxt.org), the files AI
// tools read to learn what AerolVM is and where each docs page lives.
//
// Only two sources feed them: the hand-written summary in src/llms/summary.md
// and the published docs pages (the `docs` collection, in sidebar order).
// Nothing is read from the rest of the repository, so TODOS.md, ROADMAP.md,
// plans/ and other internal notes can never leak into what bots see.
//
// Every link in the summary and every sidebar link must name a real page, or
// the build fails. A moved or deleted page then breaks the build instead of
// handing AI tools a dead link.
import { getCollection, type CollectionEntry } from 'astro:content'

import { getSidebarConfig } from '../content.config'
import summarySource from '../llms/summary.md?raw'
import { BOOKING_URL } from './links'
import type { NavigationEntry, NavigationGroup } from './navigation'
import { getReleases } from './releases'

type DocEntry = CollectionEntry<'docs'>

const DEFAULT_SITE = 'https://microvm.aerol.ai'

// Pages that are not in the docs collection but are real routes.
const OTHER_ROUTES = new Set(['changelog', 'waitlist', 'llms.txt', 'llms-full.txt'])

// One area of the site and the sidebar that lists its pages. `name` heads
// the area's sections; a group whose label is the area's own name takes just
// that name, so "Use Cases" under use cases is not repeated.
const AREAS = [
  { path: '/', name: '' },
  { path: '/use-cases', name: 'Use cases' },
  { path: '/enterprise', name: 'Enterprise' },
  { path: '/blog', name: 'Blog' },
]

// Blog groups worth a section of their own. The other blog groups (the
// engineering posts) go under "Optional", which llms.txt readers may skip
// when they are short on space.
const BLOG_SECTIONS = new Set(['Comparisons'])

interface Section {
  title: string
  keys: string[]
}

/** "/cluster/how-it-works/#x" -> "cluster/how-it-works" */
function routeKey(href: string): string {
  return href
    .replace(/[#?].*$/, '')
    .replace(/^\/+|\/+$/g, '')
}

/** A docs entry id -> its route key ("cluster/index" -> "cluster"). */
function entryKey(entry: DocEntry): string {
  return entry.id.replace(/(^|\/)index$/, '').replace(/^\/+|\/+$/g, '')
}

class Site {
  readonly root: string

  constructor(site: URL | undefined) {
    const base = import.meta.env.BASE_URL || '/'
    this.root = new URL(base, site ?? DEFAULT_SITE).href.replace(/\/?$/, '/')
  }

  /** "/quick-start/#x" -> "https://microvm.aerol.ai/quick-start/#x" */
  url(path: string): string {
    const [, route = '', rest = ''] = /^\/?([^#?]*)(.*)$/.exec(path) ?? []
    const clean = route.replace(/\/+$/, '')
    // A path with an extension (llms.txt, an image) is a file; any other
    // path is a page, which the site serves with a trailing slash.
    const isFile = /\.[a-z0-9]+$/i.test(clean)
    const slashed = clean === '' || isFile ? clean : `${clean}/`
    return `${this.root}${slashed}${rest}`
  }
}

interface Docs {
  site: Site
  byKey: Map<string, DocEntry>
}

async function loadDocs(site: URL | undefined): Promise<Docs> {
  const entries = await getCollection('docs')
  const byKey = new Map<string, DocEntry>()
  for (const entry of entries) {
    const key = entryKey(entry)
    if (key === '404') continue
    byKey.set(key, entry)
  }
  return { site: new Site(site), byKey }
}

function assertRoute(docs: Docs, href: string, where: string): string {
  const key = routeKey(href)
  if (!docs.byKey.has(key) && !OTHER_ROUTES.has(key)) {
    throw new Error(`[llms.txt] ${where} links to ${href}, but no page has that address.`)
  }
  return key
}

function pageKeys(docs: Docs, group: NavigationGroup): string[] {
  const keys: string[] = []
  const walk = (entries: NavigationEntry[] = []) => {
    for (const entry of entries) {
      if (entry.type === 'group') {
        walk(entry.entries)
        continue
      }
      // Anchors are parts of a page (SSO providers), not pages.
      for (const link of [entry, ...(entry.children ?? [])]) {
        if (link.external || link.href.includes('#')) continue
        const key = assertRoute(docs, link.href, `The sidebar entry "${link.label}"`)
        if (docs.byKey.has(key)) keys.push(key)
      }
    }
  }
  walk(group.entries)
  return keys
}

/** The sidebar, area by area, as sections of page keys. */
function sidebarSections(docs: Docs): { main: Section[]; optional: string[] } {
  const main: Section[] = []
  const optional: string[] = []
  for (const area of AREAS) {
    for (const group of getSidebarConfig(area.path)) {
      if (group.type !== 'group' || !group.label) continue
      const keys = pageKeys(docs, group)
      if (keys.length === 0) continue
      if (area.name === 'Blog' && !BLOG_SECTIONS.has(group.label)) {
        optional.push(...keys)
        continue
      }
      const label = group.label
      const title =
        area.name === '' || BLOG_SECTIONS.has(label)
          ? label
          : label.toLowerCase() === area.name.toLowerCase()
            ? area.name
            : `${area.name}: ${label}`
      main.push({ title, keys })
    }
  }
  return { main, optional }
}

function unique(keys: string[]): string[] {
  return [...new Set(keys)]
}

/** Every page in reading order: sidebar pages, then pages no sidebar lists. */
function readingOrder(docs: Docs) {
  const { main, optional } = sidebarSections(docs)
  const listed = new Set([...main.flatMap(s => s.keys), ...optional])
  const unlisted = [...docs.byKey.keys()].filter(key => !listed.has(key)).sort()
  return { main, optional: unique(optional), unlisted }
}

function linkLine(docs: Docs, key: string): string {
  const entry = docs.byKey.get(key)
  if (!entry) throw new Error(`[llms.txt] No docs page for ${key}`)
  const { title, description } = entry.data
  const url = docs.site.url(`/${key}`)
  return description ? `- [${title}](${url}): ${description}` : `- [${title}](${url})`
}

async function latestReleaseLine(): Promise<string> {
  const { releases } = await getReleases()
  const latest = releases.find(release => !release.prerelease)
  if (!latest) return ''
  const day = latest.publishedAt.slice(0, 10)
  return `Latest release: ${latest.tag}, published ${day}. Every release is in the [changelog](/changelog/).`
}

/**
 * The hand-written summary with its links made absolute and checked, and
 * each bare "- [Title](/page/)" line given the page's own description.
 */
async function renderSummary(docs: Docs): Promise<string> {
  const release = await latestReleaseLine()
  let inFence = false
  const lines = summarySource
    .replace('{{latest_release}}', release)
    .split('\n')
    .map(line => {
      if (/^\s*```/.test(line)) inFence = !inFence
      if (inFence) return line
      const bare = /^- \[([^\]]+)\]\((\/[^)\s]*)\)\s*$/.exec(line)
      if (bare) {
        const key = assertRoute(docs, bare[2], 'src/llms/summary.md')
        const description = docs.byKey.get(key)?.data.description
        if (description) line = `${line}: ${description}`
      }
      return line.replace(/\]\((\/[^)\s]*)\)/g, (_, path: string) => {
        assertRoute(docs, path, 'src/llms/summary.md')
        return `](${docs.site.url(path)})`
      })
    })
  return lines.join('\n').replace(/\n{3,}/g, '\n\n').trim()
}

export async function buildLlmsTxt(site: URL | undefined): Promise<string> {
  const docs = await loadDocs(site)
  const { main, optional, unlisted } = readingOrder(docs)
  const parts = [await renderSummary(docs)]
  for (const section of main) {
    parts.push(`## ${section.title}\n\n${unique(section.keys).map(key => linkLine(docs, key)).join('\n')}`)
  }
  if (unlisted.length > 0) {
    parts.push(`## More pages\n\n${unlisted.map(key => linkLine(docs, key)).join('\n')}`)
  }
  if (optional.length > 0) {
    parts.push(
      `## Optional\n\nEngineering posts on how AerolVM is built and kept safe.\n\n${optional
        .map(key => linkLine(docs, key))
        .join('\n')}`
    )
  }
  return `${parts.join('\n\n')}\n`
}

const COMPONENT = /^<\/?(Tabs|TabItem|Aside|CardGrid|LinkCard|LinkButton|BookCall)\b/

/** The proof boxes' `value` and `label` props, as a Markdown list. */
function proofStatsToList(block: string): string[] {
  const quoted = `'((?:[^'\\\\]|\\\\.)*)'`
  const pair = new RegExp(`value:\\s*${quoted},\\s*label:\\s*${quoted}`, 'g')
  return [...block.matchAll(pair)].map(([, value, label]) => `- **${value}:** ${label}`)
}

function attr(tag: string, name: string): string | undefined {
  return new RegExp(`${name}="([^"]*)"`).exec(tag)?.[1]
}

/**
 * MDX -> plain Markdown that any tool can read: imports and comments gone,
 * tabs flattened into labelled blocks, asides and cards turned into text,
 * and site links made absolute. Code blocks are left as they are.
 */
function mdxToMarkdown(body: string, site: Site): string {
  const out: string[] = []
  let inFence = false
  let tabIndent: number | null = null
  // Lines of a <ProofStats .../> block, which spans many lines of props.
  let stats: string[] | null = null
  for (const raw of body.split('\n')) {
    let line = raw
    // Tab content is indented under its <TabItem>; take that indent off.
    if (tabIndent !== null) {
      const lead = /^ */.exec(line)?.[0].length ?? 0
      line = line.slice(Math.min(lead, tabIndent))
    }
    if (/^\s*(```|~~~)/.test(line)) {
      inFence = !inFence
      out.push(line)
      continue
    }
    if (inFence) {
      out.push(line)
      continue
    }
    const trimmed = line.trim()
    if (stats !== null || trimmed.startsWith('<ProofStats')) {
      stats = [...(stats ?? []), trimmed]
      if (trimmed.endsWith('/>')) {
        out.push(...proofStatsToList(stats.join('\n')), '')
        stats = null
      }
      continue
    }
    // An interactive diagram; the page's own text says the same thing.
    if (/^<[A-Z]\w*Flow\b.*\/>$/.test(trimmed)) continue
    // A video can't be read as text, so AI tools get its YouTube link.
    if (/^<YouTube\b.*\/>$/.test(trimmed)) {
      const id = attr(trimmed, 'id') ?? ''
      out.push(`[${attr(trimmed, 'title') ?? 'Video'}](https://www.youtube.com/watch?v=${id})`)
      continue
    }
    if (/^import\s.+\sfrom\s+['"][^'"]+['"];?$/.test(trimmed)) continue
    if (/^export\s+(const|let|function)\s/.test(trimmed)) continue
    if (/^\{\/\*.*\*\/\}$/.test(trimmed)) continue
    const tag = COMPONENT.exec(trimmed)
    if (tag) {
      const closing = trimmed.startsWith('</')
      const name = tag[1]
      if (name === 'TabItem') {
        if (closing) {
          tabIndent = null
        } else {
          tabIndent = (/^ */.exec(raw)?.[0].length ?? 0) + 2
          out.push('', `**${attr(trimmed, 'label') ?? 'Example'}**`, '')
        }
      } else if (name === 'Aside' && !closing) {
        const kind = attr(trimmed, 'type') ?? 'note'
        const title = attr(trimmed, 'title')
        out.push(`**${kind[0].toUpperCase()}${kind.slice(1)}${title ? `: ${title}` : ''}**`, '')
      } else if (name === 'LinkCard') {
        const href = attr(trimmed, 'href') ?? '/'
        const description = attr(trimmed, 'description')
        out.push(`- [${attr(trimmed, 'title') ?? href}](${href})${description ? `: ${description}` : ''}`)
      } else if (name === 'LinkButton' && !closing) {
        const text = />([^<]+)</.exec(trimmed)?.[1] ?? 'Open'
        out.push(`[${text.trim()}](${attr(trimmed, 'href') ?? '/'})`)
      } else if (name === 'BookCall' && !closing) {
        const href = attr(trimmed, 'href') ?? BOOKING_URL
        out.push(`**[${attr(trimmed, 'title') ?? 'Book a call'}](${href})**`, '')
      }
      continue
    }
    out.push(line)
  }
  return out
    .join('\n')
    .replace(/\]\((\/[^)\s]*)\)/g, (_, path: string) => `](${site.url(path)})`)
    .replace(/\n{3,}/g, '\n\n')
    .trim()
}

export async function buildLlmsFullTxt(site: URL | undefined): Promise<string> {
  const docs = await loadDocs(site)
  const { main, optional, unlisted } = readingOrder(docs)
  const order = unique([...main.flatMap(s => s.keys), ...unlisted, ...optional])
  const pages = order.map(key => {
    const entry = docs.byKey.get(key)!
    const { title, description } = entry.data
    const head = [`# ${title}`, '', `URL: ${docs.site.url(`/${key}`)}`]
    if (description) head.push('', `> ${description}`)
    return `${head.join('\n')}\n\n${mdxToMarkdown(entry.body ?? '', docs.site)}`
  })
  const intro = [
    await renderSummary(docs),
    `This file holds every page of the AerolVM docs as Markdown, in reading order. The short index is at ${docs.site.url('/llms.txt')}.`,
  ].join('\n\n')
  return `${[intro, ...pages].join('\n\n---\n\n')}\n`
}
