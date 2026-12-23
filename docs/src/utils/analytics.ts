// Amplitude analytics for the docs site. A browser API key is public by
// design: every reader's browser sees it. Only the live site reports (its host
// is `site` in astro.config.mjs), so `astro dev`, local previews, Cloudflare's
// PR previews (*.workers.dev) and forks never add to the numbers.
const AMPLITUDE_API_KEY = '2d6ec3cc2ad83a947ee7ea16e4f52233'
const OPT_OUT_KEY = 'aerolvm-docs-analytics'

const REPO_PATH = '/aerol-ai/microvm'

// Each way to install AerolVM or an SDK, by the text of its command. Only the
// name on the left is reported: a copied command can hold a reader's token.
const INSTALL_COMMANDS: [tool: string, pattern: RegExp][] = [
  ['installer', /\bcurl\b.*https:\/\/aerolvm\.aerol\.ai\b/],
  ['helm', /\bhelm install\b.*\/charts\/aerolvm\b/],
  ['npm', /\bnpm install\b.*@aerol-ai\//],
  ['pip', /\bpip install\b.*\b(aerolvm-sdk|aerol-ai\/microvm)\b/],
  ['go', /\bgo (get|install)\b.*\baerol-ai\/microvm\b/],
  ['cargo', /\bcargo add\b.*\baerolvm-sdk\b/],
  ['maven', /<groupId>ai\.aerol<\/groupId>/],
]

// Our own visits would drown the real ones on a site this small. Opening any
// page with ?analytics=off stops reporting from that browser for good, and
// ?analytics=on starts it again. The parameter leaves the address bar so a
// link copied from there does not switch off someone else's.
function isOptedOut(): boolean {
  const url = new URL(location.href)
  const choice = url.searchParams.get('analytics')
  try {
    if (choice === 'off') localStorage.setItem(OPT_OUT_KEY, 'off')
    if (choice === 'on') localStorage.removeItem(OPT_OUT_KEY)
    if (choice === 'off' || choice === 'on') {
      url.searchParams.delete('analytics')
      history.replaceState(history.state, '', url)
      console.info(`Docs analytics are ${choice} in this browser.`)
    }
    return localStorage.getItem(OPT_OUT_KEY) === 'off'
  } catch {
    // Storage is blocked, so the choice holds for this page only.
    return choice === 'off'
  }
}

// The SDK is a separate chunk loaded after the page, off the first paint.
// autocapture: true matches Amplitude's own install snippet; the dashboard's
// remote config can turn parts of it off without a rebuild.
const sdk =
  import.meta.env.PROD && location.hostname === new URL(import.meta.env.SITE).hostname && !isOptedOut()
    ? import('@amplitude/analytics-browser').then(amplitude => {
        amplitude.init(AMPLITUDE_API_KEY, { autocapture: true })
        // Events wait up to a second to be sent together, so a link that opens
        // in the same tab would leave its own click unsent until the reader's
        // next visit. A beacon is sent even as the page closes; the SDK's
        // normal fetch starts too late for that.
        addEventListener('pagehide', () => {
          amplitude.setTransport('beacon')
          amplitude.flush()
        })
        return amplitude
      })
    : undefined

/** Reports a named event. Does nothing where analytics are off. The SDK adds the page's domain and path. */
export function track(event: string, properties?: Record<string, string>) {
  // An ad blocker can stop the SDK from loading; the page must not notice.
  sdk?.then(amplitude => amplitude.track(event, properties)).catch(() => {})
}

function trackInstallCopy(text: string, method: 'button' | 'selection') {
  const tool = INSTALL_COMMANDS.find(([, pattern]) => pattern.test(text))?.[0]
  if (tool) track('Install Command Copied', { tool, method })
}

/** Starts the events that can come from any page. Call once per page. */
export function trackPageActions() {
  document.addEventListener('click', event => {
    if (!(event.target instanceof Element)) return

    // Expressive Code's copy button keeps the code in data-code, with DEL
    // characters where the line breaks were.
    const copy = event.target.closest<HTMLElement>('.expressive-code .copy button')
    if (copy) trackInstallCopy((copy.dataset.code ?? '').replaceAll('\x7f', '\n'), 'button')

    const link = event.target.closest<HTMLAnchorElement>('a[href]')
    if (link?.hostname === 'github.com' && `${link.pathname}/`.startsWith(`${REPO_PATH}/`)) {
      track('GitHub Clicked', { link_url: link.origin + link.pathname })
    }
  })
  document.addEventListener('copy', () => {
    const selection = getSelection()
    const node = selection?.anchorNode
    const element = node instanceof Element ? node : node?.parentElement
    // Without clipboard access the copy button copies from a hidden element it
    // adds to <body>. The click above counted that one already.
    if (element?.closest('main')) trackInstallCopy(String(selection), 'selection')
  })
}
