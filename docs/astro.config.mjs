import { satteri } from '@astrojs/markdown-satteri'
import react from '@astrojs/react'
import starlight from '@astrojs/starlight'
import { defineConfig } from 'astro/config'
import mermaid from 'astro-mermaid'

export default defineConfig({
  // Pin GFM on the processor itself. Under the old remark pipeline .mdx pages
  // only got pipe tables when `gfm: true` was set explicitly, so they shipped
  // raw `| ... |` while .md pages looked fine. Astro 7 deprecated
  // `markdown.gfm` in favour of processor features; Sätteri defaults GFM on
  // today, but stating it here keeps a default flip from bringing that back.
  // @astrojs/mdx reads `features.gfm` from this processor, and Starlight adds
  // its own plugins to the same instance.
  markdown: {
    processor: satteri({ features: { gfm: true } }),
  },
  // The production docs live at microvm.aerol.ai. Cloudflare's build does
  // not set PUBLIC_SITE_URL, so a localhost fallback put http://localhost:4321
  // in every canonical link, og:url and the sitemap. Previews can still
  // override it.
  site: process.env.PUBLIC_SITE_URL || 'https://microvm.aerol.ai',
  base: process.env.PUBLIC_BASE_PATH || '/',
  outDir: './dist',
  redirects: {
    '/': '/introduction',
    // snapshots.mdx was merged into images-and-snapshots.mdx; keep old links working.
    '/snapshots': '/images-and-snapshots',
    // serverless.mdx was renamed to ghost-sandboxes.mdx.
    '/serverless': '/ghost-sandboxes',
    // The four networking pages were merged into network-access and advanced-network-rules.
    '/network-isolation': '/network-access',
    '/egress-domain-filtering': '/network-access',
    '/egress-profiles-and-learn-mode': '/advanced-network-rules',
    '/egress-rules-and-inspection': '/advanced-network-rules',
    // preview.mdx and port-allowlist.mdx were merged into public-urls.mdx.
    '/preview': '/public-urls',
    '/port-allowlist': '/public-urls',
    '/comparison': '/aerolvm-vs-daytona-vs-e2b',
    // enterprise/access-control.mdx was renamed to enterprise/sso.mdx.
    '/enterprise/access-control': '/enterprise/sso',
    // The cluster guide became the pages under /cluster/: the overview, then
    // the step-by-step build that cluster-setup.mdx held.
    '/getting-started/cluster-setup': '/cluster',
    '/cluster-setup': '/cluster/create',
    // The three Kubernetes pages became the guide under /kubernetes/.
    '/kubernetes-cluster': '/kubernetes/production',
    '/kubernetes-api': '/kubernetes/kubectl',
  },
  integrations: [
    // Must precede starlight() so it rewrites ```mermaid fenced blocks into
    // rendered diagrams before Starlight's Shiki highlighter treats them as
    // plain code. autoTheme follows the site's light/dark toggle.
    mermaid({
      theme: 'default',
      autoTheme: true,
    }),
    // React islands for interactive diagrams (React Flow), such as the
    // security diagram on the introduction page.
    react(),
    starlight({
      title: 'AerolVM',
      favicon: '/favicon.svg',
      social: [
        {
          icon: 'github',
          label: 'GitHub',
          href: 'https://github.com/aerol-ai/microvm',
        },
      ],
      // Starlight appends the file path from the project root
      // (src/content/docs/...), so the base stops at the docs/ folder.
      editLink: {
        baseUrl: 'https://github.com/aerol-ai/microvm/blob/main/docs/',
      },
      tableOfContents: {
        minHeadingLevel: 2,
        maxHeadingLevel: 4,
      },
      customCss: ['./src/fonts/font-face.css', './src/styles/style.scss'],
      components: {
        Footer: './src/components/Footer.astro',
        MarkdownContent: './src/components/MarkdownContent.astro',
        Pagination: './src/components/Pagination.astro',
        Header: './src/components/Header.astro',
        PageSidebar: './src/components/PageSidebar.astro',
        PageFrame: './src/components/PageFrame.astro',
        Sidebar: './src/components/Sidebar.astro',
        TwoColumnContent: './src/components/TwoColumnContent.astro',
        TableOfContents: './src/components/TableOfContents.astro',
        MobileMenuToggle: './src/components/MobileMenuToggle.astro',
        ContentPanel: './src/components/ContentPanel.astro',
        PageTitle: './src/components/PageTitle.astro',
        Hero: './src/components/Hero.astro',
        ThemeProvider: './src/components/ThemeProvider.astro',
        ThemeSelect: './src/components/ThemeSelect.astro',
        Head: './src/components/Head.astro',
        EditLink: './src/components/EditLink.astro',
        ExploreMore: './src/components/ExploreMore.astro',
      },
    }),
  ],
})
