// Tests for the release-notes parser that the Changelog page and
// CHANGELOG.md share. Plain node:test, no packages to install:
//   node --test docs/src/utils/release-notes.test.mjs
// CI runs it in baseline-tests (.github/workflows/test.yml).
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { changelogMarkdown, normalize, splitNotes } from './release-notes.mjs'

// The shape of a security release's notes (v0.7.14): a lead with its own
// "### Security advisories" part that ends in a list, then the highlights.
// GitHub's web editor saves CRLF line ends.
const securityNotes = [
  '## Features in v9.9.9',
  '',
  '> **A security release.**',
  '',
  '### Security advisories',
  '',
  'This release fixes these:',
  '',
  '- [ADV-1](https://example.com/adv-1): one.',
  '- [ADV-2](https://example.com/adv-2): two.',
  '',
  '### Highlights',
  '',
  '- **A fix.** Text.',
  '- **Another fix.** Text.',
  '',
  '---',
  '',
  '### A detail',
  '',
  'Detail text.',
  '',
  '### Upgrade notes',
  '',
  '- **Upgrade.**',
  '',
  "## What's Changed",
  '* a pull request',
].join('\r\n')

test('a sub-heading in the lead becomes a bold line', () => {
  const { intro } = splitNotes(securityNotes)
  assert.doesNotMatch(intro, /^#/m)
  assert.match(intro, /^\*\*Security advisories\*\*$/m)
  assert.match(intro, /\[ADV-2\]\(https:\/\/example\.com\/adv-2\)/)
})

test('after such a lead the highlights have a label, so the two lists stay apart', () => {
  const notes = splitNotes(securityNotes)
  assert.equal(notes.highlights, '**Highlights**\n\n- **A fix.** Text.\n- **Another fix.** Text.')
  // In CHANGELOG.md a blank line alone would not end the advisory list: the
  // label is the line that does.
  const md = changelogMarkdown(normalize([release('v9.9.9', securityNotes)]))
  assert.ok(
    md.includes('- [ADV-2](https://example.com/adv-2): two.\n\n**Highlights**\n\n- **A fix.** Text.'),
    'the advisory list runs into the highlights'
  )
  assert.doesNotMatch(md, /^### Security advisories/m)
})

test('the detail sections and the pull request list stay out, the upgrade notes stay in', () => {
  const notes = splitNotes(securityNotes)
  assert.doesNotMatch(JSON.stringify(notes), /Detail text|a pull request/)
  assert.equal(notes.upgrade, '- **Upgrade.**')
})

test('a plain lead gets no label', () => {
  const notes = splitNotes(['## Features in v1.0.0', '', 'Lead text.', '', '### Highlights', '', '- x'].join('\n'))
  assert.equal(notes.intro, 'Lead text.')
  assert.equal(notes.highlights, '- x')
})

test('notes without a Highlights heading keep their sub-headings as bold lines', () => {
  const notes = splitNotes(['## Features in v1.0.0', '', '- **A.** a', '', '### More', '', '- b'].join('\n'))
  assert.equal(notes.intro, '')
  assert.equal(notes.highlights, '- **A.** a\n\n**More**\n\n- b')
})

/** @param {string} tag @param {string} body */
function release(tag, body) {
  return {
    tag_name: tag,
    name: `${tag}: a release`,
    published_at: '2026-12-25T00:00:00Z',
    html_url: `https://example.com/${tag}`,
    body,
    prerelease: false,
  }
}
