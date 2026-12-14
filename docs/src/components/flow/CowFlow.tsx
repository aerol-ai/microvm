// The flowchart in the CoW post: what every sandbox made from one template
// shares, and what it gets of its own. Plain data drawn by Flowchart.tsx.
import Flowchart, { edge, layoutKit, type BoxText, type Layout } from './Flowchart'

// The zero-width spaces let the file names wrap after the dot in narrow
// boxes, instead of running past the box's edge.
const text: Record<string, BoxText> = {
  memory: { title: 'snapshot.\u200bmemory', detail: "The booted VM's memory" },
  rootfs: { title: 'rootfs.ext4', detail: 'The root disk, never written' },
  saved: { title: 'snapshot.\u200boverlay', detail: 'The overlay disk, as it was saved' },
  mem: { title: 'Its memory', detail: 'Shared pages, plus its own copy of each page it wrote' },
  root: { title: 'Its / (overlayfs)', detail: 'Reads the shared disk. Every write goes to its overlay.' },
  overlay: { title: 'Its overlay disk', detail: 'Its own file. About 2 MiB of data at first.' },
  code: { title: 'Your code', detail: 'pip install, apt-get, files in /root' },
}

const between = (top: number, bottom: number) => (top + bottom) / 2

// Wide screens: the template's three files in a row, each above the part of
// a sandbox it becomes.
function wideLayout(): Layout {
  const k = 1
  const { places, row } = layoutKit(text, k)
  const [C0, C1, C2, W] = [0, 240, 480, 200]
  const tplY = 44
  const tplH = row(tplY, [
    { id: 'memory', x: C0, w: W, parent: 'template' },
    { id: 'rootfs', x: C1, w: W, parent: 'template' },
    { id: 'saved', x: C2, w: W, parent: 'template' },
  ])
  const tplBottom = tplY + tplH + 16
  const sbGroupY = tplBottom + 72
  const sbY = sbGroupY + 44
  const sbH = row(sbY, [
    { id: 'mem', x: C0, w: W, parent: 'sandbox' },
    { id: 'root', x: C1, w: W, parent: 'sandbox' },
    { id: 'overlay', x: C2, w: W, parent: 'sandbox' },
  ])
  const sbBottom = sbY + sbH + 16
  const codeY = sbBottom + 64
  const codeH = row(codeY, [{ id: 'code', x: C1, w: W }])
  const labelY = between(tplBottom, sbGroupY)
  return {
    places,
    groups: [
      { id: 'template', title: 'Template, saved once', x: -22, y: 0, w: C2 + W + 44 },
      { id: 'sandbox', title: 'Each sandbox made from it', x: -22, y: sbGroupY, w: C2 + W + 44 },
    ],
    edges: [
      edge('memory-mem', 'memory', 'b', 'mem', 't', { label: 'Mapped copy-on-write', labelY }),
      edge('rootfs-root', 'rootfs', 'b', 'root', 't', { label: 'Lower layer, read-only', labelY }),
      edge('saved-overlay', 'saved', 'b', 'overlay', 't', { label: 'Reflink or sparse copy', labelY }),
      edge('root-overlay', 'root', 'rs', 'overlay', 'lt'),
      edge('code-root', 'code', 'ts', 'root', 'bt', { label: 'Reads and writes anywhere', labelY: between(sbBottom, codeY) }),
    ],
    bounds: { w: C2 + W + 44, h: codeY + codeH },
    k,
    margin: 20,
  }
}

// Phones: the template's files in a left column, each beside the part of a
// sandbox it becomes, with what each arrow means in the boxes' text.
function phoneLayout(): Layout {
  const k = 1.1
  const { places, row } = layoutKit(text, k)
  const [L, R, W] = [0, 200, 140]
  const y1 = 44
  const h1 = row(y1, [
    { id: 'memory', x: L, w: W, parent: 'template' },
    { id: 'mem', x: R, w: W, parent: 'sandbox' },
  ])
  const y2 = y1 + h1 + 28
  const h2 = row(y2, [
    { id: 'rootfs', x: L, w: W, parent: 'template' },
    { id: 'root', x: R, w: W, parent: 'sandbox' },
  ])
  const y3 = y2 + h2 + 48
  const h3 = row(y3, [
    { id: 'saved', x: L, w: W, parent: 'template' },
    { id: 'overlay', x: R, w: W, parent: 'sandbox' },
  ])
  const bottom = y3 + h3 + 16
  const codeY = bottom + 56
  // Bottom left, where the zoom buttons (bottom right) cannot cover it.
  const codeH = row(codeY, [{ id: 'code', x: L, w: W }])
  return {
    places,
    groups: [
      { id: 'template', title: 'Template', x: L - 12, y: 0, w: W + 24 },
      { id: 'sandbox', title: 'Each sandbox', x: R - 12, y: 0, w: W + 24 },
    ],
    edges: [
      edge('memory-mem', 'memory', 'rs', 'mem', 'lt'),
      edge('rootfs-root', 'rootfs', 'rs', 'root', 'lt'),
      edge('saved-overlay', 'saved', 'rs', 'overlay', 'lt'),
      edge('root-overlay', 'root', 'b', 'overlay', 't', { label: 'Every write' }),
      edge('code-root', 'code', 'rs', 'root', 'rt', { offset: 14 }),
    ],
    bounds: { w: R + W + 30, h: codeY + codeH },
    k,
    margin: 12,
  }
}

const layouts = { wide: wideLayout(), phone: phoneLayout() }

export default function CowFlow() {
  return (
    <Flowchart
      text={text}
      layouts={layouts}
      label="Copy-on-write in AerolVM: every sandbox made from a template maps the template's memory copy-on-write, reads its root disk through an overlay, and writes only to its own small copy of the saved overlay disk."
    />
  )
}
