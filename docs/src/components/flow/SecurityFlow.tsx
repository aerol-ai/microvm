// The security diagram on the introduction page, drawn with React Flow.
// It reads like the Mermaid charts elsewhere in the docs (boxes, groups and
// labelled arrows), but uses the site's own colors in both themes, lets
// readers drag boxes, zoom and go full screen, and switches to a one-column
// layout on narrow screens instead of shrinking the text.
//
// Every box repeats a claim the page's bullets make and link to. Keep the
// two in step when either changes.
import {
  Background,
  BaseEdge,
  ControlButton,
  Controls,
  EdgeLabelRenderer,
  Handle,
  MarkerType,
  Position,
  ReactFlow,
  getSmoothStepPath,
  type Edge,
  type EdgeProps,
  type Node,
  type NodeProps,
  type ReactFlowInstance,
} from '@xyflow/react'
import { useEffect, useRef, useState, type CSSProperties } from 'react'
import '@xyflow/react/dist/base.css'
import './flow.css'

type Card = { id: string; name: string; detail: string; tag?: string }
type Group = {
  id: string
  step?: number
  title: string
  note: string
  accent: string
  cards: Card[]
  dashed?: boolean
}

const callers: Group = {
  id: 'callers',
  step: 1,
  title: 'Who can call in',
  note: 'Every caller proves who they are',
  accent: 'var(--blue-link)',
  cards: [
    { id: 'app', name: 'Your app or AI agent', detail: 'An API token with one role' },
    { id: 'people', name: 'Your people', detail: 'Single sign-on with Okta, Entra ID or Google' },
    { id: 'visitors', name: 'Visitors and SSH users', detail: "Only ports you shared, or that sandbox's own SSH key" },
  ],
}

const server: Group = {
  id: 'server',
  step: 2,
  title: 'AerolVM server',
  note: 'Can run with no root rights',
  accent: 'var(--hover-color)',
  cards: [
    { id: 'api', name: 'API', detail: 'Checks every caller and their role' },
    { id: 'secrets', name: 'Sealed secrets', detail: 'AES-256-GCM, never stored in plain text' },
    { id: 'audit', name: 'Audit log', detail: 'Hash-chained, checked at every start' },
  ],
}

const yours: Group = {
  id: 'yours',
  title: 'Kept in your hands',
  note: '',
  accent: 'var(--secondary-text-color)',
  dashed: true,
  cards: [
    { id: 'kms', name: 'Your key store', detail: "Vault, OpenBao, an HSM or AWS KMS unlocks the server's key" },
    { id: 'witness', name: 'Locked S3 bucket', detail: 'Audit fingerprints the server cannot change' },
    { id: 'siem', name: 'Your SIEM', detail: 'Gets every audit record' },
    { id: 'peers', name: 'Other cluster servers', detail: 'Talk over mutual TLS' },
  ],
}

const walls: Group = {
  id: 'walls',
  step: 3,
  title: 'One wall per sandbox',
  note: 'No public address until you share a port',
  accent: 'var(--orange-code-text)',
  cards: [
    { id: 'container', name: 'Container', detail: 'Namespaces and a system-call filter' },
    { id: 'gvisor', name: 'gVisor', detail: 'Its own kernel, in user space' },
    { id: 'firecracker', name: 'Firecracker', detail: 'Its own Linux kernel, kept apart by KVM or AWS Nitro', tag: 'Strongest' },
    { id: 'light', name: 'WASM and V8 isolate', detail: 'A locked-down engine with no direct system calls' },
  ],
}

const filter: Group = {
  id: 'filter',
  step: 4,
  title: 'Network filter',
  note: 'On every way out',
  accent: 'var(--system-error)',
  cards: [
    { id: 'blocked', name: 'Always blocked', detail: 'The cloud metadata service and the server itself', tag: 'Always' },
    { id: 'policy', name: 'Your policy', detail: 'Block everything, or allow only the sites you list', tag: 'You set it' },
    { id: 'inject', name: 'Inject rules', detail: 'The real API key is added outside the sandbox', tag: 'Optional' },
  ],
}

// Layout constants, in diagram pixels.
const HEAD = 48 // a group's title row
const HEAD_STACKED = 66 // the title row with the note on its own line
const PAD = 16 // a group's inner padding
const GAP = 12 // between cards
const STEP = 72 // between groups, room for an arrow label

// A card's height from its text. Overestimating a little is safer than
// clipping: the widths are fixed, so a long line wraps instead of growing.
function cardHeight(card: Card, width: number): number {
  const inner = width - 26
  const titleLines = Math.ceil((card.name.length * 7.9) / inner)
  const detailLines = Math.ceil((card.detail.length * 6.9) / inner)
  return 14 + (card.tag ? 24 : 0) + titleLines * 19 + 3 + detailLines * 18 + 12
}

type CardData = { card: Card; accent: string; dashed: boolean }
type GroupData = { group: Group; leftHandleTop?: number; stacked?: boolean }
type Placed = { nodes: Node[]; height: number }

// Places a group and its cards in a grid of `cols` columns. Cards in one row
// share the tallest card's height, so rows line up.
function placeGroup(group: Group, x: number, y: number, width: number, cols: number, parentId?: string): Placed {
  const cardWidth = (width - 2 * PAD - (cols - 1) * GAP) / cols
  // On a narrow layout the note gets its own line instead of being cut off.
  const stacked = cols === 1 && !!group.note
  const nodes: Node[] = []
  let rowY = stacked ? HEAD_STACKED : HEAD
  for (let i = 0; i < group.cards.length; i += cols) {
    const row = group.cards.slice(i, i + cols)
    const rowHeight = Math.max(...row.map(card => cardHeight(card, cardWidth)))
    row.forEach((card, j) => {
      nodes.push({
        id: card.id,
        type: 'card',
        parentId: group.id,
        extent: 'parent',
        position: { x: PAD + j * (cardWidth + GAP), y: rowY },
        width: cardWidth,
        height: rowHeight,
        data: { card, accent: group.accent, dashed: !!group.dashed } satisfies CardData,
      })
    })
    rowY += rowHeight + GAP
  }
  const height = rowY - GAP + PAD
  const groupNode: Node = {
    id: group.id,
    type: 'layer',
    position: { x, y },
    width,
    height,
    data: { group, stacked } satisfies GroupData,
    ...(parentId ? { parentId, extent: 'parent' as const } : {}),
  }
  return { nodes: [groupNode, ...nodes], height }
}

type Layout = { nodes: Node[]; edges: Edge[]; width: number; height: number }

const arrow = { type: MarkerType.ArrowClosed, color: 'var(--secondary-text-color)', width: 18, height: 18 }

function flowEdges(withYours: boolean): Edge[] {
  const edges: Edge[] = [
    { id: 'e-callers', source: 'callers', target: 'server', data: { label: 'HTTPS' } },
    { id: 'e-server', source: 'server', target: 'walls', data: { label: 'A separate token for each sandbox' } },
    { id: 'e-walls', source: 'walls', target: 'filter', animated: true, data: { label: 'Every outbound request' } },
    { id: 'e-filter', source: 'filter', target: 'internet', data: { label: 'Only the sites you allow' } },
  ]
  if (withYours) {
    edges.push({
      id: 'e-yours',
      source: 'server',
      sourceHandle: 'right',
      target: 'yours',
      targetHandle: 'left',
      data: { dashed: true },
      markerStart: arrow,
    })
  }
  return edges.map(edge => ({ ...edge, type: 'labelled', markerEnd: arrow }))
}

// Wide screens: the four layers in one column, with what the customer keeps
// in a column beside the server.
function wideLayout(): Layout {
  const mainWidth = 572
  const out: Node[] = []
  let y = 0
  const add = (group: Group, cols: number) => {
    const placed = placeGroup(group, 0, y, mainWidth, cols)
    out.push(...placed.nodes)
    const top = y
    y += placed.height + STEP
    return { top, height: placed.height }
  }
  add(callers, 3)
  const srv = add(server, 3)
  add(walls, 2)
  add(filter, 3)
  const internetY = y - STEP + 64
  out.push({ id: 'internet', type: 'end', position: { x: mainWidth / 2 - 84, y: internetY }, width: 168, height: 40, data: {} })

  const side = placeGroup(yours, mainWidth + 48, srv.top, 208, 1)
  const sideGroup = side.nodes[0]
  sideGroup.data = { group: yours, leftHandleTop: srv.height / 2, stacked: false } satisfies GroupData
  out.push(...side.nodes)
  return { nodes: out, edges: flowEdges(true), width: mainWidth + 48 + 208, height: internetY + 40 }
}

// Narrow screens: one column, one card per row, and what the customer keeps
// nested inside the server group so no arrow has to cross another.
function narrowLayout(): Layout {
  const width = 300
  const out: Node[] = []
  let y = 0
  for (const group of [callers, server, walls, filter]) {
    const placed = placeGroup(group, 0, y, width, 1)
    let height = placed.height
    if (group === server) {
      const inner = placeGroup(yours, PAD, height - PAD + 6, width - 2 * PAD, 1, server.id)
      height += inner.height + 6
      placed.nodes[0].height = height
      out.push(...placed.nodes, ...inner.nodes)
    } else {
      out.push(...placed.nodes)
    }
    y += height + STEP
  }
  const internetY = y - STEP + 64
  out.push({ id: 'internet', type: 'end', position: { x: width / 2 - 84, y: internetY }, width: 168, height: 40, data: {} })
  return { nodes: out, edges: flowEdges(false), width, height: internetY + 40 }
}

const hidden = { opacity: 0, pointerEvents: 'none' as const }

function LayerNode({ data }: NodeProps<Node<GroupData>>) {
  const { group, leftHandleTop, stacked } = data
  return (
    <div
      className={`sf-layer${group.dashed ? ' sf-layer--dashed' : ''}${stacked ? ' sf-layer--stacked' : ''}`}
      style={{ '--accent': group.accent } as CSSProperties}
    >
      <div className="sf-layer__head">
        {group.step && <span className="sf-layer__step">{group.step}</span>}
        <span className="sf-layer__title">{group.title}</span>
        {group.note && <span className="sf-layer__note">{group.note}</span>}
      </div>
      <Handle type="target" position={Position.Top} style={hidden} isConnectable={false} />
      <Handle type="source" position={Position.Bottom} style={hidden} isConnectable={false} />
      <Handle id="right" type="source" position={Position.Right} style={hidden} isConnectable={false} />
      <Handle
        id="left"
        type="target"
        position={Position.Left}
        style={{ ...hidden, ...(leftHandleTop ? { top: leftHandleTop } : {}) }}
        isConnectable={false}
      />
    </div>
  )
}

function CardNode({ data }: NodeProps<Node<CardData>>) {
  const { card, accent, dashed } = data
  return (
    <div className={`sf-card${dashed ? ' sf-card--dashed' : ''}`} style={{ '--accent': accent } as CSSProperties}>
      {card.tag && <span className="sf-card__tag">{card.tag}</span>}
      <span className="sf-card__name">{card.name}</span>
      <span className="sf-card__detail">{card.detail}</span>
    </div>
  )
}

function EndNode() {
  return (
    <div className="sf-end">
      <Handle type="target" position={Position.Top} style={hidden} isConnectable={false} />
      The internet
    </div>
  )
}

type EdgeData = { label?: string; dashed?: boolean }

function LabelledEdge({ id, sourceX, sourceY, targetX, targetY, sourcePosition, targetPosition, markerEnd, markerStart, data }: EdgeProps<Edge<EdgeData>>) {
  const [path, labelX, labelY] = getSmoothStepPath({ sourceX, sourceY, targetX, targetY, sourcePosition, targetPosition, borderRadius: 12 })
  return (
    <>
      <BaseEdge
        id={id}
        path={path}
        markerEnd={markerEnd}
        markerStart={markerStart}
        className={data?.dashed ? 'sf-edge sf-edge--dashed' : 'sf-edge'}
      />
      {data?.label && (
        <EdgeLabelRenderer>
          <div className="sf-edge__label nodrag nopan" style={{ transform: `translate(-50%, -50%) translate(${labelX}px, ${labelY}px)` }}>
            {data.label}
          </div>
        </EdgeLabelRenderer>
      )}
    </>
  )
}

const nodeTypes = { layer: LayerNode, card: CardNode, end: EndNode }
const edgeTypes = { labelled: LabelledEdge }
// Room around the diagram, in screen pixels; MARGIN keeps the frame's
// aspect ratio in step with it.
const MARGIN = 20
const fitOptions = { padding: `${MARGIN}px` as const }

// Below this width the wide layout's text gets too small to read.
const NARROW_BELOW = 600

export default function SecurityFlow() {
  const wrapRef = useRef<HTMLDivElement>(null)
  const flowRef = useRef<ReactFlowInstance | null>(null)
  const [narrow, setNarrow] = useState(false)
  const [fineMouse, setFineMouse] = useState(false)
  const [fullScreen, setFullScreen] = useState(false)
  const layout = narrow ? narrowLayout() : wideLayout()

  useEffect(() => {
    setFineMouse(window.matchMedia('(pointer: fine)').matches)
    const wrap = wrapRef.current
    if (!wrap) return
    const observer = new ResizeObserver(([entry]) => {
      setNarrow(entry.contentRect.width < NARROW_BELOW && !document.fullscreenElement)
      requestAnimationFrame(() => flowRef.current?.fitView(fitOptions))
    })
    observer.observe(wrap)
    const onFullScreen = () => setFullScreen(document.fullscreenElement === wrap)
    document.addEventListener('fullscreenchange', onFullScreen)
    return () => {
      observer.disconnect()
      document.removeEventListener('fullscreenchange', onFullScreen)
    }
  }, [])

  const toggleFullScreen = () => {
    if (document.fullscreenElement) void document.exitFullscreen()
    else void wrapRef.current?.requestFullscreen()
  }

  // Touch screens keep the page scrolling: no dragging or panning there.
  // In full screen, mouse and touch can both pan and zoom.
  const canMove = fineMouse || fullScreen
  return (
    <figure
      ref={wrapRef}
      className="not-content sf-wrap"
      style={{ aspectRatio: fullScreen ? undefined : `${layout.width + 2 * MARGIN} / ${layout.height + 2 * MARGIN}` }}
      aria-label="AerolVM's security layers: who can call in, the server, one wall per sandbox, and the network filter"
    >
      <ReactFlow
        key={narrow ? 'narrow' : 'wide'}
        defaultNodes={layout.nodes}
        defaultEdges={layout.edges}
        nodeTypes={nodeTypes}
        edgeTypes={edgeTypes}
        onInit={instance => {
          flowRef.current = instance
        }}
        fitView
        fitViewOptions={fitOptions}
        minZoom={0.2}
        maxZoom={2}
        nodesDraggable={canMove}
        nodesConnectable={false}
        elementsSelectable={false}
        panOnDrag={canMove}
        zoomOnScroll={fullScreen}
        zoomOnPinch={fullScreen}
        zoomOnDoubleClick={false}
        preventScrolling={fullScreen}
      >
        <Background gap={20} size={1.2} />
        <Controls showInteractive={false} fitViewOptions={fitOptions} position={narrow ? 'bottom-left' : 'top-right'} orientation="horizontal">
          <ControlButton onClick={toggleFullScreen} title={fullScreen ? 'Leave full screen' : 'Full screen'} aria-label={fullScreen ? 'Leave full screen' : 'Full screen'}>
            <svg viewBox="0 0 24 24" aria-hidden="true">
              {fullScreen ? (
                <path className="sf-stroke" d="M4 14h6v6M20 10h-6V4M14 10l7-7M3 21l7-7" />
              ) : (
                <path className="sf-stroke" d="M14 4h6v6M10 20H4v-6M20 4l-7 7M4 20l7-7" />
              )}
            </svg>
          </ControlButton>
        </Controls>
      </ReactFlow>
    </figure>
  )
}
