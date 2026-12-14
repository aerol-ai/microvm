// The security flowchart on the introduction page, drawn with React Flow.
// It is laid out like a Mermaid flowchart: one box per component, arrows
// for how they talk to each other, and grey boxes for groups. It uses only
// the site's neutral colors, so it matches both themes, and readers can
// drag boxes, zoom and open it full screen. Phones get their own narrow,
// tall layout with larger text instead of a shrunken copy of the wide one.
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
import { useEffect, useRef, useState } from 'react'
import '@xyflow/react/dist/base.css'
import './flow.css'

// What each box says. `yours` marks systems the customer runs, drawn with a
// dashed border; `blocked` marks places a sandbox can never reach.
type Kind = 'plain' | 'yours' | 'blocked'
type Content = { title: string; detail: string; kind?: Kind }

const content: Record<string, Content> = {
  callers: { title: 'Your apps and people', detail: 'API token or company SSO' },
  kms: { title: 'Your key store', detail: 'Vault, OpenBao, HSM or AWS KMS', kind: 'yours' },
  audit: { title: 'Audit log', detail: 'Hash-chained, checked at every start' },
  api: { title: 'API', detail: 'Checks every call and its role' },
  secrets: { title: 'Sealed secrets', detail: 'AES-256-GCM, never in plain text' },
  witness: { title: 'Locked S3 bucket', detail: "Fingerprints the server can't change", kind: 'yours' },
  siem: { title: 'Your SIEM', detail: 'Gets every audit record', kind: 'yours' },
  sandbox: { title: 'Untrusted code', detail: 'In a container, gVisor, or a Firecracker VM on KVM or AWS Nitro' },
  visitors: { title: 'Visitors', detail: 'Only ports you shared' },
  blocked: { title: 'Cloud metadata service', detail: 'Always blocked, and so is the server', kind: 'blocked' },
  filter: { title: 'Network filter', detail: 'Your allow list, plus inject rules' },
}

// A box's height from its text, at a font scale `k` (phones use larger text).
function boxHeight(id: string, width: number, k: number): number {
  const { title, detail } = content[id]
  const inner = width - 28
  const titleLines = Math.ceil((title.length * 7.9 * k) / inner)
  const detailLines = Math.ceil((detail.length * 6.6 * k) / inner)
  return Math.round(13 + titleLines * 19 * k + 3 + detailLines * 17 * k + 13)
}

type Place = { id: string; x: number; y: number; w: number; h: number; parent?: string }
type Group = { id: string; title: string; x: number; y: number; w: number; h: number }
type EdgeData = { label?: string; dashed?: boolean; blocked?: boolean; offset?: number; labelX?: number; labelY?: number }
type Layout = {
  places: Place[]
  groups: Group[]
  internet: { x: number; y: number; w: number; h: number }
  edges: Edge<EdgeData>[]
  bounds: { w: number; h: number }
  k: number
  margin: number
}

// Lays out a row of boxes at one y. They share the tallest box's height, so
// arrows between them run straight. Returns the row's height.
function row(places: Place[], y: number, k: number, boxes: { id: string; x: number; w: number; parent?: string }[]): number {
  const h = Math.max(...boxes.map(b => boxHeight(b.id, b.w, k)))
  for (const b of boxes) places.push({ ...b, y, h })
  return h
}

const e = (id: string, source: string, sourceHandle: string, target: string, targetHandle: string, data: EdgeData = {}): Edge<EdgeData> => ({
  id,
  source,
  sourceHandle,
  target,
  targetHandle,
  data,
})

// Wide screens: three columns, the server's parts side by side.
function wideLayout(): Layout {
  const k = 1
  const places: Place[] = []
  row(places, 0, k, [
    { id: 'callers', x: 240, w: 200 },
    { id: 'kms', x: 480, w: 200 },
  ])
  row(places, 206, k, [
    { id: 'audit', x: 0, w: 200, parent: 'server' },
    { id: 'api', x: 240, w: 200, parent: 'server' },
    { id: 'secrets', x: 480, w: 200, parent: 'server' },
  ])
  row(places, 370, k, [{ id: 'witness', x: 0, w: 200 }])
  row(places, 506, k, [
    { id: 'siem', x: 0, w: 200 },
    { id: 'sandbox', x: 240, w: 200, parent: 'wall' },
    { id: 'visitors', x: 510, w: 170 },
  ])
  row(places, 756, k, [
    { id: 'blocked', x: 0, w: 196 },
    { id: 'filter', x: 240, w: 200 },
  ])
  const groups: Group[] = [
    { id: 'server', title: 'AerolVM server, can run without root', x: -16, y: 162, w: 712, h: 0 },
    { id: 'wall', title: 'Runtime wall', x: 218, y: 462, w: 244, h: 0 },
  ]
  const internet = { x: 256, y: 920, w: 168, h: 42 }
  const edges = [
    e('callers-api', 'callers', 'b', 'api', 't', { label: 'HTTPS' }),
    e('kms-secrets', 'kms', 'b', 'secrets', 't', { label: "Unlocks the server's key", dashed: true }),
    e('api-secrets', 'api', 'rs', 'secrets', 'lt'),
    e('api-audit', 'api', 'ls', 'audit', 'rt'),
    e('audit-witness', 'audit', 'b', 'witness', 't', { label: 'Fingerprints', dashed: true }),
    e('audit-siem', 'audit', 'ls', 'siem', 'lt', { dashed: true, offset: 40 }),
    e('api-sandbox', 'api', 'b', 'sandbox', 't', { label: 'A separate token for each sandbox' }),
    e('visitors-sandbox', 'visitors', 'ls', 'sandbox', 'rt'),
    e('sandbox-filter', 'sandbox', 'b', 'filter', 't', { label: 'Every outbound request' }),
    e('filter-blocked', 'filter', 'ls', 'blocked', 'rt', { dashed: true, blocked: true }),
    e('filter-internet', 'filter', 'b', 'internet', 't', { label: 'Allowed sites, with the real API key added' }),
  ]
  return { places, groups, internet, edges, bounds: { w: 760, h: internet.y + internet.h }, k, margin: 20 }
}

// Phones: two narrow columns around one spine (apps, API, code, filter),
// larger text, and every label placed in open space between rows.
function phoneLayout(): Layout {
  const k = 1.1
  const L = 0 // left column
  const R = 156 // right column
  const SIDE = 132 // side box width
  const MID = 44 // left edge of a spine box 200 wide; the spine runs at x 144
  const places: Place[] = []
  let y = 0
  const callersH = row(places, y, k, [{ id: 'callers', x: MID, w: 200 }])
  const httpsY = callersH + 32
  const serverY = callersH + 64
  const apiY = serverY + 44
  const apiH = row(places, apiY, k, [{ id: 'api', x: 74, w: 140, parent: 'server' }])
  const partsY = apiY + apiH + 40
  const partsH = row(places, partsY, k, [
    { id: 'audit', x: L, w: SIDE, parent: 'server' },
    { id: 'secrets', x: R, w: SIDE, parent: 'server' },
  ])
  const serverBottom = partsY + partsH + 16
  const outY = serverBottom + 60
  const outH = row(places, outY, k, [
    { id: 'witness', x: L, w: SIDE },
    { id: 'kms', x: R, w: SIDE },
  ])
  const sideY = outY + outH + 28
  const sideH = row(places, sideY, k, [
    { id: 'siem', x: L, w: SIDE },
    { id: 'visitors', x: R, w: SIDE },
  ])
  const wallY = sideY + sideH + 64
  const sandboxY = wallY + 40
  const sandboxH = row(places, sandboxY, k, [{ id: 'sandbox', x: MID, w: 200, parent: 'wall' }])
  const wallBottom = sandboxY + sandboxH + 14
  const filterY = wallBottom + 64
  const filterH = row(places, filterY, k, [{ id: 'filter', x: MID, w: 200 }])
  const endY = filterY + filterH + 72
  const blockedH = row(places, endY, k, [{ id: 'blocked', x: L, w: SIDE }])
  y = endY + blockedH

  const groups: Group[] = [
    { id: 'server', title: 'AerolVM server', x: -12, y: serverY, w: 312, h: 0 },
    { id: 'wall', title: 'Runtime wall', x: MID - 12, y: wallY, w: 224, h: 0 },
  ]
  const internet = { x: R, y: endY + 16, w: SIDE, h: 40 }
  const between = (top: number, bottom: number) => (top + bottom) / 2
  const edges = [
    e('callers-api', 'callers', 'b', 'api', 't', { label: 'HTTPS', labelY: httpsY }),
    e('api-audit', 'api', 'bl', 'audit', 't'),
    e('api-secrets', 'api', 'br', 'secrets', 't'),
    e('kms-secrets', 'kms', 'ts', 'secrets', 'bt', { label: 'Unlocks the key', dashed: true, labelY: between(serverBottom, outY) }),
    e('audit-witness', 'audit', 'b', 'witness', 't', { label: 'Fingerprints', dashed: true, labelY: between(serverBottom, outY) }),
    e('audit-siem', 'audit', 'ls', 'siem', 'lt', { dashed: true, offset: 28 }),
    e('api-sandbox', 'api', 'b', 'sandbox', 't', { label: 'A separate token for each sandbox', labelY: between(sideY + sideH, wallY) }),
    e('visitors-sandbox', 'visitors', 'rs', 'sandbox', 'rt', { offset: 16 }),
    e('sandbox-filter', 'sandbox', 'b', 'filter', 't', { label: 'Every outbound request', labelY: between(wallBottom, filterY) }),
    e('filter-blocked', 'filter', 'bl', 'blocked', 't', { dashed: true, blocked: true }),
    e('filter-internet', 'filter', 'br', 'internet', 't', { label: 'Allowed sites', labelX: R + SIDE / 2, labelY: endY - 4 }),
  ]
  return { places, groups, internet, edges, bounds: { w: 352, h: Math.max(y, internet.y + internet.h) }, k, margin: 12 }
}

type BoxData = { id: string }
type GroupData = { title: string }

function toFlow(layout: Layout): { nodes: Node[]; edges: Edge<EdgeData>[] } {
  // A group grows to hold its boxes, with its title on top.
  const groupNodes: Node[] = layout.groups.map(group => {
    const inside = layout.places.filter(p => p.parent === group.id)
    const bottom = Math.max(...inside.map(p => p.y + p.h))
    return {
      id: group.id,
      type: 'cluster',
      position: { x: group.x, y: group.y },
      width: group.w,
      height: bottom - group.y + 16,
      draggable: false,
      data: { title: group.title } satisfies GroupData,
    }
  })
  const boxNodes: Node[] = layout.places.map(place => {
    const parent = layout.groups.find(g => g.id === place.parent)
    return {
      id: place.id,
      type: 'box',
      position: parent ? { x: place.x - parent.x, y: place.y - parent.y } : { x: place.x, y: place.y },
      width: place.w,
      height: place.h,
      data: { id: place.id } satisfies BoxData,
      ...(parent ? { parentId: parent.id, extent: 'parent' as const } : {}),
    }
  })
  const { internet } = layout
  const end: Node = { id: 'internet', type: 'end', position: { x: internet.x, y: internet.y }, width: internet.w, height: internet.h, data: {} }
  const edges = layout.edges.map(edge => ({ ...edge, type: 'flow', ...(edge.data?.blocked ? {} : { markerEnd: arrow }) }))
  return { nodes: [...groupNodes, ...boxNodes, end], edges }
}

const arrow = { type: MarkerType.ArrowClosed, color: 'var(--secondary-text-color)', width: 16, height: 16 }
const hidden = { opacity: 0, pointerEvents: 'none' as const }

// Handles are named by side and type: t(op), b(ottom), l(eft), r(ight),
// with "s" for source and "t" for target on the sides that need both.
// bl and br leave the bottom at a quarter and three quarters across.
function Handles() {
  return (
    <>
      <Handle id="t" type="target" position={Position.Top} style={hidden} isConnectable={false} />
      <Handle id="ts" type="source" position={Position.Top} style={hidden} isConnectable={false} />
      <Handle id="b" type="source" position={Position.Bottom} style={hidden} isConnectable={false} />
      <Handle id="bt" type="target" position={Position.Bottom} style={hidden} isConnectable={false} />
      <Handle id="bl" type="source" position={Position.Bottom} style={{ ...hidden, left: '25%' }} isConnectable={false} />
      <Handle id="br" type="source" position={Position.Bottom} style={{ ...hidden, left: '75%' }} isConnectable={false} />
      <Handle id="ls" type="source" position={Position.Left} style={hidden} isConnectable={false} />
      <Handle id="lt" type="target" position={Position.Left} style={hidden} isConnectable={false} />
      <Handle id="rs" type="source" position={Position.Right} style={hidden} isConnectable={false} />
      <Handle id="rt" type="target" position={Position.Right} style={hidden} isConnectable={false} />
    </>
  )
}

function BoxNode({ data }: NodeProps<Node<BoxData>>) {
  const box = content[data.id]
  return (
    <div className={`sf-box sf-box--${box.kind ?? 'plain'}`}>
      <span className="sf-box__title">{box.title}</span>
      <span className="sf-box__detail">{box.detail}</span>
      <Handles />
    </div>
  )
}

function GroupNode({ data }: NodeProps<Node<GroupData>>) {
  return (
    <div className="sf-group">
      <span className="sf-group__title">{data.title}</span>
    </div>
  )
}

function EndNode() {
  return (
    <div className="sf-end">
      <Handle id="t" type="target" position={Position.Top} style={hidden} isConnectable={false} />
      The internet
    </div>
  )
}

function FlowEdge({ id, sourceX, sourceY, targetX, targetY, sourcePosition, targetPosition, markerEnd, data }: EdgeProps<Edge<EdgeData>>) {
  const [path, midX, midY] = getSmoothStepPath({
    sourceX,
    sourceY,
    targetX,
    targetY,
    sourcePosition,
    targetPosition,
    borderRadius: 10,
    offset: data?.offset ?? 20,
  })
  const badge = data?.blocked ? '×' : data?.label
  const x = data?.labelX ?? midX
  const y = data?.labelY ?? midY
  return (
    <>
      <BaseEdge id={id} path={path} markerEnd={markerEnd} className={data?.dashed ? 'sf-edge sf-edge--dashed' : 'sf-edge'} />
      {badge && (
        <EdgeLabelRenderer>
          <div
            className={`${data?.blocked ? 'sf-edge__block' : 'sf-edge__label'} nodrag nopan`}
            style={{ transform: `translate(-50%, -50%) translate(${x}px, ${y}px)` }}
          >
            {badge}
          </div>
        </EdgeLabelRenderer>
      )}
    </>
  )
}

const nodeTypes = { box: BoxNode, cluster: GroupNode, end: EndNode }
const edgeTypes = { flow: FlowEdge }
const layouts = { wide: wideLayout(), phone: phoneLayout() }
const flows = { wide: toFlow(layouts.wide), phone: toFlow(layouts.phone) }

// Below this width the wide layout's text gets too small to read.
const PHONE_BELOW = 560

export default function SecurityFlow() {
  const wrapRef = useRef<HTMLDivElement>(null)
  const flowRef = useRef<ReactFlowInstance | null>(null)
  const [mode, setMode] = useState<'wide' | 'phone'>('wide')
  const [fineMouse, setFineMouse] = useState(false)
  const [fullScreen, setFullScreen] = useState(false)
  const layout = layouts[mode]
  const fitOptions = { padding: `${layout.margin}px` as const }
  // The resize callback reads the current mode without re-subscribing.
  const modeRef = useRef(mode)
  modeRef.current = mode

  useEffect(() => {
    setFineMouse(window.matchMedia('(pointer: fine)').matches)
    const wrap = wrapRef.current
    if (!wrap) return
    const observer = new ResizeObserver(([entry]) => {
      // Full screen keeps the layout it opened with.
      if (!document.fullscreenElement) setMode(entry.contentRect.width < PHONE_BELOW ? 'phone' : 'wide')
      requestAnimationFrame(() => flowRef.current?.fitView({ padding: `${layouts[modeRef.current].margin}px` }))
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
  const { w, h } = layout.bounds
  return (
    <figure
      ref={wrapRef}
      className={`not-content sf-wrap sf-wrap--${mode}`}
      style={{ aspectRatio: fullScreen ? undefined : `${w + 2 * layout.margin} / ${h + 2 * layout.margin}` }}
      aria-label="How AerolVM handles sandbox security: your apps call the API over HTTPS, the API starts untrusted code behind a runtime wall, and a network filter checks every outbound request"
    >
      <ReactFlow
        key={mode}
        defaultNodes={flows[mode].nodes}
        defaultEdges={flows[mode].edges}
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
        attributionPosition={mode === 'phone' ? 'top-right' : 'bottom-right'}
      >
        <Background gap={20} size={1} />
        <Controls
          showInteractive={false}
          fitViewOptions={fitOptions}
          position={mode === 'phone' ? 'bottom-right' : 'top-left'}
          orientation="horizontal"
        >
          <ControlButton
            onClick={toggleFullScreen}
            title={fullScreen ? 'Leave full screen' : 'Full screen'}
            aria-label={fullScreen ? 'Leave full screen' : 'Full screen'}
          >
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
