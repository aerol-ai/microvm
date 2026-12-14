// The security flowchart on the introduction page, drawn with React Flow.
// It is laid out like a Mermaid flowchart: one box per component, arrows
// for how they talk to each other, and grey boxes for groups. It uses only
// the site's neutral colors, so it matches both themes, and readers can
// drag boxes, zoom and open it full screen.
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

// A component in the chart. `yours` marks systems the customer runs, drawn
// with a dashed border; `blocked` marks places a sandbox can never reach.
type Kind = 'plain' | 'yours' | 'blocked'
type Box = { id: string; title: string; detail: string; x: number; w?: number; kind?: Kind; parent?: string }
type Group = { id: string; title: string; caption?: string; x: number; y: number; w: number }

const COL = [0, 240, 480] // left edge of each column
const W = 200 // a box's usual width

// Rows top to bottom. Boxes in one row share a height, so arrows between
// them run straight.
const rows: { y: number; boxes: Box[] }[] = [
  {
    y: 0,
    boxes: [
      { id: 'callers', title: 'Your apps and people', detail: 'API token or company SSO', x: COL[1] },
      { id: 'kms', title: 'Your key store', detail: 'Vault, OpenBao, HSM or AWS KMS', x: COL[2], kind: 'yours' },
    ],
  },
  {
    y: 206,
    boxes: [
      { id: 'audit', title: 'Audit log', detail: 'Hash-chained, checked at every start', x: COL[0], parent: 'server' },
      { id: 'api', title: 'API', detail: 'Checks every call and its role', x: COL[1], parent: 'server' },
      { id: 'secrets', title: 'Sealed secrets', detail: 'AES-256-GCM, never in plain text', x: COL[2], parent: 'server' },
    ],
  },
  {
    y: 370,
    boxes: [{ id: 'witness', title: 'Locked S3 bucket', detail: "Fingerprints the server can't change", x: COL[0], kind: 'yours' }],
  },
  {
    y: 506,
    boxes: [
      { id: 'siem', title: 'Your SIEM', detail: 'Gets every audit record', x: COL[0], kind: 'yours' },
      { id: 'sandbox', title: 'Untrusted code', detail: 'In a container, gVisor, or a Firecracker VM on KVM or AWS Nitro', x: COL[1], parent: 'wall' },
      { id: 'visitors', title: 'Visitors', detail: 'Only ports you shared', x: COL[2] + 30, w: 170 },
    ],
  },
  {
    y: 756,
    boxes: [
      { id: 'blocked', title: 'Cloud metadata service', detail: 'Always blocked, and so is the server', x: COL[0], w: 196, kind: 'blocked' },
      { id: 'filter', title: 'Network filter', detail: 'Your allow list, plus inject rules', x: COL[1] },
    ],
  },
]

const groups: Group[] = [
  { id: 'server', title: 'AerolVM server, can run without root', x: -16, y: 162, w: 712 },
  { id: 'wall', title: 'Runtime wall', x: COL[1] - 22, y: 462, w: W + 44 },
]

const internet = { id: 'internet', x: COL[1] + (W - 168) / 2, y: 920, w: 168, h: 42 }

function boxHeight(box: Box): number {
  const inner = (box.w ?? W) - 28
  const titleLines = Math.ceil((box.title.length * 7.9) / inner)
  const detailLines = Math.ceil((box.detail.length * 6.6) / inner)
  return 13 + titleLines * 19 + 3 + detailLines * 17 + 13
}

type BoxData = { box: Box }
type GroupData = { group: Group }

function buildNodes(): Node[] {
  const placed: { box: Box; y: number; h: number }[] = []
  for (const row of rows) {
    const h = Math.max(...row.boxes.map(boxHeight))
    for (const box of row.boxes) placed.push({ box, y: row.y, h })
  }
  // A group grows to hold its boxes, plus its title on top and caption below.
  const groupNodes: Node[] = groups.map(group => {
    const inside = placed.filter(p => p.box.parent === group.id)
    const bottom = Math.max(...inside.map(p => p.y + p.h))
    const height = bottom - group.y + (group.caption ? 54 : 20)
    return {
      id: group.id,
      type: 'cluster',
      position: { x: group.x, y: group.y },
      width: group.w,
      height,
      draggable: false,
      data: { group } satisfies GroupData,
    }
  })
  const boxNodes: Node[] = placed.map(({ box, y, h }) => {
    const parent = groups.find(g => g.id === box.parent)
    return {
      id: box.id,
      type: 'box',
      position: parent ? { x: box.x - parent.x, y: y - parent.y } : { x: box.x, y },
      width: box.w ?? W,
      height: h,
      data: { box } satisfies BoxData,
      ...(parent ? { parentId: parent.id, extent: 'parent' as const } : {}),
    }
  })
  const end: Node = {
    id: internet.id,
    type: 'end',
    position: { x: internet.x, y: internet.y },
    width: internet.w,
    height: internet.h,
    data: {},
  }
  return [...groupNodes, ...boxNodes, end]
}

const arrow = { type: MarkerType.ArrowClosed, color: 'var(--secondary-text-color)', width: 16, height: 16 }

type EdgeData = { label?: string; dashed?: boolean; blocked?: boolean; offset?: number }

// Handles are named by side and type: t(op), b(ottom), l(eft) and r(ight);
// an "s" or "t" suffix on the sides says source or target.
const edgeList: Edge<EdgeData>[] = [
  { id: 'callers-api', source: 'callers', sourceHandle: 'b', target: 'api', targetHandle: 't', data: { label: 'HTTPS' } },
  {
    id: 'kms-secrets',
    source: 'kms',
    sourceHandle: 'b',
    target: 'secrets',
    targetHandle: 't',
    data: { label: "Unlocks the server's key", dashed: true },
  },
  { id: 'api-secrets', source: 'api', sourceHandle: 'rs', target: 'secrets', targetHandle: 'lt' },
  { id: 'api-audit', source: 'api', sourceHandle: 'ls', target: 'audit', targetHandle: 'rt' },
  {
    id: 'audit-witness',
    source: 'audit',
    sourceHandle: 'b',
    target: 'witness',
    targetHandle: 't',
    data: { label: 'Fingerprints', dashed: true },
  },
  { id: 'audit-siem', source: 'audit', sourceHandle: 'ls', target: 'siem', targetHandle: 'lt', data: { dashed: true, offset: 40 } },
  {
    id: 'api-sandbox',
    source: 'api',
    sourceHandle: 'b',
    target: 'sandbox',
    targetHandle: 't',
    data: { label: 'A separate token for each sandbox' },
  },
  { id: 'visitors-sandbox', source: 'visitors', sourceHandle: 'ls', target: 'sandbox', targetHandle: 'rt' },
  {
    id: 'sandbox-filter',
    source: 'sandbox',
    sourceHandle: 'b',
    target: 'filter',
    targetHandle: 't',
    data: { label: 'Every outbound request' },
  },
  {
    id: 'filter-blocked',
    source: 'filter',
    sourceHandle: 'ls',
    target: 'blocked',
    targetHandle: 'rt',
    data: { dashed: true, blocked: true },
  },
  {
    id: 'filter-internet',
    source: 'filter',
    sourceHandle: 'b',
    target: 'internet',
    targetHandle: 't',
    data: { label: 'Allowed sites, with the real API key added' },
  },
]
const edges: Edge<EdgeData>[] = edgeList.map(edge => ({
  ...edge,
  type: 'flow',
  ...(edge.data?.blocked ? {} : { markerEnd: arrow }),
}))

const hidden = { opacity: 0, pointerEvents: 'none' as const }

function Handles() {
  return (
    <>
      <Handle id="t" type="target" position={Position.Top} style={hidden} isConnectable={false} />
      <Handle id="b" type="source" position={Position.Bottom} style={hidden} isConnectable={false} />
      <Handle id="ls" type="source" position={Position.Left} style={hidden} isConnectable={false} />
      <Handle id="lt" type="target" position={Position.Left} style={hidden} isConnectable={false} />
      <Handle id="rs" type="source" position={Position.Right} style={hidden} isConnectable={false} />
      <Handle id="rt" type="target" position={Position.Right} style={hidden} isConnectable={false} />
    </>
  )
}

function BoxNode({ data }: NodeProps<Node<BoxData>>) {
  const { box } = data
  return (
    <div className={`sf-box sf-box--${box.kind ?? 'plain'}`}>
      <span className="sf-box__title">{box.title}</span>
      <span className="sf-box__detail">{box.detail}</span>
      <Handles />
    </div>
  )
}

function GroupNode({ data }: NodeProps<Node<GroupData>>) {
  const { group } = data
  return (
    <div className="sf-group">
      <span className="sf-group__title">{group.title}</span>
      {group.caption && <span className="sf-group__caption">{group.caption}</span>}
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
  const [path, labelX, labelY] = getSmoothStepPath({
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
  return (
    <>
      <BaseEdge id={id} path={path} markerEnd={markerEnd} className={data?.dashed ? 'sf-edge sf-edge--dashed' : 'sf-edge'} />
      {badge && (
        <EdgeLabelRenderer>
          <div
            className={`${data?.blocked ? 'sf-edge__block' : 'sf-edge__label'} nodrag nopan`}
            style={{ transform: `translate(-50%, -50%) translate(${labelX}px, ${labelY}px)` }}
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
const nodes = buildNodes()

// The chart's extent, for the frame's aspect ratio. It starts left of the
// boxes because the audit-to-SIEM arrow runs outside them.
const BOUNDS = { w: 760, h: internet.y + internet.h }
const MARGIN = 20
const fitOptions = { padding: `${MARGIN}px` as const }

export default function SecurityFlow() {
  const wrapRef = useRef<HTMLDivElement>(null)
  const flowRef = useRef<ReactFlowInstance | null>(null)
  const [fineMouse, setFineMouse] = useState(false)
  const [fullScreen, setFullScreen] = useState(false)

  useEffect(() => {
    setFineMouse(window.matchMedia('(pointer: fine)').matches)
    const wrap = wrapRef.current
    if (!wrap) return
    const observer = new ResizeObserver(() => requestAnimationFrame(() => flowRef.current?.fitView(fitOptions)))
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
      style={{ aspectRatio: fullScreen ? undefined : `${BOUNDS.w + 2 * MARGIN} / ${BOUNDS.h + 2 * MARGIN}` }}
      aria-label="How AerolVM handles sandbox security: your apps call the API over HTTPS, the API starts untrusted code behind a runtime wall, and a network filter checks every outbound request"
    >
      <ReactFlow
        defaultNodes={nodes}
        defaultEdges={edges}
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
        <Background gap={20} size={1} />
        <Controls showInteractive={false} fitViewOptions={fitOptions} position="top-left" orientation="horizontal">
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
