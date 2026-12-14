// The flowchart engine behind the docs' React Flow diagrams. A diagram is
// plain data: a table of box text and one or two layouts (wide, and
// optionally phone). This file turns that into a Mermaid-like flowchart:
// one box per component, labelled arrows between them, grey boxes for
// groups, only the site's neutral colors, drag and zoom with a mouse, and a
// full-screen button. Each diagram lives in its own file next to this one
// and renders <Flowchart> with its layouts.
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
import { useEffect, useMemo, useRef, useState } from 'react'
import '@xyflow/react/dist/base.css'
import './flow.css'

// `yours` marks systems the customer runs (dashed border), `blocked` a place
// nothing may reach (dashed, faded), `end` a dark pill that ends a flow.
export type Kind = 'plain' | 'yours' | 'blocked' | 'end'
export type BoxText = { title: string; detail?: string; kind?: Kind }

export type Place = { id: string; x: number; y: number; w: number; h: number; parent?: string }
export type Group = { id: string; title: string; x: number; y: number; w: number }
export type EdgeData = { label?: string; dashed?: boolean; blocked?: boolean; offset?: number; labelX?: number; labelY?: number }
export type Layout = {
  places: Place[]
  groups: Group[]
  edges: Edge<EdgeData>[]
  bounds: { w: number; h: number }
  // Font scale: phones use larger text, and box heights grow with it.
  k: number
  margin: number
}

// A box's height from its text. The estimate errs tall, so text never clips.
export function boxHeight(box: BoxText, width: number, k: number): number {
  if (box.kind === 'end') return Math.round(42 * k)
  const inner = width - 28
  const titleLines = Math.ceil((box.title.length * 7.9 * k) / inner)
  const detailLines = box.detail ? Math.ceil((box.detail.length * 6.6 * k) / inner) : 0
  return Math.round(13 + titleLines * 19 * k + (box.detail ? 3 + detailLines * 17 * k : 0) + 13)
}

// layoutKit collects the boxes of one layout. row() places boxes at one y and
// gives them the tallest one's height, so arrows between them run straight;
// it returns that height so the next row can be placed below.
export function layoutKit(text: Record<string, BoxText>, k: number) {
  const places: Place[] = []
  const row = (y: number, boxes: { id: string; x: number; w: number; parent?: string }[]): number => {
    const h = Math.max(...boxes.map(b => boxHeight(text[b.id], b.w, k)))
    for (const b of boxes) places.push({ ...b, y, h })
    return h
  }
  return { places, row }
}

export const edge = (
  id: string,
  source: string,
  sourceHandle: string,
  target: string,
  targetHandle: string,
  data: EdgeData = {},
): Edge<EdgeData> => ({ id, source, sourceHandle, target, targetHandle, data })

type BoxData = { box: BoxText }
type GroupData = { title: string }

const arrow = { type: MarkerType.ArrowClosed, color: 'var(--secondary-text-color)', width: 16, height: 16 }

function toFlow(text: Record<string, BoxText>, layout: Layout): { nodes: Node[]; edges: Edge<EdgeData>[] } {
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
      data: { box: text[place.id] } satisfies BoxData,
      ...(parent ? { parentId: parent.id, extent: 'parent' as const } : {}),
    }
  })
  const edges = layout.edges.map(e => ({ ...e, type: 'flow', ...(e.data?.blocked ? {} : { markerEnd: arrow }) }))
  return { nodes: [...groupNodes, ...boxNodes], edges }
}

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
  const { box } = data
  if (box.kind === 'end') {
    return (
      <div className="sf-end">
        {box.title}
        <Handles />
      </div>
    )
  }
  return (
    <div className={`sf-box sf-box--${box.kind ?? 'plain'}`}>
      <span className="sf-box__title">{box.title}</span>
      {box.detail && <span className="sf-box__detail">{box.detail}</span>}
      <Handles />
    </div>
  )
}

function GroupNode({ data }: NodeProps<Node<GroupData>>) {
  return (
    <div className="sf-group">
      <span className="sf-group__title">{data.title}</span>
      <Handles />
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

const nodeTypes = { box: BoxNode, cluster: GroupNode }
const edgeTypes = { flow: FlowEdge }

// Below this width a wide layout's text gets too small to read.
const PHONE_BELOW = 560

type Mode = 'wide' | 'phone'

export default function Flowchart({
  text,
  layouts,
  label,
}: {
  text: Record<string, BoxText>
  layouts: { wide: Layout; phone?: Layout }
  // Read aloud by screen readers in place of the chart.
  label: string
}) {
  const wrapRef = useRef<HTMLElement>(null)
  const flowRef = useRef<ReactFlowInstance | null>(null)
  const [mode, setMode] = useState<Mode>('wide')
  const [fineMouse, setFineMouse] = useState(false)
  const [fullScreen, setFullScreen] = useState(false)
  const flows = useMemo(
    () => ({ wide: toFlow(text, layouts.wide), phone: layouts.phone ? toFlow(text, layouts.phone) : undefined }),
    [text, layouts],
  )
  const layout = (mode === 'phone' && layouts.phone) || layouts.wide
  const flow = (mode === 'phone' && flows.phone) || flows.wide
  const fitOptions = { padding: `${layout.margin}px` as const }
  // The resize callback reads the current layout without re-subscribing.
  const layoutRef = useRef(layout)
  layoutRef.current = layout

  useEffect(() => {
    setFineMouse(window.matchMedia('(pointer: fine)').matches)
    const wrap = wrapRef.current
    if (!wrap) return
    const observer = new ResizeObserver(([entry]) => {
      // Full screen keeps the layout it opened with.
      if (!document.fullscreenElement) setMode(entry.contentRect.width < PHONE_BELOW ? 'phone' : 'wide')
      requestAnimationFrame(() => flowRef.current?.fitView({ padding: `${layoutRef.current.margin}px` }))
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
  const phone = layout === layouts.phone
  const { w, h } = layout.bounds
  return (
    <figure
      ref={wrapRef}
      className={`not-content sf-wrap sf-wrap--${phone ? 'phone' : 'wide'}`}
      style={{ aspectRatio: fullScreen ? undefined : `${w + 2 * layout.margin} / ${h + 2 * layout.margin}` }}
      aria-label={label}
    >
      <ReactFlow
        key={phone ? 'phone' : 'wide'}
        defaultNodes={flow.nodes}
        defaultEdges={flow.edges}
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
        attributionPosition={phone ? 'top-right' : 'bottom-right'}
      >
        <Background gap={20} size={1} />
        <Controls showInteractive={false} fitViewOptions={fitOptions} position={phone ? 'bottom-right' : 'top-left'} orientation="horizontal">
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
