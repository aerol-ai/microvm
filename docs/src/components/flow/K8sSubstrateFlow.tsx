// The flowchart in the k8s substrate post: one worker pod per machine, with
// the sandboxes inside it, and Kubernetes off to the side. Plain data drawn
// by Flowchart.tsx; see SecurityFlow.tsx for the same pattern.
import Flowchart, { edge, layoutKit, type BoxText, type Layout } from './Flowchart'

const text: Record<string, BoxText> = {
  app: { title: 'Your app', detail: 'SDK, CLI or kubectl' },
  gateway: { title: 'Gateway pods', detail: 'Check API keys and route each call' },
  servers: { title: 'Server pods', detail: 'Placement records: which worker runs each sandbox' },
  operator: { title: 'AerolVM operator', detail: 'Makes and upgrades the worker pods' },
  k8s: { title: 'Kubernetes', detail: 'Starts the pods. Never sees a sandbox.', kind: 'yours' },
  agent: { title: 'agent container', detail: "sandboxd, AerolVM's daemon" },
  containerd: { title: 'runtime container', detail: 'Its own containerd, inside the pod' },
  sandboxes: { title: 'Hundreds of sandboxes', detail: 'gVisor, runc, Firecracker, WASM or V8, each in its own cgroup' },
  egress: { title: 'egress container', detail: 'Checks every outbound request' },
  internet: { title: 'The internet', kind: 'end' },
}

const between = (top: number, bottom: number) => (top + bottom) / 2

// Wide screens: Kubernetes on the left, the request path down the middle,
// and the worker pod's parts filling the right.
function wideLayout(): Layout {
  const k = 1
  const { places, row } = layoutKit(text, k)
  const [C0, C1, C2, W] = [0, 240, 480, 200]
  const appH = row(0, [{ id: 'app', x: C1, w: W }])
  const midY = appH + 70
  const midH = row(midY, [
    { id: 'operator', x: C0, w: W },
    { id: 'gateway', x: C1, w: W },
    { id: 'servers', x: C2, w: W },
  ])
  const groupY = midY + midH + 64
  const agentY = groupY + 44
  const agentH = row(agentY, [{ id: 'agent', x: C1, w: W, parent: 'worker' }])
  row(agentY, [{ id: 'k8s', x: C0, w: 170 }])
  const cdY = agentY + agentH + 60
  const cdH = row(cdY, [{ id: 'containerd', x: C1, w: W, parent: 'worker' }])
  const sbY = cdY + cdH + 44
  const sbH = row(sbY, [
    { id: 'sandboxes', x: C1, w: W, parent: 'worker' },
    { id: 'egress', x: C2, w: W, parent: 'worker' },
  ])
  const groupBottom = sbY + sbH + 16
  const netY = groupBottom + 64
  const netH = row(netY, [{ id: 'internet', x: C2 + 16, w: 168 }])
  return {
    places,
    groups: [{ id: 'worker', title: 'Worker pod, one per machine', x: C1 - 22, y: groupY, w: C2 + W - C1 + 44 }],
    edges: [
      edge('app-gateway', 'app', 'b', 'gateway', 't', { label: 'HTTPS' }),
      edge('gateway-servers', 'gateway', 'rs', 'servers', 'lt'),
      edge('operator-k8s', 'operator', 'b', 'k8s', 't', { label: 'One pod per machine', dashed: true, labelY: between(midY + midH, agentY) }),
      edge('k8s-worker', 'k8s', 'rs', 'worker', 'lt', { dashed: true, offset: 12 }),
      edge('gateway-agent', 'gateway', 'b', 'agent', 't', { label: 'Create, exec, files', labelY: between(midY + midH, groupY) }),
      edge('agent-containerd', 'agent', 'b', 'containerd', 't', { label: 'Start a sandbox' }),
      edge('containerd-sandboxes', 'containerd', 'b', 'sandboxes', 't'),
      edge('sandboxes-egress', 'sandboxes', 'rs', 'egress', 'lt'),
      edge('egress-internet', 'egress', 'b', 'internet', 't', { label: 'Allowed sites' }),
    ],
    bounds: { w: C2 + W + 22, h: netY + netH },
    k,
    margin: 20,
  }
}

// Phones: the request path in a left column, with the servers, the
// operator and Kubernetes in a narrow right column beside it.
function phoneLayout(): Layout {
  const k = 1.1
  const { places, row } = layoutKit(text, k)
  const [S, SW, R, RW] = [0, 170, 206, 140]
  const appH = row(0, [{ id: 'app', x: S, w: SW }])
  const gwY = appH + 56
  const gwH = row(gwY, [
    { id: 'gateway', x: S, w: SW },
    { id: 'servers', x: R, w: RW },
  ])
  const groupY = gwY + gwH + 64
  const agentY = groupY + 44
  const agentH = row(agentY, [{ id: 'agent', x: S, w: SW, parent: 'worker' }])
  const opH = row(groupY, [{ id: 'operator', x: R, w: RW }])
  const k8sY = groupY + opH + 56
  row(k8sY, [{ id: 'k8s', x: R, w: RW }])
  const cdY = agentY + agentH + 56
  const cdH = row(cdY, [{ id: 'containerd', x: S, w: SW, parent: 'worker' }])
  const sbY = cdY + cdH + 40
  const sbH = row(sbY, [{ id: 'sandboxes', x: S, w: SW, parent: 'worker' }])
  const egY = sbY + sbH + 56
  const egH = row(egY, [{ id: 'egress', x: S, w: SW, parent: 'worker' }])
  const groupBottom = egY + egH + 16
  const netY = groupBottom + 64
  const netH = row(netY, [{ id: 'internet', x: S + 10, w: SW - 20 }])
  return {
    places,
    groups: [{ id: 'worker', title: 'Worker pod', x: S - 12, y: groupY, w: SW + 24 }],
    edges: [
      edge('app-gateway', 'app', 'b', 'gateway', 't', { label: 'HTTPS' }),
      edge('gateway-servers', 'gateway', 'rs', 'servers', 'lt'),
      edge('gateway-agent', 'gateway', 'b', 'agent', 't', { label: 'Create, exec, files', labelY: between(gwY + gwH, groupY) }),
      edge('operator-k8s', 'operator', 'b', 'k8s', 't', { label: 'One per machine', dashed: true }),
      edge('k8s-worker', 'k8s', 'ls', 'worker', 'rt', { dashed: true, offset: 8 }),
      edge('agent-containerd', 'agent', 'b', 'containerd', 't', { label: 'Start a sandbox' }),
      edge('containerd-sandboxes', 'containerd', 'b', 'sandboxes', 't'),
      edge('sandboxes-egress', 'sandboxes', 'b', 'egress', 't', { label: 'Outbound traffic' }),
      edge('egress-internet', 'egress', 'b', 'internet', 't', { label: 'Allowed sites', labelY: between(groupBottom, netY) }),
    ],
    bounds: { w: R + RW + 12, h: netY + netH },
    k,
    margin: 12,
  }
}

const layouts = { wide: wideLayout(), phone: phoneLayout() }

export default function K8sSubstrateFlow() {
  return (
    <Flowchart
      text={text}
      layouts={layouts}
      label="AerolVM on Kubernetes: your app calls a gateway pod, which sends each call to the worker pod on one machine. Inside that pod, AerolVM's own containerd runs hundreds of sandboxes. Kubernetes only starts the pods."
    />
  )
}
