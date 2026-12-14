// The security flowchart on the introduction page. It is plain data drawn
// by the shared engine in Flowchart.tsx: one box per component, arrows for
// how they talk to each other, and grey boxes for groups. Phones get their
// own narrow, tall layout with larger text instead of a shrunken copy of
// the wide one.
//
// Every box repeats a claim the page's bullets make and link to. Keep the
// two in step when either changes.
import Flowchart, { edge, layoutKit, type BoxText, type Group, type Layout } from './Flowchart'

const text: Record<string, BoxText> = {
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
  internet: { title: 'The internet', kind: 'end' },
}

// Wide screens: three columns, the server's parts side by side.
function wideLayout(): Layout {
  const k = 1
  const { places, row } = layoutKit(text, k)
  row(0, [
    { id: 'callers', x: 240, w: 200 },
    { id: 'kms', x: 480, w: 200 },
  ])
  row(206, [
    { id: 'audit', x: 0, w: 200, parent: 'server' },
    { id: 'api', x: 240, w: 200, parent: 'server' },
    { id: 'secrets', x: 480, w: 200, parent: 'server' },
  ])
  row(370, [{ id: 'witness', x: 0, w: 200 }])
  row(506, [
    { id: 'siem', x: 0, w: 200 },
    { id: 'sandbox', x: 240, w: 200, parent: 'wall' },
    { id: 'visitors', x: 510, w: 170 },
  ])
  row(756, [
    { id: 'blocked', x: 0, w: 196 },
    { id: 'filter', x: 240, w: 200 },
  ])
  const groups: Group[] = [
    { id: 'server', title: 'AerolVM server, can run without root', x: -16, y: 162, w: 712 },
    { id: 'wall', title: 'Runtime wall', x: 218, y: 462, w: 244 },
  ]
  const internetH = row(920, [{ id: 'internet', x: 256, w: 168 }])
  const edges = [
    edge('callers-api', 'callers', 'b', 'api', 't', { label: 'HTTPS' }),
    edge('kms-secrets', 'kms', 'b', 'secrets', 't', { label: "Unlocks the server's key", dashed: true }),
    edge('api-secrets', 'api', 'rs', 'secrets', 'lt'),
    edge('api-audit', 'api', 'ls', 'audit', 'rt'),
    edge('audit-witness', 'audit', 'b', 'witness', 't', { label: 'Fingerprints', dashed: true }),
    edge('audit-siem', 'audit', 'ls', 'siem', 'lt', { dashed: true, offset: 40 }),
    edge('api-sandbox', 'api', 'b', 'sandbox', 't', { label: 'A separate token for each sandbox' }),
    edge('visitors-sandbox', 'visitors', 'ls', 'sandbox', 'rt'),
    edge('sandbox-filter', 'sandbox', 'b', 'filter', 't', { label: 'Every outbound request' }),
    edge('filter-blocked', 'filter', 'ls', 'blocked', 'rt', { dashed: true, blocked: true }),
    edge('filter-internet', 'filter', 'b', 'internet', 't', { label: 'Allowed sites, with the real API key added' }),
  ]
  return { places, groups, edges, bounds: { w: 760, h: 920 + internetH }, k, margin: 20 }
}

// Phones: two narrow columns around one spine (apps, API, code, filter),
// larger text, and every label placed in open space between rows.
function phoneLayout(): Layout {
  const k = 1.1
  const { places, row } = layoutKit(text, k)
  const L = 0 // left column
  const R = 156 // right column
  const SIDE = 132 // side box width
  const MID = 44 // left edge of a spine box 200 wide; the spine runs at x 144
  let y = 0
  const callersH = row(y, [{ id: 'callers', x: MID, w: 200 }])
  const httpsY = callersH + 32
  const serverY = callersH + 64
  const apiY = serverY + 44
  const apiH = row(apiY, [{ id: 'api', x: 74, w: 140, parent: 'server' }])
  const partsY = apiY + apiH + 40
  const partsH = row(partsY, [
    { id: 'audit', x: L, w: SIDE, parent: 'server' },
    { id: 'secrets', x: R, w: SIDE, parent: 'server' },
  ])
  const serverBottom = partsY + partsH + 16
  const outY = serverBottom + 60
  const outH = row(outY, [
    { id: 'witness', x: L, w: SIDE },
    { id: 'kms', x: R, w: SIDE },
  ])
  const sideY = outY + outH + 28
  const sideH = row(sideY, [
    { id: 'siem', x: L, w: SIDE },
    { id: 'visitors', x: R, w: SIDE },
  ])
  const wallY = sideY + sideH + 64
  const sandboxY = wallY + 40
  const sandboxH = row(sandboxY, [{ id: 'sandbox', x: MID, w: 200, parent: 'wall' }])
  const wallBottom = sandboxY + sandboxH + 14
  const filterY = wallBottom + 64
  const filterH = row(filterY, [{ id: 'filter', x: MID, w: 200 }])
  const endY = filterY + filterH + 72
  const blockedH = row(endY, [{ id: 'blocked', x: L, w: SIDE }])
  y = endY + blockedH

  const groups: Group[] = [
    { id: 'server', title: 'AerolVM server', x: -12, y: serverY, w: 312 },
    { id: 'wall', title: 'Runtime wall', x: MID - 12, y: wallY, w: 224 },
  ]
  const internetH = row(endY + 16, [{ id: 'internet', x: R, w: SIDE }])
  const between = (top: number, bottom: number) => (top + bottom) / 2
  const edges = [
    edge('callers-api', 'callers', 'b', 'api', 't', { label: 'HTTPS', labelY: httpsY }),
    edge('api-audit', 'api', 'bl', 'audit', 't'),
    edge('api-secrets', 'api', 'br', 'secrets', 't'),
    edge('kms-secrets', 'kms', 'ts', 'secrets', 'bt', { label: 'Unlocks the key', dashed: true, labelY: between(serverBottom, outY) }),
    edge('audit-witness', 'audit', 'b', 'witness', 't', { label: 'Fingerprints', dashed: true, labelY: between(serverBottom, outY) }),
    edge('audit-siem', 'audit', 'ls', 'siem', 'lt', { dashed: true, offset: 28 }),
    edge('api-sandbox', 'api', 'b', 'sandbox', 't', { label: 'A separate token for each sandbox', labelY: between(sideY + sideH, wallY) }),
    edge('visitors-sandbox', 'visitors', 'rs', 'sandbox', 'rt', { offset: 16 }),
    edge('sandbox-filter', 'sandbox', 'b', 'filter', 't', { label: 'Every outbound request', labelY: between(wallBottom, filterY) }),
    edge('filter-blocked', 'filter', 'bl', 'blocked', 't', { dashed: true, blocked: true }),
    edge('filter-internet', 'filter', 'br', 'internet', 't', { label: 'Allowed sites', labelX: R + SIDE / 2, labelY: endY - 4 }),
  ]
  return { places, groups, edges, bounds: { w: 352, h: Math.max(y, endY + 16 + internetH) }, k, margin: 12 }
}

const layouts = { wide: wideLayout(), phone: phoneLayout() }

export default function SecurityFlow() {
  return (
    <Flowchart
      text={text}
      layouts={layouts}
      label="How AerolVM handles sandbox security: your apps call the API over HTTPS, the API starts untrusted code behind a runtime wall, and a network filter checks every outbound request"
    />
  )
}
