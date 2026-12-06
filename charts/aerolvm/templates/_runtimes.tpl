{{- /*
What each worker offers (plans/security-gaps-m1-m4.md §11): the runtimes
it lists in SB_HOST_RUNTIMES, and the switches that add the rest, as
sandboxd reads them (internal/config AdvertisedRuntimes). One place for
the agent's SB_HOST_RUNTIMES, the preflight container's copy of those
settings (its report ends with what the worker will offer) and the install
notes. pkg/daemon's chart_runtimes_test.go holds the notes to what sandboxd
computes from the rendered settings.
*/ -}}

{{- /* aerolvm.firecrackerRuntime is the runtime a worker's Firecracker VMs
are created as: firecracker-nitro on the Nitro backend, else firecracker. */ -}}
{{- define "aerolvm.firecrackerRuntime" -}}
{{- ternary "firecracker-nitro" "firecracker" (eq (toString (.Values.worker.firecracker.backend | default "kvm")) "nitro") -}}
{{- end -}}

{{- /* aerolvm.workerRuntimes is the SB_HOST_RUNTIMES a default-install
worker lists, comma-joined: docker and gvisor, then each runtime switched
on. A pool's runtimes replace it on that pool's workers (the operator's
setPoolRuntimes). */ -}}
{{- define "aerolvm.workerRuntimes" -}}
{{- $w := .Values.worker -}}
{{- $runtimes := list "docker" "gvisor" -}}
{{- if $w.wasm.enabled }}{{ $runtimes = append $runtimes "wasm" }}{{ end -}}
{{- if $w.isolate.enabled }}{{ $runtimes = append $runtimes "isolate" }}{{ end -}}
{{- if $w.firecracker.enabled }}{{ $runtimes = append $runtimes (include "aerolvm.firecrackerRuntime" .) }}{{ end -}}
{{- join "," $runtimes -}}
{{- end -}}

{{- /* aerolvm.workerOfferEnv is the agent's settings that decide which
runtimes it offers, for the preflight container, with the same values the
agent gets: worker.extraEnv comes last in both, so a value set there wins
in both. The operator copies the pool's values over these on each worker
it makes (mirrorOfferEnv). Settings only: no secret, no right. */ -}}
{{- define "aerolvm.workerOfferEnv" -}}
{{- $w := .Values.worker -}}
- { name: SB_HOST_RUNTIMES, value: {{ include "aerolvm.workerRuntimes" . | quote }} }
{{- with $w.defaultRuntime }}
- { name: SB_CONTAINER_RUNTIME, value: {{ . | quote }} }
{{- end }}
{{- if $w.wasm.enabled }}
- { name: SB_ENABLE_WASM, value: "true" }
{{- end }}
{{- if $w.isolate.enabled }}
- { name: SB_ENABLE_ISOLATE, value: "true" }
{{- end }}
{{- if $w.firecracker.enabled }}
- { name: SB_ENABLE_FIRECRACKER, value: "true" }
{{- if eq (include "aerolvm.firecrackerRuntime" .) "firecracker-nitro" }}
- { name: SB_FIRECRACKER_BACKEND, value: nitro }
{{- end }}
{{- end }}
{{- range $k, $v := $w.extraEnv }}
{{- if has $k (list "SB_HOST_RUNTIMES" "SB_CONTAINER_RUNTIME" "SB_ENABLE_WASM" "SB_ENABLE_ISOLATE" "SB_ENABLE_FIRECRACKER" "SB_FIRECRACKER_BACKEND") }}
- { name: {{ $k }}, value: {{ $v | quote }} }
{{- end }}
{{- end }}
{{- end -}}

{{- /* aerolvm.poolOffers is what one worker pool's workers offer, as JSON:
{"runtimes": [...], "default": "..."}. It follows sandboxd's own rule: the
pool's runtimes (runc is docker) or else the chart's list, less any name
whose switch is off; docker when nothing is left; gvisor when it is the
default; then each runtime switched on. The default is worker.defaultRuntime
(pod mode: its own), or the pool's first runtime when the pool leaves the
default out, as the operator sets it. A switch is chart wide, so a pool
whose runtimes leave out a switched-on runtime still offers it. Takes a
dict: root, and pool (nil in single mode). */ -}}
{{- define "aerolvm.poolOffers" -}}
{{- $root := .root -}}
{{- $w := $root.Values.worker -}}
{{- $pod := eq (include "aerolvm.installMode" $root) "pod" -}}
{{- $listed := list -}}
{{- $def := "" -}}
{{- if $pod -}}
{{- $listed = keys ($root.Values.podMode.runtimeClasses | default dict) | sortAlpha -}}
{{- $def = include "aerolvm.podDefaultRuntime" $root -}}
{{- else -}}
{{- $listed = splitList "," (include "aerolvm.workerRuntimes" $root) -}}
{{- $def = $w.defaultRuntime | default "docker" -}}
{{- end -}}
{{- $poolList := list -}}
{{- range ((.pool | default dict).runtimes | default list) -}}
{{- $r := toString . -}}
{{- if eq $r "runc" }}{{ $r = "docker" }}{{ end -}}
{{- if and $r (not (has $r $poolList)) }}{{ $poolList = append $poolList $r }}{{ end -}}
{{- end -}}
{{- if $poolList -}}
{{- $listed = $poolList -}}
{{- if not (has $def $poolList) }}{{ $def = first $poolList }}{{ end -}}
{{- end -}}
{{- $fcName := include "aerolvm.firecrackerRuntime" $root -}}
{{- $offers := list -}}
{{- range $listed -}}
{{- $off := false -}}
{{- if has . (list "firecracker" "firecracker-nitro") }}{{ $off = or (not $w.firecracker.enabled) (ne . $fcName) }}{{ end -}}
{{- if eq . "wasm" }}{{ $off = not $w.wasm.enabled }}{{ end -}}
{{- if eq . "isolate" }}{{ $off = not $w.isolate.enabled }}{{ end -}}
{{- if not $off }}{{ $offers = append $offers . }}{{ end -}}
{{- end -}}
{{- if not $offers }}{{ $offers = list "docker" }}{{ end -}}
{{- if and (eq $def "gvisor") (not (has "gvisor" $offers)) }}{{ $offers = append $offers "gvisor" }}{{ end -}}
{{- if and $w.firecracker.enabled (not (has $fcName $offers)) }}{{ $offers = append $offers $fcName }}{{ end -}}
{{- if and $w.wasm.enabled (not (has "wasm" $offers)) }}{{ $offers = append $offers "wasm" }}{{ end -}}
{{- if and $w.isolate.enabled (not (has "isolate" $offers)) }}{{ $offers = append $offers "isolate" }}{{ end -}}
{{- toJson (dict "runtimes" $offers "default" $def) -}}
{{- end -}}

{{- /* aerolvm.runtimeNotes is NOTES.txt's part: what the worker, or each
worker pool, offers, and what the Firecracker backend needs of a machine.
The same lists `aerolvm get nodes -o wide` and `aerolvm k8s verify` show
once the workers run. */ -}}
{{- define "aerolvm.runtimeNotes" -}}
{{- $fc := .Values.worker.firecracker -}}
{{- if eq .Values.mode "cluster" }}

Runtimes each worker pool offers, and the one a create that names none gets:
{{- range .Values.cluster.workerPools }}
{{- $o := include "aerolvm.poolOffers" (dict "root" $ "pool" .) | fromJson }}
  {{ .name }}: {{ join ", " $o.runtimes }} (default {{ $o.default }})
{{- end }}
{{- else }}
{{- $o := include "aerolvm.poolOffers" (dict "root" .) | fromJson }}

Runtimes the worker offers, and the one a create that names none gets:
  {{ join ", " $o.runtimes }} (default {{ $o.default }})
{{- end }}
{{- if $fc.enabled }}
{{- if eq (include "aerolvm.firecrackerRuntime" .) "firecracker-nitro" }}

Firecracker runs on nitro ({{ $fc.nitroMode | default "direct" }} mode): each worker machine needs Nitro
Enclaves on, its memory pool and the Amazon Linux 2023 kernel-6.18 image. The
worker's preflight checks all three.
{{- else }}

Firecracker runs on kvm: each worker machine needs /dev/kvm, from a metal
machine or nested virtualization. The worker's preflight checks it and says
which one the machine has.
{{- end }}
{{- end }}

Once the workers run, `aerolvm get nodes -o wide` shows what each one offers,
and `aerolvm k8s verify` shows it for each pool.
{{- end -}}
