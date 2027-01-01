package main

// Help is written for models first (§5.2 rule 9): short, one or two real
// examples per verb, and the JSON shape named. Keep it that way; agents read
// `aerolvm <verb> --help` instead of docs.

const overviewHead = `aerolvm drives AerolVM sandboxes from a terminal, a script or an AI agent.

Usage: aerolvm <command> [flags] [args]

Sign in once:              aerolvm login
Get a shell in a sandbox:  aerolvm shell <sandbox>
`

const overviewTail = `
Sandboxes are addressed as <id-or-name>: sb-<16 hex> is an ID, anything else
is a name (names are unique per account).

Environment (these override "aerolvm login"):
  SB_API_URL       sandboxd URL (default: your login, else http://127.0.0.1:21212)
  SB_PAT_TOKEN     API token (required unless you ran "aerolvm login")
  SB_API_TOKEN     the same as SB_PAT_TOKEN; SB_PAT_TOKEN wins if both are set
  SB_TEAM          the team to act for, when your sign-in has several
  AEROLVM_CONTEXT  the saved context to use (see "aerolvm config")
  AEROLVM_OUTPUT   set to "json" to make --json the default

Output: stdout is data, stderr is everything else. With --json, errors are
{"error":{"code":"not_found","message":"...","http_status":404,"retryable":false}}
on stderr.

Exit codes: 0 ok, 1 error, 2 usage. exec and shell return the remote
command's own code (128+n if a signal killed it) and 125 if aerolvm itself
failed; exec returns 124 on --timeout.

Run "aerolvm <command> --help" for a command's flags and examples.
`

const shellHelp = `Open an interactive shell in a sandbox.

Usage: aerolvm shell [<sandbox>] [--session NAME | --new]

You get a login shell (bash, or sh when the image has no bash). It keeps
running when you leave without exiting: Ctrl-] detaches, and so does
closing the terminal or losing the network. Run the same command again to
get back in, with the shell's recent output. exit or Ctrl-D ends it.

With no <sandbox>, aerolvm lists the sandboxes you can open a shell in and
asks for a number. Everyone who opens the same session shares one shell,
like tmux; an SSH login to the sandbox lands in the same "default" one.

shell needs a terminal; scripts and agents use "aerolvm exec". WASM and
isolate sandboxes have no shell. A stopped sandbox is started first.
Exit code: the shell's own, 0 after a detach, 125 if aerolvm itself failed.

Flags:
  --session NAME   open the shell with this name, or start one under it,
                   instead of the shared "default" shell
  --new            start a separate shell; when you detach, aerolvm prints
                   the --session name that reopens it

Examples:
  aerolvm shell build-box
  aerolvm shell
  aerolvm shell build-box --new
`

const createHelp = `Create a sandbox, or return the existing one with the same name.

Usage: aerolvm create [--name N] [--image I] [flags]

Create is safe to retry: it is keyed by name, and with no --name a name
(agent-<random>) is chosen before the first attempt. If the name exists,
that sandbox is returned and nothing is created.

Flags:
  --name N             sandbox name, unique in your account
  --image I            container image, or the module for --runtime wasm
  --runtime R          docker, gvisor, firecracker or wasm
  --cpu C              CPU cores (fractions allowed)
  --memory-mb M        memory in MiB
  --env K=V            environment variable (repeatable); not with
                       --confidential, which takes --sealed-env instead
  --tag K=V            label (repeatable); aerolvm.created_by=cli is added
  --stop-if-idle D     stop after this long idle, e.g. 30m (files are kept)
  --destroy-if-idle D  destroy after this long idle, e.g. 24h
  --block-network      no outbound network
  --allow-host H       allow outbound to only these destinations (repeatable
                       or comma list): a host, *.domain, host:port or CIDR
  --confidential[=P]   make a confidential sandbox: a firecracker-nitro VM
                       whose memory the server cannot read. P is sealed (the
                       server also gets no exec or files in it) or open;
                       without P, the profile of the node it lands on. The
                       image must be named by its digest (repo@sha256:...).
                       Write P with "=": --confidential=sealed
  --sealed-env K       env for a confidential sandbox (repeatable), sealed on
  --sealed-env K=V     this machine so only the sandbox can read it. K alone
                       reads the value from this shell, like docker run -e K.
                       Prefer it: K=V puts the secret in your shell history
                       and the process list. Needs the sealed profile
  --env-key-file F     file with your env key's public half, for --sealed-env:
                       PEM, DER, or the text that "aws kms get-public-key
                       --query PublicKey --output text" prints (default
                       $AEROLVM_ENV_KEY_FILE). The create stops if the
                       server names another key
  --role-tag T         give the sandbox a cloud identity: a role tag on your
                       team's identity allow list
  --aws-role-arn A     with --role-tag, the AWS role the sandbox assumes.
                       --sealed-env needs both: only a node with your KMS
                       key opens a sealed env, and there the sandbox reaches
                       its disk key as this role
  --json               print the sandbox as JSON, plus "created": true|false

A name that is also a kind (nodes, sb, ...) works, with a warning: "aerolvm
get <name>" lists that kind, so reach the sandbox with "aerolvm get sb <name>".

Examples:
  aerolvm create --name build-box --image python:3.12 --destroy-if-idle 2h
  id=$(aerolvm create --image node:22 --json | jq -r .id)
  aerolvm create --image python:3.12 --allow-host pypi.org --allow-host '*.pythonhosted.org'
  aerolvm create --name vault --image registry.example.com/app@sha256:<digest> \
    --confidential=sealed --sealed-env API_TOKEN --env-key-file env-key.txt \
    --role-tag confidential --aws-role-arn arn:aws:iam::<account>:role/<name>
`

const listHelp = `List sandboxes, one page at a time.

Usage: aerolvm list [--tag K=V]... [--limit N] [--page-token T]

Flags:
  --tag K=V        only sandboxes with this label (repeatable, all must match)
  --limit N        rows per page (server default 100, max 500)
  --page-token T   continue from the token a previous page printed
  --json           print {"sandboxes":[...],"next_page_token":"..."}

Examples:
  aerolvm list --tag aerolvm.created_by=cli
  aerolvm list --limit 20 --json
`

const getHelp = `List or show sandboxes, snapshots, tokens, join tokens, nodes or runtimes, like kubectl get.

Usage: aerolvm get <sandbox>
       aerolvm get <kind> [<name>...] [-o wide|json|yaml|name] [-l SELECTOR]

Kinds and their short names: sandboxes (sb), snapshots (snap), tokens
(tok), nodes (no), jointokens (jt), runtimes, signinproposals,
deniednodes.
"aerolvm api-resources" lists them. After get, a kind
lists that kind; any other word is a sandbox, as always, so
"aerolvm get build-box" prints what it always did. A sandbox named like a
kind is reached with "aerolvm get sb <name>".

Nodes show STATUS like kubectl: Ready or NotReady, plus SchedulingDisabled
when cordoned and Leader for the Raft leader. -o wide adds what each node
offers: PRIVILEGE (single, split or pod), BACKEND (kvm or nitro, for
Firecracker) and RUNTIMES. Each shows "-" when the node reports none: a
server, single-node mode (no cluster capacity), or a build too old to say.
Listing nodes needs an admin.

Runtimes are the values "aerolvm create --runtime" takes: what each one
isolates with, what it can do, and AVAILABLE when a node offers it now.
-o wide adds NODES (how many nodes offer it) for fleet admins only.

Sign-in proposals are the changes to a remote cell's identity file that
Aerol proposes, as one of your gateways sees them (see "aerolvm approve
--help"). Aerol proposing changes is planned: it proposes none yet. STATUS
is Pending, Stale (made against another version: Aerol must propose it
again), Expired, or ApprovedNotTaken (approved, not yet taken by the cell;
the line under the table gives the time). PROPOSER is the name Aerol gives
it; nothing on your side checks it.
-o wide adds CREATED, SHA256 and APPROVED.

Denied nodes are the nodes "aerolvm delete node" removed: the cluster
refuses each one until every certificate it could hold has ended
(EXPIRES). "get nodes" does not list them. After a restore of the servers,
check here that "aerolvm reapply-revocations" denied them again. Needs an
admin.

  --json        print JSON: for "get <sandbox>" the sandbox object, as
                always; for a kind the same as -o json
  -o FORMAT     kinds only. wide adds columns; json and yaml print the
                server's objects (one named object bare, else
                {"<kind>":[...]}); name prints <kind>/<name>
  -l SELECTOR   sandboxes only: select by tag. k=v and k==v are filtered
                by sandboxd; k!=v, k (has the tag) and !k (lacks it) here.
                Comma-separate terms; every one must hold.

Examples:
  aerolvm get build-box --json
  aerolvm get sb -l app=web,env!=prod -o wide
  aerolvm get sb build-box -o yaml
  aerolvm get snapshots
  aerolvm get nodes -o wide
  aerolvm get runtimes
  aerolvm get deniednodes
`

const execHelp = `Run a command in a sandbox and stream its output.

Usage: aerolvm exec <sandbox> [flags] -- <command> [args...]

One argument after -- runs as a shell command line ("make test | tail");
several are quoted and joined. Exit code: the command's own, 128+n if a
signal killed it, 124 on --timeout, 125 if aerolvm itself failed.

For an interactive shell, use "aerolvm shell" instead. "exec -it <sandbox>"
with no command does the same, as kubectl exec -it does.

Stdin is forwarded when it is not a terminal (echo x | aerolvm exec sb -- cat).
Some agent harnesses leave stdin open forever; pass --no-stdin there or a
command that reads stdin waits until --timeout. WASM sandboxes have no
streaming exec: stdin is not forwarded there and -i/-t are refused.

Flags:
  --cwd D          working directory
  --env K=V        environment variable (repeatable)
  --timeout D      kill the command after D (e.g. 10m) and exit 124
  -i               forward stdin even when it is a terminal
  --no-stdin       never forward stdin
  -t               allocate a terminal (only when stdout is a terminal);
                   -it is -i and -t together, as in docker exec
  --background     start the command as a background session and print its
                   session ID; read its output with "aerolvm logs"
  --json           print {"exit_code","stdout","stderr",...} at the end
                   instead of streaming (output keeps its head and tail)

Examples:
  aerolvm exec build-box -- pytest -q
  aerolvm exec build-box --cwd /app --timeout 15m -- "npm ci && npm test"
  aerolvm exec build-box -it -- htop
  aerolvm exec build-box --background -- npm run dev
`

const logsHelp = `Print the output of a background command started with exec --background.

Usage: aerolvm logs <sandbox> <session-id> [--follow]

  --follow   keep printing until the command exits (Ctrl-C detaches;
             the command keeps running)

Example:
  aerolvm logs build-box ses-1 --follow
`

const cpHelp = `Copy a file or a folder between this machine and a sandbox.

Usage: aerolvm cp [-r] <src> <dst>

  -r, --recursive   copy a folder (as a tar; the sandbox needs tar to copy
                    one out, and WASM and V8 isolate sandboxes cannot)

A sandbox path is <sandbox>:<path>. "-" is stdin (as src) or stdout (as dst).
Files stream; size doesn't matter. With -r, a destination that is an
existing folder (or, in the sandbox, ends with "/") gets the folder inside
it; any other destination becomes the copy. A folder copied out is checked
entry by entry: nothing can be written outside the destination.

Examples:
  aerolvm cp ./data.csv build-box:/work/data.csv
  aerolvm cp build-box:/work/report.html ./report.html
  aerolvm cp build-box:/var/log/app.log - | tail
  aerolvm cp -r ./src build-box:/work/
  aerolvm cp -r build-box:/work/out ./results
`

const lsHelp = `List a directory in a sandbox.

Usage: aerolvm ls <sandbox>:<path>

  --json   print {"path","entries":[{"name","is_dir","size",...}]}

Example:
  aerolvm ls build-box:/work
`

const exposeHelp = `Publish a sandbox port and print its URL. Repeating it returns the same URL.

Usage: aerolvm expose <sandbox> <port> [--tcp]

  --tcp    raw TCP instead of HTTP; prints host:port (the port alone where
           the install gives raw TCP no public address)
  --json   print {"protocol","public_url","host","host_port"}

Example:
  aerolvm exec build-box --background -- npm run dev -- --port 3000
  aerolvm expose build-box 3000
`

const startHelp = `Start stopped sandboxes.

Usage: aerolvm start <sandbox>...
`

const stopHelp = `Stop sandboxes. Files are kept; "aerolvm start" resumes them.

Usage: aerolvm stop <sandbox>...
`

const destroyHelp = `Destroy sandboxes. A sandbox that is already gone counts as destroyed.

Usage: aerolvm destroy <sandbox>...

There is no --all: name each sandbox.
`

const snapshotHelp = `Snapshot a sandbox's filesystem as an image other sandboxes can start from.

Usage: aerolvm snapshot <sandbox> <name>

Example:
  aerolvm snapshot build-box deps-installed
  aerolvm create --image deps-installed
`

const healthHelp = `Check that sandboxd is reachable and the token works.

Usage: aerolvm health [--json]

Says which credentials it used: SB_PAT_TOKEN or the saved login.
`

const loginHelp = `Sign in to sandboxd and save the login, so commands work without
SB_API_URL and SB_PAT_TOKEN.

Usage: aerolvm login [<url>] [--sso] [--device] [--issuer NAME] [--team TEAM]
       aerolvm login [<url>] --token-stdin [--team TEAM]

Asks for the URL (default: SB_API_URL, your last login, or the local
setup's http://127.0.0.1:21212). A bare host gets https://, or http:// for
localhost. Logging in again replaces the saved login.

When sandboxd offers single sign-on, login opens your browser to sign in
with your company account (asking which one when there are several). Over
SSH, --device prints a URL and a code to enter on any device instead. The
login renews itself while your provider allows; when it can't, sign in
again with "aerolvm login --sso <url>". Otherwise login asks for an API
token, with typing hidden, and checks it against sandboxd.

The login is saved readable only by you in ~/.config/aerolvm/config.json
($XDG_CONFIG_HOME/aerolvm when set, %AppData%\aerolvm on Windows).
SB_PAT_TOKEN (or SB_API_TOKEN) in the environment still wins over it, and
the saved credential is only ever sent to the URL it was saved for.

Flags:
  --sso                   sign in with single sign-on; fail if it isn't offered
  --device                sign in with a code on another device (SSH sessions)
  --issuer NAME           the sign-in provider, when sandboxd offers several
  --team TEAM             the team to act for when you belong to several; sent
                          with every request (SB_TEAM overrides it)
  --client-secret-stdin   read the provider app's client secret from stdin and
                          save it with the login (Google desktop apps need one;
                          your AerolVM admin hands it out)
  --token-stdin           read an API token from stdin instead (scripts, CI)
  --json                  print {"api_url","config_path","server_version"}

Examples:
  aerolvm login https://sandbox.example.com
  aerolvm login https://sandbox.example.com --device
  aerolvm login https://sandbox.example.com --team payments
  aerolvm login https://sandbox.example.com --token-stdin < token.txt
`

const whoamiHelp = `Show who sandboxd takes you for: your name, role, team, how you signed in
and when that expires.

Usage: aerolvm whoami [--explain] [--json]

With a sign-in that matches no access rule, whoami says so and lists the
groups your sign-in carried, so you can tell your admin what to add.

Flags:
  --explain   also show which access rule (binding) gave you this role, and
              the claims of your own sign-in it was matched against
  --json      print sandboxd's answer: {"principal":{"kind","id","name"},
              "role","team","expires_at"}, plus "explain" with --explain

Examples:
  aerolvm whoami
  aerolvm whoami --explain
`

const authHelp = `Print a fresh bearer token for scripts and SDKs.

Usage: aerolvm auth token [--json]

Prints the credential aerolvm would send, on stdout: your SSO login's ID
token (renewed first when it is about to expire), the saved API token, or
SB_PAT_TOKEN. An ID token lasts about an hour; run it again for a new one.

Flags:
  --json   print {"api_url","token","expires_at"}

Examples:
  SB_PAT_TOKEN=$(aerolvm auth token) python agent.py
`

const tokenHelp = `Create, list and revoke scoped API tokens (avm_...) for services and CI.

Usage: aerolvm token create --name N --role R --team T --expires-in D
       aerolvm token list
       aerolvm token revoke <token-id>
       aerolvm token uncarry <token-id>... | --all

A token acts with one role (viewer, runner, auditor or admin) on one team,
or on every team with --team '*'. auditor and admin need --team '*'.
Role enrollment (with --team '*') makes a remote cell's enrollment
credential: it may only make worker and gateway join tokens, read the
members and the rollout, and run node steps on the cell's own gateways and
workers. Every
token expires; --expires-in takes days (90d) or a duration (720h), up to
the server's SB_TOKEN_MAX_TTL. sandboxd needs SB_IDENTITY_ENABLED=true to
accept the tokens it mints.

create prints the token on stdout. It is shown this once and sandboxd keeps
only its hash: store it now. A name is unique in its team, so running the
same create twice fails the second time (exit 1, http_status 409); revoke
the first and create it again if its token was lost.

revoke takes the token id (tok_...) or the token itself. It succeeds also
when the token is already gone. Other nodes stop accepting it within
seconds.

uncarry is for a cluster restored from a backup. After the restore, every
worker and gateway keeps refusing the tokens it saw revoked after the
backup, even if the restored list holds them again. uncarry names the ones
to allow again (or --all). A token works again only if the restored list
holds it. Running it twice is safe.

create, revoke and uncarry need an admin; list needs an auditor or admin.

Flags (create):
  --name N         1 to 64 characters of A-Z, a-z, 0-9, '.', '_' and '-'
  --role R         viewer, runner, auditor, admin or enrollment
  --team T         a team name (a-z, 0-9, '-'), or '*' for every team
  --expires-in D   lifetime, e.g. 90d
  --json           print the created token object, token included
                   (list: {"tokens":[...]}; revoke: {"revoked":"tok_..."};
                   uncarry: {"generation_id","all","ids"})

Flags (uncarry):
  --all            lift every carried token instead of named ids

Examples:
  aerolvm token create --name ci-deploy --role runner --team payments --expires-in 90d
  aerolvm token create --name prom-scrape --role viewer --team '*' --expires-in 90d --json
  aerolvm token create --name cell-1-enrollment --role enrollment --team '*' --expires-in 30d
  aerolvm token list
  aerolvm token revoke tok_7Hq2aBcDeFgH
  aerolvm token uncarry tok_7Hq2aBcDeFgH
`

const accessHelp = `Review who holds access and what they did with it: the evidence for a
quarterly access review (SOC 2 CC6.2/6.3).

Usage: aerolvm access review --since <when> (--export s3://<bucket>[/<prefix>] | --export-dir <dir>)
                             [--identity-file <path>] [--format md|csv]
                             [--witness s3://<bucket>[/<prefix>]]

access review joins the token list (GET /v1/tokens, which needs an auditor or
admin) with the audit export into one report:

  - every token: name, role, team, creator, expiry, its last recorded action
    and its calls by kind;
  - every token created or revoked in the window, and who did it;
  - every identity-file change a node recorded in the window (identity_config
    records): the old and new file hash, bindings added and removed, a
    reorder, deny subjects and issuers;
  - with --identity-file, that file's bindings in order, and which nodes'
    newest identity_config record names that exact file (by SHA-256);
  - every other principal the records name (people, the operator token,
    nodes, daemon subsystems, sandbox SSH keys): last action, calls by kind;
  - refused credentials (401s) by source address;
  - each node's verdict and what its records cover.

Flags on rows: admin (an admin token, the operator token, a node, or a
binding granting admin), admin_grant (a token minted, or a binding added,
with the admin role), every_team (a binding granting its role on every
team), identity_change (a node's identity file changed), expired (not yet
swept), expiring (within 30 days), revoked, not_listed (a
token that acted but is gone), no_recorded_action (no api record names the
token in the window), denied (403s), refused (401s) and rate_limited (calls
the audit flood budget summarized). Plain reads leave a record only with
SB_AUDIT_API_RECORDS=all; the report says what the records show, so
no_recorded_action is not read as "unused".

The export is read the way audit verify reads it, so every record counted
links into its node's chain. A tampered batch fails the review: nothing is
printed on stdout and the verdict goes to stderr (exit 1). INCOMPLETE
evidence prints the report with a warning (exit 3), and so does an export
with no batches (exit 3, no report).

Flags:
  --since T         window start: an RFC3339 time, a duration (2160h) or days
                    (90d). Required
  --export URL      the S3 audit export (SB_AUDIT_EXPORT_S3_*)
  --export-dir D    batches saved from a webhook or bus receiver, laid out as
                    D/node=<id>/YYYY/MM/DD/<batch>.jsonl
  --format F        md (default) or csv
  --identity-file F the identity file (SB_IDENTITY_FILE) to list bindings
                    from; it is read locally and never sent anywhere
  --witness URL     also check the witnessed heads, as audit verify does;
                    nodes then come from the witness
  --max-lag D       how long a head may wait for its records (default 15m)
  --fetch-concurrency N
                    S3 export batches downloaded at once per node (default
                    32, 1 to 256); up to 4 nodes are read at once
  --region R        AWS region for the buckets
  --endpoint URL    S3-compatible endpoint
  --path-style      path-style S3 addressing
  --json            print the report as JSON instead

Markdown special characters in names are escaped, and a CSV cell that starts
with =, +, - or @ gets a leading ' so a spreadsheet does not run it.

Examples:
  aerolvm access review --export s3://acme-audit/audit --since 90d > access-review.md
  aerolvm access review --export-dir ./audit-export --since 2026-07-01T00:00:00Z --format csv > review.csv
`

const logoutHelp = `Forget the saved login. The token only leaves this machine; it keeps
working on sandboxd until an operator revokes it.

Usage: aerolvm logout [--json]
`

const versionHelp = `Print the aerolvm version.

Usage: aerolvm version [--json]
       aerolvm version --server
       aerolvm version -o json

Plain "aerolvm version" (and "aerolvm --version") prints the client's
version and nothing else, without calling sandboxd.

  --json      {"version":"<client>"}
  --server    also ask sandboxd (the login or SB_API_URL, like any command)
              and print "Client Version: ..." and "Server Version: ..."
  -o json     {"client":"...","server":"..."}

With --server or -o json, a sandboxd that can't be reached still prints the
client's half, then the error, and exits 1.
`

const describeHelp = `Show one sandbox, snapshot, token or node in detail, like kubectl describe.

Usage: aerolvm describe <kind> <name> [-o json|yaml]
       aerolvm describe <sandbox>

Kinds: sandboxes (sb), snapshots (snap), tokens (tok), nodes (no),
signinproposals. A word that is not a kind is a sandbox.

A node shows role, status, version, Raft voter and leader, addresses,
labels, and how many sandboxes it owns and runs. "Sandboxes running" comes
from the node's last capacity heartbeat; with none fresh it says unknown
and gives the owned count as the most there could be. Nodes need an admin.

A token is named by its ID (tok_...) or its name; a name used in several
teams describes each.

A sign-in proposal shows its file, one line per change from the version
the gateway uses, and the checks an approval runs now, each as PASS or
FAIL. It also names the version in use and who approved it.

Examples:
  aerolvm describe sb build-box
  aerolvm describe node wrk-1
`

const cordonHelp = `Stop new sandboxes landing on nodes. Sandboxes already there keep running.

Usage: aerolvm cordon <name>...

Prints node/<name> cordoned. Safe to repeat. Needs an admin.
`

const uncordonHelp = `Let new sandboxes land on nodes again.

Usage: aerolvm uncordon <name>...

Prints node/<name> uncordoned. Safe to repeat. Needs an admin.
`

const brakeHelp = `Show or release the mass-death brake.

Usage: aerolvm brake [status]
       aerolvm brake release --reason "<why>" [--nodes <id>,<id>...]

When more than a share of a cell's workers die at once, or the cell cannot
prove that a node died (a gateway that saw it went quiet), the leader
holds their sandboxes where they are instead of moving them: a cut link
looks like a dead fleet, and a sandbox must never run twice. A death every
gateway confirms still moves, and so does a node you deleted
(aerolvm delete node), which is the best fix for a node that is gone.

status (the default) prints whether the brake holds, why, which nodes it
holds and since when, and the dead-owner grace the leader uses. That grace
is the least a node waits: a held node with a longer one of its own (a
long ownership lease) shows it next to its name.

release lets the moves of the nodes held now go ahead for one window
(SB_CLUSTER_BRAKE_WINDOW, 5m by default). It names those nodes; a node cut
off after it is held again, and so is a released node that is heard again
and then cut off again. --reason is required; it goes in the audit
log with your name. Safe to repeat: releasing the same nodes again inside
the window changes nothing.

release reads the held nodes first, prints them, and releases only those.
--nodes w-1,w-2 names them yourself, as aerolvm brake showed them. If the
brake holds other nodes when the release lands, nothing is released and
it exits 1 with the nodes held now: look again, then release again.

Needs an admin who is a named person: an API token (avm_) or single
sign-on. On a remote cell, Aerol's fleet manager may also release, with a
fleet ticket. The operator token is refused. Exit 1 when the brake holds
nothing to release.
`

const backupHelp = `Back up one server to a file while it runs, or open an encrypted backup.

Usage: aerolvm backup --node <server> --output <file> [--json]
       aerolvm backup decrypt --input <file> --output <file> --identity <key>...
                              --sha256 <the backup's SHA-256>
                              [--cluster-id <id>] [--json]
       aerolvm backup verify --input <file> [--identity <key>]... [--cluster-id <id>] [--json]

The server takes a fresh Raft snapshot and writes the same archive as
sudo sandboxd backup on the node: its database, its cluster records, its
settings and its server key. Nothing stops, and its sandboxes keep
running. sandboxd restore reads the file, and restore --bootstrap starts a
new cell from it.

The file is kept only when its SHA-256 matches the one the server sent.
It is never written over an existing file. Each run takes a new backup:
it is not retried, and a server takes one backup at a time (exit 1 with
"try again" while another runs).

Send it to the server itself: --node names it, and another node refuses
the call and names the node it is. Needs an admin (fleet.admin). On a
cell that takes links, only the admin token and the operator's own token
may. Each call goes in the server's log with the caller, the size and the
SHA-256.

The file holds the server's keys, unless the cell uses wrapped key
custody. Keep it encrypted, where only the people who may restore the
cell can read it.

A server with SB_BACKUP_RECIPIENTS encrypts the backup as it writes it,
for those keys, and the CLI says so. Any one of the keys opens it:

  decrypt   checks the backup's SHA-256 against --sha256 first: the one
            the backup job recorded (status.backup.lastSuccess.sha256, the
            object's sha256 metadata, or what aerolvm backup printed).
            Anyone with a recipient's public key can make a file that
            opens, so --sha256 is required unless
            --insecure-no-input-sha256 is given. It then writes the plain
            archive to --output, and its SHA-256 to
            <output>.sha256. A restore of the plain file needs that SHA-256
            (sandboxd restore --sha256, restoreFrom.sha256) and refuses
            without it: anyone who can write a file could make one. It
            never writes over a file, and keeps nothing unless every byte
            checked out. The plain file holds the server's keys.
  verify    reads the whole backup and checks every byte, without
            writing anything, and prints its manifest. A plain backup
            needs no --identity.

  --identity <key>  an age key file, as age-keygen writes it (post-quantum
                    AGE-SECRET-KEY-PQ-1..., or X25519 AGE-SECRET-KEY-1...),
                    or awskms:<key ARN> for the operator's AWS KMS key, opened
                    with this machine's AWS credentials (kms:Decrypt).
                    Repeat it to try several. With a key, a plain file is
                    refused: an encrypted one was expected.
  --cluster-id <id> the cell the backup must be of (sha256:<hex>): the KMS
                    key opens only a stanza for it. Encryption keeps a
                    backup secret; it does not prove who wrote it.

sudo sandboxd restore --identity <key> also reads an encrypted backup.
`

const unplacedHelp = `List, keep or delete the sandboxes a restore left for you to decide.

Usage: aerolvm unplaced [list] [--node <name>] [--reason <reason>] [--json]
       aerolvm unplaced keep <sandbox>... [--node <name>] [--reason <reason>] [--yes]
       aerolvm unplaced delete <sandbox>... [--node <name>] [--reason <reason>] [--yes]

After the cluster's servers are restored from a backup, the backup may
not know about sandboxes made, moved or deleted after it was taken. The
cell does not guess: it leaves those sandboxes where they are, and nothing
starts, moves or deletes them until you or their node decides. This lists
them, one line each, with the node that has the sandbox and why it waits:

  pending              the node has not checked it against the cell yet
  unplaced             the node runs it, and the cell has no record of it
  placed_elsewhere     the node runs it, and the cell places it on another node
  other_incarnation    the node runs a different copy than the cell names
  unknown_incarnation  the cell places it on the node, with no copy to compare
  owner_gone           the cell names a node that is dead, removed or denied
  not_held             the cell names a live node that does not run it
  unproven             not from a restore: in a remote cell, the node came
                       back with it, and the cell has no record of it or
                       of its delete. If a record of its delete shows up
                       later, the node stops it and keeps its disk
                       (RUNNING no); keep then answers lifetime_deleted

FROM is who reported it: "node" (the node has the sandbox) or "cell" (only
the cell's record has it). --node and --reason narrow the list. Past 1,000
on one node, the node lists the first 1,000 and the count of the rest.

keep and delete act on rows of the list: the sandboxes you name, or every
row --node and --reason match. They read the list first and send each row
as it showed it, so a row that changed since is refused (row_changed), not
acted on. They ask first; --yes skips the question, and is needed off a
terminal.

  keep, node row    the cell places the node's copy on that node, and the
                    node ends its hold. The sandbox runs on as it was.
  keep, cell row    the cell's record is let go: the normal failover takes
                    it from here, as for any dead node.
  delete, node row  the node destroys its copy. A record the cell has of
                    another copy stays.
  delete, cell row  the cell's record and its lifetime are deleted.

Each row prints its outcome. kept, released, deleted, destroyed,
already_gone and not_frozen are done (a retry answers these too); any
other outcome exits 1. Two nodes with one sandbox answer two_copies to a
keep: delete one first. Each row goes in the cluster's action log with
the sandbox, the node, the outcome and your name.

list is read only. Needs an admin. keep and delete need an admin who is a
named person: an API token (avm_) or single sign-on. The operator token
is refused. They need every server on this release (aerolvm upgrade
finalize).
`

const createControlHelp = `Show, pause or resume new creates on the whole cluster.

Usage: aerolvm create-control [show]
       aerolvm create-control pause --reason "<why>"
       aerolvm create-control resume

pause stops every new create on every node, for maintenance or an
incident: a create is refused with 503 and a Retry-After, and the caller
does not see your reason. Sandboxes that run keep running, and a create
already on its way finishes. resume lets new creates in again. --reason
is required for pause; it goes in the audit log with your name.

show (the default) prints whether new creates are paused and why, the
cut-off grant (the budget a remote cell's gateways may spend while cut off
from it, set by Aerol's fleet manager), and who made the last change.

pause and resume read the record, then write it back at the version they
read. If someone changed it in between, the command stops and says so;
run show, then run it again. Running the same pause or resume twice
changes nothing.

This is not the create policy file (SB_CREATE_POLICY_FILE), which limits
what one create may ask for, and not the brake, which holds moves when
many nodes die.

Needs an admin who is a named person: an API token (avm_) or single
sign-on. On a remote cell only Aerol's fleet manager may change it, with a
fleet ticket. The operator token is refused.
`

const drainHelp = `Cordon a node, then wait until it runs no sandboxes.

Usage: aerolvm drain <name> [--timeout 10m] [--delete-sandboxes] [--migrate] [--evacuate]

Without flags, drain waits for the node's own users to stop or destroy
their sandboxes. It reads the node's counts each poll (GET
/v1/cluster/nodes/{id}), so it never pages the fleet's sandbox list.

Flags:
  --timeout D          give up after D (default 10m; 0 waits forever).
                       The node stays cordoned either way. Exit 1 on timeout.
  --delete-sandboxes   destroy every sandbox the node owns, running or
                       stopped, and wait until it owns none
  --migrate            first move the node's WASM sandboxes to another ready
                       worker with live migration
  --evacuate           move the node's failover.policy=recreate sandboxes to
                       other workers (stop here, start there, same ID and
                       link); the owners of the rest are told it is going
  --json               print {"node_id","cordoned","drained","migrated","evacuated","deleted"}

Examples:
  aerolvm drain wrk-2 --timeout 30m
  aerolvm drain wrk-2 --migrate --delete-sandboxes
  aerolvm drain wrk-2 --evacuate --timeout 30m
`

const deleteHelp = `Delete sandboxes, snapshots, tokens, join tokens or nodes, like kubectl delete.

Usage: aerolvm delete <kind> <name>... [--force]

Kinds: sandboxes (sb), snapshots (snap), tokens (tok), nodes (no),
jointokens (jt; delete revokes them). Unlike
get, delete always needs the kind, so a typo never deletes a sandbox. Each
prints <kind> "<name>" deleted. One that is already gone counts as deleted
(exit 0), so a retry never fails.

  sandbox    the same as aerolvm destroy, with the same --json results
  snapshot   deletes the snapshot image
  token      revokes the token; name it by ID (tok_...), never by name
  node       works for every role. A Raft server leaves the Raft
             configuration. A worker or ingress node is cordoned, its
             sandboxes are handed to other workers when they asked for
             failover, or else marked lost, and its ID is denied: other
             nodes refuse its calls and its gossip until it joins again as
             a new node. Drain it first; deleting a live node that still
             owns sandboxes needs --force. With --force, a node the
             cluster has no record of is denied too, such as one deleted
             after the backup a restore came from. Its line then says
             "denied: the cluster had no record of it", so a typo shows.
             Needs an admin.

Examples:
  aerolvm delete sb build-box
  aerolvm drain wrk-2 --delete-sandboxes && aerolvm delete node wrk-2
`

const apiResourcesHelp = `List the kinds get, describe, delete and approve take, with their short names.

Usage: aerolvm api-resources [-o wide|json|yaml|name]

  -o wide   add the verbs each kind takes
  -o name   print only the kind names

It asks no server: the kinds are this aerolvm's.
`

const topHelp = `Show the CPU and memory each node has reserved for sandboxes, like kubectl top.

Usage: aerolvm top nodes [<name>...] [-o json|yaml]

CPU% and MEMORY% are of the node's budget: what sandboxd may hand out
after overcommit. Placement decides on these reservations, so they say
whether the next sandbox fits. The numbers come from each node's last
capacity heartbeat; a node with none fresh shows -. On a single node (no
cluster), the one row is named after the API host. Needs an admin in a
cluster.

Example:
  aerolvm top nodes
`

const clusterInfoHelp = `Show where sandboxd runs, its version, the Raft leader, the members by role,
and the cluster version (the lowest FSM ops version a live member runs).

Usage: aerolvm cluster-info [--json]

Needs an admin.
`

const configHelp = `List and switch saved contexts: one login per cluster.

Usage: aerolvm config get-contexts
       aerolvm config current-context
       aerolvm config use-context <name>
       aerolvm config rename-context <old> <new>
       aerolvm config delete-context <name>
       aerolvm config view
       aerolvm config import <file> [--name N] [--use]

"aerolvm login <url> [--name N]" saves a context, named after the host
unless --name says otherwise, and makes it current. Contexts live in
contexts.json beside config.json; config.json always holds the current one,
so older aerolvm versions keep working. view never prints a token. import
reads a login file (api_url, token, optional name and team) or another
contexts.json; it becomes current when there is none, or with --use.

Every command takes --context <name>. Which login a command uses, first
match wins: --context, then SB_PAT_TOKEN / SB_API_URL, then AEROLVM_CONTEXT,
then the current context.

Examples:
  aerolvm login https://api.staging.example.com --name staging
  aerolvm config use-context prod
  aerolvm get nodes --context staging
`

const auditHelp = `Verify nodes' audit logs against the heads their S3 witness locked, or
search them for what a caller did.

Usage: aerolvm audit verify --witness s3://<bucket>[/<prefix>] --since <when>
                            (--export s3://<bucket>[/<prefix>] | --export-dir <dir>)
                            [--local <node-id>=<secrets.jsonl>]... [--node <id>]...
       aerolvm audit search --since <when> (--export ... | --export-dir <dir>)
                            [--caller <id-or-name>] [--kind <kind>] [--sandbox <id>]
                            [--result <result>] [--until <when>] [--witness ...]
                            [--local ...] [--node <id>]... [--limit N]

audit verify

Checks that every head the witness recorded since --since links to the next
one through the audit records, in the order they were witnessed. Records
come from the off-node export, then from a copy of the node's local log for
records not exported yet. Run it anywhere but the node you are auditing.

Results, per node and overall (the worst wins):
  PASS        every head in the window links to the next one (exit 0)
  FAIL        a head is forged or rolled back, a link is missing, the export
              forks, a head key was hidden, or the witness refutes a
              retention stub: a head it stored after now minus --retention
              names a record before the stub (exit 1; also used when the
              check cannot run)
  INCOMPLETE  nothing contradicts the witness, but heads newer than the
              evidence have waited longer than --max-lag, or a
              retention stub is not proven: no head the witness stored
              before now minus --retention names it or a record after it
              with only whole records between, and no pinned move holds
              it with a later stub of the same move; or no witnessed head
              names the whole record right before it (for a record in
              a pinned move, the record right before the move's
              header); or a stub comes after the retention anchor's
              record, which only a release before v0.8.1 cut; or the
              node's own retention checkpoint is more than a day before
              the cutoff, so it keeps records longer than --retention
              (exit 3). INCOMPLETE is never a pass

Flags:
  --witness URL     the witness bucket and prefix (SB_AUDIT_WITNESS_S3_*)
  --since T         window start: an RFC3339 time, a duration (720h) or days
                    (30d). Required; keep exports at least this long
  --retention D     the nodes' audit log retention (SB_SECRET_AUDIT_RETENTION_DAYS;
                    default 30d). A carried record cut to a stub must be
                    older than this, or than the retention its old node
                    pinned on the move, whichever is longer; a move the new
                    node holds only as stubs counts as kept only if its pin
                    is that old
                    It also sets the cutoff retention stubs are judged
                    against, which the report prints. Give the servers'
                    real value: a node's own checkpoint never loosens it
  --export URL      the S3 audit export (SB_AUDIT_EXPORT_S3_*)
  --export-dir D    batches saved from a webhook or bus receiver, laid out as
                    D/node=<id>/YYYY/MM/DD/<batch>.jsonl
  --local N=PATH    a copy of node N's secrets.jsonl (repeatable; a bare PATH
                    works with exactly one --node)
  --node ID         check only this node (repeatable; default: every node in
                    the witness)
  --max-lag D       how long a head may wait for its records (default 15m)
  --fetch-concurrency N
                    S3 export batches downloaded at once (default 32, 1 to
                    256). Every batch is still read and checked; this only
                    sets how many GETs overlap. Downloads wait in a
                    temporary directory that is removed when the check
                    ends, Ctrl-C included
  --region R        AWS region for both buckets
  --endpoint URL    S3-compatible endpoint
  --path-style      path-style S3 addressing
  --json            print the full report as JSON

Credentials come from the standard AWS chain and need read access only.

audit search

Prints every record in the window that matches the filters, then each node's
verdict. The records are read the way audit verify reads them, so every one
printed links into its node's chain; with --witness the heads are checked
too, without it only the links. Exit codes are audit verify's.
With --witness, a record that sits before a retention stub that follows a
record no head names, with no head vouching for it, is marked unchecked:
in --json as "unchecked": true, in text by a note after the node's records.
It may have been written in place of the real ones.

  --caller C        the caller's id (tok_..., operator, system:lifecycle) or
                    display name (an email, ignoring case)
  --kind K          api, secret_open, egress, auth_denied, ...
  --sandbox ID      records about one sandbox
  --result R        ok, denied, error (api records); success, failure
  --until T         window end, same forms as --since (default: now)
  --limit N         print at most N matches (default 1000, 0 = all); the
                    walk and the verdict always cover the whole window
  --witness URL     also check the witnessed heads, as audit verify does
  --node, --local, --export, --export-dir, --since, --retention, --max-lag,
  --fetch-concurrency, --region, --endpoint, --path-style, --json
                    as for audit verify

Examples:
  aerolvm audit verify --witness s3://acme-witness/witness/ --since 30d \
      --export s3://acme-audit/audit
  aerolvm audit verify --witness s3://acme-witness --since 2026-10-01T00:00:00Z \
      --export-dir ./audit --node node-1 --local ./node-1-secrets.jsonl
  aerolvm audit search --export s3://acme-audit/audit --caller ana@acme.com --since 7d
  aerolvm audit search --export-dir ./audit --kind api --result denied --since 30d
`
