# Azure frontend publication contract

This path publishes the existing Linux application's frontend independently of
native governance activation. Source changes, successful CI, frontend publication,
authenticated browser acceptance, and governance acceptance are separate results.
The publisher never starts agents, opens the maintenance gate, restarts a service,
changes a backend/configuration/database file, or writes the mounted static tree.

## Fixed scope and identities

- Source: the existing /srv/abit-dev-linux/abit-ai-orch21-pr32-integrated-20261128 checkout.
- Runtime: the existing releases/20261031-live-0.11.4 runtime under /srv/abit-dev-linux/abit-ai.
- The current alias, abit-ai.service PID/start ticks, command digest, database
  inode, unit/drop-ins/launcher, backend files, configuration files and persisted
  config-table hash must match the read-only plan throughout publication.
- The only writable runtime subtree is runtime/open_webui/frontend.
  runtime/open_webui/static stays read-only.
- Azure pool ABIT-AI-PLATFORM-ABIT-DEV-LINUX; agent ABIT-DEV-LINUX-ORCH21 / 258.
  Canonical and Azure checkouts must be clean at the same exact forty-character
  commit, including the source-pinned helper, tests, contract and YAML.
- An explicit completed, succeeded pipeline 191 run supplies
  orch21-exact-sha-test-evidence/orch21/frontend-production.tar.gz.
  Its artifact ID, SHA-256, build summary, seven-suite Vitest JSON attestation,
  native Node TAP-derived attestations and publisher-boundary attestation must
  match the real run/source/agent. No build or latest-artifact selection occurs.
- An explicit completed, succeeded pipeline 201 run supplies the
  orch21-core-backup-hashes summary. The root-private original result/intent,
  all seven original artifacts, independent sidecar descriptors and restore
  proofs are checked. Backup must be at this exact commit; a plan or publication
  requires it to be at most 24 hours old. Rollback revalidates the retained original
  backup and current prestate and requires a new short-lived rollback approval.
  The unsigned backup is preservation evidence, not release approval.
- Existing System.AccessToken is passed once through stdin. The helper queries
  only fixed dev.azure.com/abit-consulting/Common build endpoints with redirects
  and proxies disabled. It creates no PAT, new permission, token file or login.
  Missing existing read access holds the operation.

## Plan, approval and publish

Queue azure-frontend-publish.yml manually with action=plan, a unique operationId,
expectedCommit, ciRunId, ciArtifactId, ciArtifactSha256, backupRunId and
backupResultSha256. Plan has no writable runtime mount. It writes an exclusive
root-private plan and a bounded public digest/change/mismatch summary.

The existing private trust directory is root:root 0700. All original plan,
approval-envelope, intent, backup, applied-state, journal and result files are
flat root:root 0600 files there; no new source or private directory is created.
Private names use frontend-<operationId>.<suffix>. An operation ID is 8–80
ASCII letters/digits/underscore/hyphen, beginning with a letter or digit.

A ready plan supplies an explicitly unsigned approval_input. The existing
operator-delegated release approval process must review that exact plan and sign
its canonical sorted compact JSON using the existing release_approval identity.
No job signs, generates a key, or treats unsigned input as approved.

The envelope is exactly {approval, signature}; signature is Base64 Ed25519 over
the approval JSON without a trailing newline. The existing release_approval.pem
public key is pinned to SHA-256
47faa6ae87933e92f41886e1241b320de1b04f1049a53084c96e3be6e1506ac5.
Public key custody must remain root-owned and not group/world writable.

Approval schema is abit.orch21.frontend-publication-approval.v1. Publish purpose
is abit.orch21.frontend-publication.v1.publish. In addition to the fields printed
in approval_input, issued_at_unix and expires_at_unix must be integers with
issued <= now < expires <= issued + 3600. It binds the operation, exact plan and
source map, successful CI run/artifact, verified backup, frontend/static/control
fingerprints, exact mutable-path list and explicit false flags for retry,
static/backend writes, service restart and general autonomous governance.

Place the approved envelope at frontend-<operationId>.publish.approval.json
through the existing operator custody process. Queue the same explicit inputs
with action=publish, exact planSha256 and exact approvalSha256. The helper rereads
all original inputs and prestate. Its original publish.intent.json is exclusive:
a second attempt for that operation is held, including after cancellation.

Before changing a served file, the helper privately archives and reads back the
complete frontend and static trees, including exact file bytes and directory/
custody metadata; it also preserves the exact candidate archive. It reserves
45 GiB of free disk, with additional headroom for backups, candidate expansion
and temporary files. Existing old assets, Developer/Slack standalone directories,
and absent-from-candidate overlays are retained.

## Archive and write boundary

The gzip tar accepts bounded regular files/directories only, including the
normal ./ prefix emitted by pipeline 191. Absolute paths, parent traversal,
aliases/duplicates, control characters, backslashes, links, devices, sparse
files, set-ID metadata, file/directory conflicts and resource-limit violations
hold before runtime mutation.

Every candidate static/<path> must be byte-identical to the separately mounted
static/<path>. Missing or different files are reported individually in the plan;
none are overwritten or silently skipped as accepted. This protects branding
and the existing static mount while making any further compatibility work
reviewable.

Before building, pipeline 191 obtains exactly five fixed tracked assets through
Git worktree filters according to their declared CRLF attributes. It verifies all
five source-pinned hashes before materializing those CI working files, avoiding
Git checkout stat-cache skips while preserving their ownership and permissions.
Each materialized file must clean-convert to its original HEAD blob before a
five-path info-only index update rematches cached file metadata. A configured
executable post-index-change hook holds the operation. HEAD, tree and every
staged path/mode/blob entry must remain identical, with empty Git status. The
same bytes are checked in the generated build and unique regular archive
members. The build summary records fixed_asset_sha256; no generated file is
rewritten.

Main and worker source maps use the stable historical open-webui-custom/
namespace for relative node_modules/ source labels. Application paths, mapping
data, source contents and executable bytes are preserved. Linux remains the
authoritative source and deployment environment. Maps remain included and
subject to the existing immutable-file collision checks.

Existing _app/immutable names may only be identical. Existing root JS/CSS
overlays and Developer/Slack modules may only be identical. Existing mutable
files are restricted to index.html, 200.html, 404.html, manifest.json,
manifest.webmanifest, service-worker.js and _app/version.json, with the exact
changed subset signed in the approval. Other collisions are reported for review.
Reviewed absent root assets may be added, including authored CSS whose prior
equivalent was inline. New candidate files are retained by rollback.

Writes use anchored no-follow parent descriptors, exclusive pending files,
fsync, and Linux renameat2. Additions use NOREPLACE. Replacements check the exact
preimage immediately before EXCHANGE and verify the displaced inode/bytes
before discarding that displaced copy, whose full original is already preserved
in the private archive. A racing preimage is reverted only while both exchanged
inodes still match exact observations; otherwise the operation is held with
original pending/journal evidence intact. No blind retry follows uncertainty.

Assets precede mutable files; index.html is last. Each effect has a private
durable intent and observed result. The known applied record is preserved
before HTTP checks, so a failed readback after a known completed installation
does not erase rollback evidence.

## Readback and scoped rollback

Readback checks unchanged runtime/control/static identities, healthy /health,
the same /api/config bytes, the new root index's asset references, and exact
old plus new public asset bytes. Legacy v=<cache-key> asset queries are treated
as references to the same static file. The only accepted HTML transform is the exact pair of Developer/Slack navigation
script tags, in their evidenced order immediately before the first closing head.
Each tag must occur once with the preserved navigation file's exact mtime/size
version token. Removing only those two tags must reproduce the intended index
SHA-256, including its inline Svelte bootstrap. Both raw and normalized served
HTML digests and both retained navigation file probes are recorded.

A published summary means file installation and these bounded HTTP checks
completed. Authenticated browser checks (login, existing chats, projects,
instructions, configured Linux connector, Automations Map/Manage/Daily and
edited controls) remain required. The publisher never claims governance
activation or general autonomous governance acceptance.

Rollback has separate purpose abit.orch21.frontend-publication.v1.rollback,
an exact original applied_sha256 in the approval, and a separate exclusive
rollback intent. It requires a genuine completed applied record and unchanged
candidate prestate. It restores only known replaced mutable files from the
verified original frontend archive with candidate-hash/inode CAS; index is last.
It retains every new immutable asset and leaves unrelated/backend/static/data
files untouched. Unknown or partial unobserved outcomes require original-record
reconciliation; no automatic replay, cleanup, whole-tree copy, or service restart
is permitted.

Azure uploads only frontend-publication-summary.json. Tokens, private backup
bytes, configuration contents, raw process commands, private paths and original
private journals do not enter pipeline artifacts. Source fixture tests execute
only in the approved Azure CI; local AST/YAML checks are not deployment tests.
