# ABIT.AI ABiTdot-only governed execution migration — ABIT-ORCH-21 candidate

This package contains the current candidate source operations, exact installed preimages, and a read-only verifier. It is a **review package**, not an installation instruction. `release-manifest.json` is the sole source of truth for file hashes and operations.

## Architecture

- ERPNext remains the task/project system of record.
- ABIT.AI Governance owns eligibility, role binding, WorkPackets, claims, fencing and publication.
- ABiTdot is the only AI model executor for PM, Architect, Developer and QA.
- Authenticated ChatGPT Relay transports Dot requests and responses.
- The existing governed MCP Gateway executes scoped tool actions and stores durable receipts.
- The delegated release operator uses a source-reviewed deterministic action adapter; it executes only an admitted structured operation through the governed gateway and is not a second model/CLI.
- The legacy ERP standard-agent scheduler and CLI-owned execution route are retired/fail-closed. Historical run ledgers remain untouched.

## Important configuration prerequisite

Read-only service environment readback found the owner-provided `ABIT_CHATGPT_DOT_URL` and authenticated owner binding in the existing runtime environment; the owner matches the governance roster and Relay's registered primary Dot mapping. This is configuration evidence, not a positive eligible job-bound scope or production dispatch proof. Preserve the secret values and their current service ownership.

Linux Relay defaults are source-configured to `http://127.0.0.1:8810` and `/srv/abit-dev-linux/relay-runtime/secrets/relay.token`, with explicit environment overrides and owner-only token-file validation. The Core service has not been restarted.

## Historical preservation

The six terminal legacy ERP task records in `erp-task-resolution.sqlite`, the governance executor/receipt tables, all original request IDs, WorkPackets, operation IDs, hashes, checkpoints and uncertain provider requests are preserved. Historical Codex material is retained as inert text under `docs/retired/codex/` and `deployment/retired/`; it is not active source, test discovery, a manifest or a service drop-in.

The live Codex-only model modules and config/token files are not deleted by this source preparation. Runtime module deletion is represented by exact-hash operations in the manifest; the Codex config/token files are explicitly post-acceptance cleanup only.

## Verification

Run `python deployment/abitdot-only-continuation-20261123/verify_release.py` for source/preimage checks. Add `--live-runtime /srv/abit-dev-linux/abit-ai/current/runtime/open_webui` to verify exact current installed preimages and preserved lineage. The verifier also accepts `--manifest` and `--source-root` for a detached exact-commit package. It is read-only.

The historical in-tree draft has 62 Core file operations and seals 320 unplanned live Python modules by path, SHA-256, mode, size, owner and group. The detached exact-commit candidate has 64 operations and 319 preserved modules; its manifest must be verified separately. The prior ORCH-10 result file is retained as `test-results-orch10-historical.json`; it is not current ORCH-21 acceptance evidence. Preflight verifies the complete installed Python inventory and both directions of the staged import closure before a Core stop; installed readback verifies the preserved inventory again. This retains live Slack routes, generic automation attempts/leases and completed-chat continuation while retiring the old ERP scheduler, Codex catalog, selected-model dispatch and alternate Dot runner. The draft manifest remains unready and its embedded `worktree.head` is historical; only a detached manifest bound to the eventual clean PR commit may be authorized.

## Delegated release custody

The project owner delegated security review, operations, ERP deployment, QA and final approval to this ABIT-DEV-LINUX chat because no separate staff is available. `owner-delegated-single-operator.json` transcribes those instructions; it is **not** an external signature. Protocol-2 review, QA and approval receipts must disclose the same operator and the delegation source digest. Distinct Ed25519 role keys remain mandatory, and the runtime, owner, receipt, backup and no-replay gates remain unchanged. The root-owned public trust directory is `/etc/abit-ai/orch21-release-trust`; private signing keys are separately held in `/etc/abit-ai/orch21-release-signers`, both mode 0700. Their creation and local pin verification do not authorize a release; exact-commit CI, signed evidence and the approved activation adapter are still required.

## Deployment gates

Do not install until all are true:

1. Owner-provided Dot URL and matching owner binding are configured in Core and Relay; authenticated positive job-bound scope proof succeeds.
2. A non-production eligible invocation is queued/running and can be scoped without creating a provider request.
3. The approved delegated service controller passes a fresh namespace canary. This dev shell lacks that delegated cgroup, so its actual `bwrap` test is explicitly skipped and cannot supply this receipt.
4. A supported authenticated operator recovery/handoff is established; no owner JSON edits or lease clearing.
5. The fixed owner-route v2 activation/rollback adapter is constructed from the exact signed manifest, private full guest operator manifest copy, stopped-writer guest journal backup and installed source readbacks. The CLI rejects apply, rollback and acceptance modes when either private artifact is missing.
6. The detached manifest pins the approved ERP site ID. Signed native ERP dependency readback proves the exact merged dependency heads are deployed and migrations verified on that site. Required CI is green; the material Dot-only scope receives fresh release authorization under the disclosed owner-delegated single-operator policy. No independent human review is claimed.
7. Exact preimages, database backup (including WAL/SHM), rollback material and service health are verified.

The controller pins a clean source commit and checks the entire file plan before a Core stop. Detached, role-specific Ed25519 receipts bind the raw manifest digest, release ID and commit; an embedded manifest self-hash cannot authorize release. The reviewed source must also pin the exact operator-owned trust directory and SHA-256 of every receipt role's public key. This branch pins a root-owned 13-role public-key trust directory. The v2 CLI binds its fixed action adapter only after source, role receipts, the signed held-route prepare acknowledgement and private guest artifacts agree. Without that evidence preflight reports a missing adapter, and apply refuses unapproved injected actions before any command. Every operator action and file change records a durable intent. A file confirmation follows file-data and containing-directory sync; explicit rollback syncs restored data and directory changes before reporting success. An uncertain acknowledgement holds maintenance and requires approved operator reconciliation, with no automatic second stop, start, rollback or provider replay. Release approval must bind the SHA-256 of each already verified signed pre-release receipt envelope in `evidence_envelope_sha256`, so changed or missing evidence blocks activation. The manifest also pins per-file preimage and candidate ownership. Replacement keeps its original UID/GID; a new file inherits the pinned owner of its existing parent directory. The approved operator adapter must install and restore those exact owners, and readback rejects owner, mode, hash, retired-module or runtime-symlink drift. Post-deployment acceptance rechecks the complete signed pre-release approval set, the exact owner/epoch-bound deployment journal, installed files and the approved adapter's live identity before it evaluates the separately signed ERP readback from the manifest-pinned site with integer counts for exactly one canary result and zero duplicate work. The journal is a private local ledger, so IT/Security must bind its digest into the approved operator evidence.

As of 2026-12-04, the canonical ABIT-LLC platform main is `b47b0d4270408d8d248a0fbce9aef2ccb61d5ccd`; ERPNext main is `7788b57f59d986e96aaad76b6813cfd5c4458c90`. The platform and ERP dependency PRs are merged and exact-main Azure run 10965 passed 14/14 tasks. This in-tree manifest remains historical and `ready_for_production=false`; it has no release ID, site deployment identity or final source binding. The v2 single-operator signoff policy records the project owner's delegation and requires signed receipts to disclose the same operator, with distinct role keys and all runtime guards intact. The trust pins and source-only `SignedV2RouteCas` now have local tests; their updated candidate still needs exact-SHA full CI. The signed CAS helper writes a private intent before the one original Core compare-and-swap and signs only an exact route readback. It is not the full production activation/rollback adapter. Stopped-writer backup, signed manifest/receipts and one-result/zero-duplicate canary are still required. No Core or Relay restart, serving ERP image switch, original-request replay or production deployment is claimed by this source preparation.

Protocol-2 acceptance now has a separate read-only `verify_v2_acceptance` gate. It requires the fully acknowledged one-shot activation journal, unchanged live owner route and old-primary identity, a signed operator journal digest, signed ERP and successor receipts bound to the same release, exact original packet/handoff/reply digests, one ERP result, zero duplicates, and a current guest post journal with no uncertain rows. The verifier is read-only; its CLI mode binds the same fixed adapter from signed evidence and reads the live Core, guest, Relay and Edge identities before acceptance can be claimed. The synthetic Relay fixture signs its binding at the original submission time so recovery compares the same original receipt across a wall-clock rollover.

## 2026-12-04 source adapter update

The fixed action adapter now has a source-reviewed CLI binding for preflight, apply, acceptance verification and explicit rollback. It requires root custody, the exact clean source and signed role receipts, a private full guest operator manifest copy matching the release pin, and the stopped-writer guest journal backup. Before the one original route enable CAS, the controller directly checks all five new Core/guest/bridge/tunnel units are active. A missing service blocks before an activation journal or CAS intent is opened. That earlier rollback stopped only those five units and used the raw image rollback. The 2026-12-07 completed-ERP policy below supersedes that incompatible final adapter.

This source binding does not stage or install any runtime. A production release still needs a detached ready manifest, all signed pre-release readbacks, exact-head CI, backup and namespace proof, an admitted owner scope, deployed-identity readback and one approved ERP result with zero duplicates.

The production v2 verifier binds the primary public verification pin to the same Ed25519 public bytes as the route-only Core signer, while keeping the signing role distinct from all secret/token roles. The inactive private Core staging audit is held outside source; it does not authorize activation.

## 2026-12-04 reviewed source-pin candidate

The source-pin branch binds the current owner, target, trust hashes, private paths, route epochs, release ID and old-primary identity in Core, Relay and guest client source. These pins are fail-closed runtime inputs, not deployment approval. The proposed canary Project `PROJ-0203` was absent on the ERP site at the latest readback and remains a release prerequisite; series state alone does not reserve it. Any old-primary restart or identity drift requires a new reviewed source change and exact-SHA tests. PR #40 merged at platform main `2e9d8578f73c0e9e197e40572f3298718c28b363`; its Azure run 10971 passed 14/14 tasks at source `7e16078150d1f806297d5cdbec57dae6a9410952` with evidence artifact `DFBDEFD8D2B388D49ADB53E929C9ED516E0510A23883DC90822BD8270817A88601`. The dedicated Azure agent is online in pool 121. The exact-SHA Azure pipeline automatically tests merged `main` using the build source commit and source-pinned ERP dependency heads; pull request candidates still require an explicit exact-SHA queue. No production activation is inferred from the runner or CI pass.

## 2026-12-04 inert canary Project preflight

The release gate accepts the already-created `PROJ-0203` only when signed ERP route evidence contains exact before-install and current readback digests, with governance and task automation disabled at both points, the site scheduler disabled at both points, zero tasks, zero old-Core work and zero v1 outbox rows. The route and secret must be installed and read back before the Project is made eligible. A missing, mixed or extra field fails closed. This preserves the existing ERP record and does not authorize a live job or replay.

## 2026-12-04 isolated guest Python dependency

The guest's system Python has no `httpx` and its Ubuntu `websockets` package lacks the protocol-2 client's `additional_headers` and `proxy` arguments. The separate v2 service therefore uses `/srv/erp/channel-v2-separate/venv/bin/python` with the source-sealed requirements lock. The old ERP channel and all serving containers retain their own runtimes. The v2 service stays off until the pinned environment, signed release and route preflight are complete.


## Separately signed ERP deployment phase

The final owner-route controller still requires deployed ERP dependency and legacy-channel evidence before route activation. The separate erp_stage_controller.py provides the missing preceding phase; it cannot activate the v2 route, submit ERP work, satisfy final release receipts by itself, or replay an uncertain native command.

The stage manifest pins the exact clean platform commit, tracked controller/transport/guest and legacy-channel source bytes, canonical ERP commit/tree, three candidate images, eight original containers, fixed SSH route, old Core identity and private guest plan. Six distinct, pinned Ed25519 roles sign the stage-only purpose: operator recovery, backup, delegated review, exact-SHA Azure CI, QA and release approval. The approval binds the other five signed envelopes and the exact guest plan. Signatures are fresh for at most one hour; read-only reconciliation validates the original authorization at the journal's recorded opening time.

A stopped-writer backup and independently verified restore are necessary. Before deployment, an isolated migration rehearsal must additionally establish additive schema compatibility with the exact old application and preservation of the other shared site. The proof binds "bench --site erp.abit.ai migrate --skip-search-index" followed by synchronous "bench --site erp.abit.ai build-search-index"; ordinary migration would enqueue indexing work and cannot supply this proof. No schema rollback claim is inferred from a successful archive restore.

The compatibility proof must also bind the exact metadata-preservation subplan and a reviewed data-change report. It must establish preserved business data, shared-site data, custom configuration, per-user workspace visibility and the runtime source inventory, with zero unreviewed deletions. A schema-only success cannot authorize staging.

The signed subplan protects five existing custom Workspaces and one personal Workspace Sidebar, including all 79 parent/child rows. Native Workspace exports are created only during the fenced migration; their exact paths, absent preimages, bytes, hashes and ownership are approved beforehand. Native import must skip the existing documents, retaining their identifiers, roles, modules, contents and timestamps. The only approved database correction is the personal Sidebar's standard flag from 1 to 0. Every export is preserved privately, then removed by exact hash after migration and indexing. The original 269-file candidate package and protected rows must be verified before any worker or ingress is started. The complete installed framework orphan-cleanup selectors are pinned and checked against the reviewed scope. Immediately before migration, no unreviewed or remaining orphan candidate may exist; a new custom entity blocks deployment for a refreshed review. After export removal, only the same five protected Workspaces may match that selector. Future migrations require the same preservation path.

The candidate source inventory is tied to all three pinned image package-tree labels. Its cache policy forbids additional bytecode files. The signed plan therefore adds exactly PYTHONDONTWRITEBYTECODE=1 to the four new application containers; every other environment entry and runtime setting retains its original value. The original containers and their existing caches remain untouched. Preflight and rollback inspect their database rows without applying the candidate-only inventory policy.

Rollback verifies the protected records before restarting original workers. If the Sidebar correction was durably recorded and its exact expected postimage remains present, that supported custom classification is retained on image rollback. A pre-cutover drain cancellation verifies the original preimage instead. Any unrecognized data change blocks recovery rather than triggering a database restore. Completed read-only reconciliation repeats the full container, metadata and source checks.

The guest preflight verifies exact live preimages, backup age/hash, queue observations, legacy file/unit rollback bytes, candidate configuration, source pins, mounts and inactive v2 services. A busy queue is reported as requiring a drain. The one original stage command records a durable exclusive intent before fencing both shared sites and stopping producers. It leaves the original workers and backend running during at most 300 seconds of read-only drain observations. Only a verified empty queue with idle workers allows worker shutdown, replacement of the four application containers while preserving four infrastructure containers, one migration, installation of the reviewed legacy channel and service restart. Actual authenticated HTTP queue registration and fresh worker readback are required before completion. CLI-only metadata is not treated as serving HTTP proof.

The root operator executes the manual azure-erp-stage.yml pipeline on the existing approved Azure agent, from the same existing source checkout. Its prepare and verify-preparation parameters install or observe only nine signed private guest inputs through the source-pinned artifact helper. The helper keeps the old operator bytes, uses the same global operation lock and an exclusive preparation intent, and never edits the live application, services or site configuration. Its preflight, stage, verify and rollback parameters select fixed deployment-controller operations. Manifest, guest copy, signed receipts and local journals are private files in the existing root-owned release-trust directory; no credentials enter Git or the Azure result artifacts. The normal exact-SHA pipeline tests all three ERP-stage test modules and publishes a separate summary containing source hashes and the test-log digest. A CI pass is not a deployment.

A timeout or inconsistent acknowledgement leaves the original intent held for read-only reconciliation. A new stage invocation cannot reopen it. Explicit rollback requires a new, fresh rollback_erp_stage_only approval bound to the original host journal, guest intent and stage approval, with its own command ID and exclusive journal. It restores the original containers, runtime files, site configuration and service units; it never restores a database or replays a business operation. Uncertain migration/index execution blocks rollback until the original process is positively reconciled. A timed-out drain preserves the original busy workers and backend. A separately signed cancellation is restricted to proven pre-cutover drain phases with no replacement or migration; it restores original site configuration and producers without stopping or restarting those workers. The historical Docker-only rollback cannot substitute for this stage-aware recovery.

Source preparation, CI success, ERP-stage completion and final route/canary acceptance remain separate states. A stage result explicitly reports that final release receipts are unsigned, v2 activation was not performed and production acceptance has not been proven.

At the ERP-stage handoff, the final v2 adapter still called raw Docker rollback, which correctly refused an ERP-stage intent. The 2026-12-07 route-only rollback below addresses that mismatch by retaining the separately verified ERP deployment; it does not authorize full ERP rollback or establish final canary acceptance.

## 2026-12-07 completed ERP baseline and v2-only rollback

The final owner-route adapter now treats the separately reconciled ERP deployment
as its baseline. It never changes an original stage, install, recovery or
completion journal to make a later readback pass. The historical Docker
`readback`/image rollback and the separately authorized ERP-stage recovery
controller keep their original guards.

A new `completed_erp_baseline.py` contract is carried inside the existing signed
`erp_dependencies` receipt. The final manifest pins its baseline digest. The
contract also binds the exact historical completion request, six private host
evidence artifacts, all six immutable guest source/intent digests, the corrected
legacy guard, eight current containers, four retained original containers, three
images, both site configurations, five legacy unit files, 79 protected metadata
rows and the 269-file source inventory in all four application containers.
Historical raw reconciliation evidence is compared without rewriting or
normalizing its container hashes.

Before activation, the signed baseline observation must be fresh. The fixed
adapter additionally obtains a fresh challenge-bound read over the existing
pinned SSH route. It loads only the source-pinned historical completion and
recovery programs and calls their read methods under the original operation
lock. No historical effect, start, migration, rollback or journal-write method
is called. The new read-only wrapper verifies the v2 service against the current
phase explicitly: active during activation/acceptance, inactive after v2-only
rollback. Original journal hashes are checked before and after the observation.
The actual authenticated HTTP identity and native governance queue/worker
readbacks are repeated.

The final rollback policy is now `retain_verified_completed_erp`. A separate
signed manual rollback approval must bind that policy, the exact completed ERP
baseline digest and original activation journal, and explicitly prohibit ERP
stage rollback. The controller holds the route with a new epoch, stops only the
five new v2 units, preserves the latest guest post journal including uncertain
rows, and verifies the completed ERP deployment and old primary remain intact.
The result reports `erp_stage_retained=true` and
`erp_rollback_performed=false`. It does not claim that original ERP images were
restored. A full ERP rollback remains a separate recovery requiring authority
and a reviewed adapter that understands the completed recovery lineage.

These changes do not provide operational receipts, install a runtime, enable a
route or create an ERP task. The historical in-tree manifest is still not a
production manifest. New exact-SHA Azure tests and signed operational evidence
are required.

## Signed bounded canary phases

The original --apply/--verify-acceptance release path still requires every
original pre-release role, including accepted Dot and MCP job receipts. The new
explicit canary path has separate immutable authority for preparation and final
acceptance. It does not make those job receipts optional.

The signed enrollment permit authorizes one exact native Project transition for
the fixed owner, PROJ-0203, target and epoch. It binds the actual prior Project
revision, authenticated actor, native SRS snapshot and sole inert Task baseline.
It allows zero invocations, zero Task creation, no claim/scan and no successor.
The signed execution permit separately binds the already adopted Task, revision,
source modification, PM identity, ERP user, adoption, original immutable
WorkPacket and supported native Start transition. It allows one original
invocation, only context.read/context.confirm, a continue checkpoint and no
external writes or successors.

Future native event IDs are intentionally absent from both permits. The native
outbox sends immediately after the underlying transaction, so an invented or
pre-dispatched event cannot be used to break that ordering. The Core receiver
authenticates the genuine HMAC event, checks the exact signed transition and
fresh native readback, then atomically retains the first event's ID, payload
digest, permit digest, native baseline digest, SRS digest and Task ID in the
existing private inbox/event ledger. A different second event is denied.
Enrollment and execution must retain the same actual Task and SRS snapshot.
The SRS digest and full WorkPacket digest are separate identities.

The controller verifies every guarded source file in the 17-file runtime
inventory. Its fixed store installs only the reviewed signed permit, existing
release-approval public key and immutable runtime identity in the existing
private owner-route data directory. The three public policy files are root-owned
0444; directory custody is unchanged. No private key is created or copied.
Each install records an exclusive immutable intent and separate phase journal.
Execution replaces only the exact original enrollment permit. An unknown
outcome retains the intent and blocks another install; it is never retried
automatically. Permit expiry blocks new runtime effects.

The CLI uses the normal manifest, source-root, trust-dir, receipts-dir and two
private guest-artifact arguments with exactly one of:

| Mode | Permitted effect |
| --- | --- |
| --canary-preflight | Read source, signatures and enrollment readiness only |
| --canary-prepare | Separately authorized preservation, fixed private runtime installation, original absent-to-held CAS and start of the five existing v2 units |
| --canary-enroll | Install the zero-invocation enrollment policy, then perform the one acknowledged held-to-enabled route CAS |
| --canary-execute | Install the one-original execution policy after signed actual adoption and live enrollment-pin readback; does not Start a Task |
| --canary-accept | Read actual original job/result evidence and live runtime/event pins |
| --canary-rollback | Separately approved route-only rollback retaining the reconciled ERP stage |

All modes run through an approved Azure deployment entry point, after exact-SHA
CI. The source tree does not authorize local deployment. In particular, enrollment
still requires the reviewed runtime already installed, all five pinned v2 units
active, the route held and its original prepare acknowledgement verified. The
phase helper does not copy runtime files, start services or create a route as
an implicit prerequisite.

Phase artifacts in the existing private receipt directory use these names:

- <release>.v2-canary-enrollment-permit.json and
  <release>.v2-canary-execution-permit.json contain the separately signed permits.
- <release>.v2-canary-enrollment-approval.json binds all eight static signed roles
  and the exact enrollment permit.
- v2_canary_enrollment.json is separately signed ERP readback of the real processed
  enrollment event, native SRS and sole adopted Task, with zero original
  invocations/provider requests/successors.
- <release>.v2-canary-execution-approval.json binds that real readback, the original
  enrollment approval/journal, activation journal and exact execution permit.
- <release>.v2-canary-acceptance-approval.json binds both immutable phase journals,
  the prior execution approval and every actual signed Dot, MCP, operator
  deployment, ERP result and no-successor envelope.
- <release>.v2-canary-<phase>.journal.jsonl and
  <release>.v2-canary-<phase>.install-intent.json preserve original install outcomes.

The historical zero-Task route-install proof is never rewritten to describe the
later adopted Task. New signed Task/adoption evidence supplements it.
Final acceptance requires actual event IDs and body hashes from both live
query-only inbox readbacks, the same original Dot/MCP invocation and packet,
a read-only action inside the execution lease, one saved original model result,
zero duplicates and an idle successor reason of bounded_canary_no_successor.
Neither a normal chat identity nor transport.describe is an admitted job.

A successful bounded canary reports acceptance only for that limited path.
It does not enable general autonomous governance. Expanding operations, projects,
Tasks or successors requires separately reviewed source policy and fresh
authority. Source edits, Azure test success, runtime preparation, route
enrollment, original execution and final signed acceptance remain distinct
states.

## Separate signed runtime preparation

The explicit --canary-prepare operation closes the preparation prerequisite
without treating unfinished runtime installation as successful activation.
Its separate approval purpose is abit.owner-route.preparation.v1. The source
manifest includes an exact v2_preparation object with schema
abit.orch21.v2-preparation.v1 and these seven fields:

| Field | Required binding |
| --- | --- |
| schema | Exact preparation schema above |
| files | All 24 fixed Core runtime entries, with before SHA-256, UID, GID, mode and size; only the new policy module may be absent |
| services_before | Exactly the five existing private v2 unit states |
| ledger_before | Fixed private ledger path, device/inode, schema digest and all 16 table counts equal to zero |
| private_db_before | Exact private WebUI/primary inode separation, ownership and existing private backup readback |
| observed_at_unix | Actual observation within five minutes when authority is checked |
| live_difference_review_sha256 | Review of the actual installed/source differences, including preservation of valid live-only code |

Preparation reads eight distinct signed role envelopes named
<release>.v2-preparation.<role>.json for operator_recovery, backup,
independent_review, azure_ci, namespace_canary, erp_dependencies,
erp_channel_client and qa. The operator binds the complete preparation snapshot;
review and QA bind that snapshot and the live-difference review.
The backup role still proves existing verified DB/WAL/SHM, uploads, vector,
configuration and source preimage artifacts. It does not claim the new
preparation backups already exist. The separate
<release>.v2-preparation-approval.json binds all eight exact envelopes and the
complete plan, expires within one hour, and explicitly forbids route enable,
native mutations and original-request replay. Normal enrollment/execution
receipts are not overwritten.

Before any private service stop, the controller preserves a new online main
WebUI SQLite snapshot and integrity-checks it; the snapshot contains committed
WAL content. It preserves the exact reviewed source preimages, stops only
currently active members of the fixed five-unit set, and backs up both stopped
private databases. Existing database files, WAL/SHM, uploads, vector data and
configuration remain in place. No main service stop/restart or private database
restoration is performed.

The only installation targets are the 17 canary enforcement Python files and
the worker launcher, in their existing directories. Each replacement requires
the reviewed before hash/custody and preserved preimage. All other Core files,
the five unit files and their effective systemd configuration, guest runtime
files, original ERP history and legacy serving channel must already match.
There is no unit write, daemon reload, guest source deployment or historical ERP
stage action. Unknown live differences require separate review.

An exclusive preparation journal and the original CAS fences prevent a second
attempt after an uncertain effect. An advisory lock also serializes this
preparer, but does not substitute for the per-effect route, empty-table,
private-database, absent-policy and old-primary checks. Every runtime replacement requires all
five private units stopped. The controller performs one genuine epoch-zero to
held-epoch-one CAS, verifies its original signed acknowledgement, and starts the
five existing private units while the route remains held and no canary permit
is installed. Final readback requires all units active, exact installed hashes,
the original guest journal still empty, only the two expected route/CAS rows,
and a fresh signed-lineage ERP baseline. No Task, invocation or provider request
is admitted by preparation.

The fixed private artifacts are:

- <release>.v2-preparation.journal.jsonl and
  <release>.v2-preparation.result.json;
- <release>.v2-preparation.main-webui.sqlite,
  <release>.v2-preparation.private-webui.sqlite and
  <release>.v2-preparation.private-ledger.sqlite;
- <release>.v2-preparation.<source-label>.preimage for replaced existing files;
- the existing original <release>.v2-prepare.intent.json and
  <release>.v2-prepare.json CAS artifacts.

Database and source preimages remain private; Azure publishes bounded result
and journal metadata. An uncertain backup, service command, replacement, CAS
or acknowledgement is held for reconciliation. No automatic retry or restore
is offered. A successful result reports prepared=true, route_state=held,
route_epoch=1, activation_performed=false and production_accepted=false.
Enrollment and actual signed execution/acceptance are still required afterward.


## Current Core backup before private preparation

The manual `azure-core-backup.yml` pipeline runs the reviewed
`azure_core_backup.py` entry point at an exact clean source commit on Azure
agent 258. Run its 19 isolated regression cases through pipeline 191 before
using the backup entry point. The backup pipeline accepts `expectedCommit`
and does not start a release phase.

The transient backup service mounts live application data and configuration
read only. It stores exclusive root-owned mode-0600 artifacts in the existing
root-trust directory. Its seven receipt inputs cover the primary SQLite
snapshot, independent WAL/SHM forensic descriptors, uploads, vector data,
configuration and the 24-file private-runtime preimage inventory. Main SQLite
and Chroma snapshots receive separate copy/restore integrity checks. The
vector tree and binary indexes must remain unchanged throughout capture. Raw
WAL/SHM files must never be applied to the online SQLite snapshots.

Only a fixed digest summary is published to Azure; database, configuration, key
material, archive members and private paths remain in local private custody.
The result supplies unsigned backup-receipt inputs. It does not sign approval,
restart application services, enable an owner route or prove release acceptance.
An existing intent or destination blocks repetition; partial artifacts remain
available for reconciliation. The 45-GiB free-space guard remains mandatory.

The serving primary database retains its observed UID 999/GID 988/mode 0664.
Private runtime databases retain UID 999/GID 988/mode 0600. Preparation verifies
these different identities without changing live ownership or permissions.


### Signed Relay/Edge preparation in the original Linux runtime

The final v2 preparation operation includes the exact transport installer in
`v2_relay_edge_preparation.py`. A reviewed source build alone does not install
these files. The nested `v2_preparation.relay_edge` snapshot is required by the
same separate, purpose-bound preparation approval and must use the same fresh
observation time and live-difference review as the Core snapshot. Its initial
observation is valid for five minutes; every later effect checks the actual
live state again within the original approval deadline. An old observation is
never restamped.

The transport inventory contains **18 fixed targets**: the eleven existing/new
Relay and Edge runtime modules, the existing Relay launcher, the existing Edge
auth unit, the two v2 pin files, a distinct `edge-token-v2` copy of the existing
Core secret, a root-owned readiness marker in the existing Relay state
directory, and the existing OAuth provider's explicitly reviewed permission
narrowing. No new source checkout, configuration directory, trust role or key
is created. The original legacy Edge token remains untouched.

The existing `auth.js` bytes are pinned, backed up, and kept on their original
root-owned inode. The signed plan explicitly authorizes only its mode change
from `0666` to `0644`; neither its content nor its owner/group changes. The
Edge service already uses `ProtectSystem=strict` and permits writes only to its
OAuth data directory. Before transport effects, the operation also makes a
private online backup of the fixed OAuth SQLite database, including committed
WAL contents, and verifies a separate standalone restore copy. Existing
authorizations/tokens remain in that same live database.

All existing transport file preimages and absent-target records are saved
privately in the existing release-trust directory. Replacements preserve the
specified UID, GID and mode, with exclusive creation for new files. The
installer first places readiness fences in the existing Relay launcher and
Edge unit, then replaces only the reviewed files and pins. It creates the
root-owned readiness marker only after their exact hashes and custody have
been verified with Core still held at epoch one.

The already-running Relay watchdog is **never restarted**. One PIDFD-bound
SIGTERM drains the original Relay process through its existing handler/turn
counters; the same watchdog starts its replacement. The Edge auth service then
has one explicitly acknowledged short transport interruption. The old Edge
process does not have a graceful-drain interface, and the result must not
claim one. Exact backend, watchdog, primary8888, browser, egress, Xvfb and
tunnel process identities must remain unchanged.

MCP jobs are held by the backend process's in-memory registry; the installed
server has no supported complete registry-list API. The installer preserves
that backend process and rejects additional active backend OS processes before
the Edge interruption. Signed caller-known job IDs/readbacks are retained
with their precise limited scope; this is not a claim that every pending HTTP
request or logical job was enumerated. No native request is replayed. Avoid
starting diagnostic MCP shell jobs at the transport interruption boundary.

The original preparation journal records each write, permission change,
daemon reload and process transition before dispatch. Any unknown outcome
holds for reconciliation without a second original command or automatic file
restore. Backups identify the exact original transport state; automatic
legacy-v1 fallback is forbidden. The existing route-only rollback continues
to hold/stop the private v2 route while retaining the verified ERP stage and
uncertain original journals.

Azure's preparation wrapper accepts success only when actual transport
readbacks bind the signed candidate hashes, unchanged protected identities,
same-inode OAuth permission narrowing, the one Relay drain and the one
Edge-only restart. The route must remain held and production acceptance
remains false. The final native event, admitted Dot job and corresponding MCP
action receipts are still required by the later acceptance phase.

A fresh completed-ERP baseline remains a prerequisite to any real preparation.
Missing retained original ERP containers or rollback images are preservation
drift and block that baseline; a new transport installer or historical signed
receipt does not waive those checks.
