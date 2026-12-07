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

The fixed action adapter now has a source-reviewed CLI binding for preflight, apply, acceptance verification and explicit rollback. It requires root custody, the exact clean source and signed role receipts, a private full guest operator manifest copy matching the release pin, and the stopped-writer guest journal backup. Before the one original route enable CAS, the controller directly checks all five new Core/guest/bridge/tunnel units are active. A missing service blocks before an activation journal or CAS intent is opened. Rollback stops only those five units under an exclusive intent, preserves the old Core and legacy ERP channel, and uses the original guest operator's one-shot image rollback.

This source binding does not stage or install any runtime. A production release still needs a detached ready manifest, all signed pre-release readbacks, exact-head CI, backup and namespace proof, an admitted owner scope, deployed-identity readback and one approved ERP result with zero duplicates.

The production v2 verifier binds the primary public verification pin to the same Ed25519 public bytes as the route-only Core signer, while keeping the signing role distinct from all secret/token roles. The inactive private Core staging audit is held outside source; it does not authorize activation.

## 2026-12-04 reviewed source-pin candidate

The source-pin branch binds the current owner, target, trust hashes, private paths, route epochs, release ID and old-primary identity in Core, Relay and guest client source. These pins are fail-closed runtime inputs, not deployment approval. The proposed canary Project `PROJ-0203` was absent on the ERP site at the latest readback and remains a release prerequisite; series state alone does not reserve it. Any old-primary restart or identity drift requires a new reviewed source change and exact-SHA tests. PR #40 merged at platform main `2e9d8578f73c0e9e197e40572f3298718c28b363`; its Azure run 10971 passed 14/14 tasks at source `7e16078150d1f806297d5cdbec57dae6a9410952` with evidence artifact `DFBDEFD8D2B388D49ADB53E929C9ED516E0510A23883DC90822BD8270817A88601`. The dedicated Azure agent is online in pool 121. The exact-SHA Azure pipeline automatically tests merged `main` using the build source commit and source-pinned ERP dependency heads; pull request candidates still require an explicit exact-SHA queue. No production activation is inferred from the runner or CI pass.

## 2026-12-04 inert canary Project preflight

The release gate accepts the already-created `PROJ-0203` only when signed ERP route evidence contains exact before-install and current readback digests, with governance and task automation disabled at both points, the site scheduler disabled at both points, zero tasks, zero old-Core work and zero v1 outbox rows. The route and secret must be installed and read back before the Project is made eligible. A missing, mixed or extra field fails closed. This preserves the existing ERP record and does not authorize a live job or replay.

## 2026-12-04 isolated guest Python dependency

The guest's system Python has no `httpx` and its Ubuntu `websockets` package lacks the protocol-2 client's `additional_headers` and `proxy` arguments. The separate v2 service therefore uses `/srv/erp/channel-v2-separate/venv/bin/python` with the source-sealed requirements lock. The old ERP channel and all serving containers retain their own runtimes. The v2 service stays off until the pinned environment, signed release and route preflight are complete.
