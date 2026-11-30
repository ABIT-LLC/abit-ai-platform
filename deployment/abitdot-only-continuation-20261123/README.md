# ABIT.AI ABiTdot-only governed execution migration — ABIT-ORCH-21 candidate

This package contains the current candidate source operations, exact installed preimages, and a read-only verifier. It is a **review package**, not an installation instruction. `release-manifest.json` is the sole source of truth for file hashes and operations.

## Architecture

- ERPNext remains the task/project system of record.
- ABIT.AI Governance owns eligibility, role binding, WorkPackets, claims, fencing and publication.
- ABiTdot is the only AI model executor for PM, Architect, Developer and QA.
- Authenticated ChatGPT Relay transports Dot requests and responses.
- The existing governed MCP Gateway executes scoped tool actions and stores durable receipts.
- IT/Operations retains its deterministic trusted action adapter; it executes only an admitted structured operation through the governed gateway and is not a second model/CLI.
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

## Deployment gates

Do not install until all are true:

1. Owner-provided Dot URL and matching owner binding are configured in Core and Relay; authenticated positive job-bound scope proof succeeds.
2. A non-production eligible invocation is queued/running and can be scoped without creating a provider request.
3. The approved delegated service controller passes a fresh namespace canary. This dev shell lacks that delegated cgroup, so its actual `bwrap` test is explicitly skipped and cannot supply this receipt.
4. A supported authenticated operator recovery/handoff is established; no owner JSON edits or lease clearing.
5. An approved Core-only maintenance operator adapter is bound to this exact manifest, independently reviewed, and able to read back deployed identity. The CLI `--apply` remains disabled until that route exists.
6. The detached manifest pins the approved ERP site ID. Signed native ERP dependency readback proves the exact pinned PR #20/#22 heads are deployed and migrations verified on that site. Independent review and required CI are green; the material Dot-only scope receives fresh release authorization.
7. Exact preimages, database backup (including WAL/SHM), rollback material and service health are verified.

The controller pins a clean source commit and checks the entire file plan before a Core stop. Detached, role-specific Ed25519 receipts bind the raw manifest digest, release ID and commit; an embedded manifest self-hash cannot authorize release. The reviewed source must also pin the exact operator-owned trust directory and SHA-256 of every receipt role's public key. Those pins and the approved Core activation adapter are currently unset. Preflight reports the missing adapter, the programmatic apply entry refuses unapproved injected actions, and CLI `--apply` remains disabled. Every operator action and file change records a durable intent. A file confirmation follows file-data and containing-directory sync; explicit rollback syncs restored data and directory changes before reporting success. An uncertain acknowledgement holds maintenance and requires approved operator reconciliation, with no automatic second stop, start, rollback or provider replay. Release approval must bind the SHA-256 of each already verified signed pre-release receipt envelope in `evidence_envelope_sha256`, so changed or missing evidence blocks activation. The manifest also pins per-file preimage and candidate ownership. Replacement keeps its original UID/GID; a new file inherits the pinned owner of its existing parent directory. The approved operator adapter must install and restore those exact owners, and readback rejects owner, mode, hash, retired-module or runtime-symlink drift. Post-deployment acceptance rechecks the complete signed pre-release approval set, the exact owner/epoch-bound deployment journal, installed files and the approved adapter's live identity before it evaluates the separately signed ERP readback from the manifest-pinned site with integer counts for exactly one canary result and zero duplicate work. The journal is a private local ledger, so IT/Security must bind its digest into the approved operator evidence.

This draft manifest remains `ready_for_production=false` and lacks a clean exact release commit, release ID, role-specific signed receipts, independent review/QA, passing authorized Azure CI, delegated namespace canary, positive job-bound scope, approved operator recovery, and approved activation adapter. Its source and live preimage hashes are current for this draft, but they must be rechecked after the PR commit. ERPNext dependency PRs #20/#22 remain draft and undeployed. No Core or Relay restart, live file replacement, database mutation, provider request replay, or production deployment is included in this preparation.
