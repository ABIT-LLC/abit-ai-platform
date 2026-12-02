# ORCH-21 Edge/Relay v2 source evidence — 2026-12-02

Base: platform commit `bdd461b8828260c860ff83b1b701cbb5385c67a4`, isolated worktree branch `wip/orch21-edge-relay-v2-20261202`. This is source-only evidence. No production files, ERP records, jobs, trust pins, or routes were changed. No branch was pushed.

## Scope

- Verified Core-signed Ed25519 proof offers and admission binding against pinned owner, connection hash, target, epoch, session, scope, original proof and admission digests.
- Added opt-in Relay `/v2/proof`, `/v2/admit`, `/v2/receipt` and Edge `/v2/call`, with OAuth-derived connection hash, fixed operator owner/target maps, per-target HMAC, raw bounded response MAC verification, and no caller-supplied URL.
- Added fixed-path operator pin loader. `ABIT_ORCH21_OWNER_ROUTE_PROTOCOL=2` needs private canonical JSON pins; missing/invalid pins stop startup. Default v1 behavior stays selected when the operator has not enabled v2.
- Added a Send-boundary composer refresh: exact signed binding reaches the prompt only after admission, then a readback of prompt and conversation identity must pass before browser Send. Two patches cover the sealed Relay stage and current live-runtime preimage; neither was applied to production.
- Corrected uncertain classification for `v2/call` without changing v1 `call`; 300000-byte transport bound remains unchanged.

## Focused verification

Command on this isolated worktree:

```sh
node --test scripts/test_agentic_gateway_transports.cjs scripts/test_agentic_owner_route_transports_v2.cjs scripts/test_agentic_owner_route_send_boundary_v2.cjs scripts/test_agentic_owner_route_config_v2.cjs
```

Result: **41 tests, 41 passed, 0 failed** (27 existing v1, 8 new v2 transport, 4 composer, 2 operator pin tests). The v2 tests include forged/cross-owner target and session, offer epoch mismatch, altered or missing receipt and MAC, raw response v1-MAC rejection, duplicate work suppression, uncertain no-auto-replay, lost-network uncertain classification, HTTP 410 without v1 fallback, and the existing 300000-byte bound. Both Send-boundary patches passed `patch --dry-run` against their respective exact preimages; patched copies passed `node --check`. Modified Node sources passed `node --check`; `git diff --check` passed.

The backend/ERPNext/frontend/CI release suites and live canary are outside this isolated source slice and have **not** been claimed as passed here. The historical `stage-manifest.json` describes an earlier source-only stage and must not be treated as a manifest for this candidate.

## Integration and release decision

**NO GO for production.** The ERP channel still emits v1 `governance_scope`; its v2 client must implement the adjacent exact contract file. Core source, operator route registry, target-specific keys, real pin files, source manifest, exact-SHA CI, independent QA, backup/rollback, signed release approvals, and one approved end-to-end canary remain separate gates. This source commit is reviewable and can be integrated into the existing PR after cross-component contract and required checks pass; it is not an activation instruction.
