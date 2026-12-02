# ORCH-21 owner route v2 client contract (source candidate, 2026-12-02)

This is the exact ERP channel handoff contract for the isolated Core and Node v2 source. Protocol 2 is operator opt-in. It is **not active** on the production ERP channel and is not a release approval.

## Immutable original

The ERP channel keeps one original `(owner, account_id, dot_id, invocation_id, run_id, job_id, work_packet_digest)` and one complete `scope` object throughout proof, handoff, observation, and result publication. The scope has exactly these keys: `owner`, `account_id`, `dot_id`, `project_id`, `task_id`, `role`, `agent_id`, `erp_user`, `repository`, `environment`, `tool_scopes`, `work_packet_digest`, `invocation_id`, `run_id`, `job_id`. `scope_digest` is SHA-256 of compact, sorted-key, UTF-8 JSON of that exact scope. The frozen work packet is retrieved once through `context.read` using the admitted session; the client never substitutes a mutable prompt or replays an uncertain operation.

## Read-only proof at the two existing points

The authenticated ERP channel calls the existing Relay `/dot/scope` with:

```json
{"protocol_version":2,"scope":{"...":"the exact 16-key original scope"},"scope_digest":"sha256-of-exact-scope"}
```

Relay uses only its fixed operator-pinned owner route and posts the same body to its target's local Core `/api/v1/agentic/gateway/v2/proof` with the existing control header. Core returns exactly:

```json
{"protocol_version":2,"proof":{"...":"existing exact v1 proof shape, target-key-derived opaque gateway_session_id"},"route_offer":{"offer":{"protocol_version":2,"owner":"...","connection_hash":"...","target_id":"...","route_epoch":1,"session_id":"...","scope_digest":"...","proof_digest":"...","proof_id":"...","issued_at":0,"expires_at":0,"key_sha256":"..."},"signature_ed25519":"128-lowercase-hex"}}
```

The first result is the immutable **preflight** proof and offer. The second result, requested at the existing submission point, is the **submission** proof and offer. The client persists each complete pair exactly under the original handoff identity. The two signed offers must have the same owner, OAuth-derived connection hash, target, route epoch, session ID, scope digest, and public-key pin. Relay verifies each original Core proof, each Ed25519 offer, freshness, and the matching route; a client-provided target URL or owner mapping is never used.

## One original handoff and Send-boundary admission

The ERP channel sends `/dot/handoff` once with its unchanged outer original body, plus this exact `governance_scope`:

```json
{"protocol_version":2,"scope":{"...":"same exact scope"},"preflight_proof":{"...":"first complete proof"},"submission_proof":{"...":"second complete proof"},"preflight_offer":{"offer":{},"signature_ed25519":"..."},"submission_offer":{"offer":{},"signature_ed25519":"..."}}
```

Relay validates the six fields and signed offers before preparing the composer. At awaited `lifecycle.sending`, after account and composer checks and before Send, Relay posts **the same six-field governance_scope** to `/api/v1/agentic/gateway/v2/admit`. Core atomically commits the v1-shaped inner admission and signed owner route in one ledger transaction. The inner admission is exactly `{protocol_version:1,scope,preflight_proof,submission_proof}`; its digest is the signed binding's `admission_digest`. Core returns `{protocol_version:2,admission_receipt:{...legacy exact receipt fields,receipt_hmac_sha256,route_binding:{binding:{protocol_version:2,owner,connection_hash,target_id,route_epoch,session_id,scope_digest,admission_digest,issued_at,key_sha256},signature_ed25519}}}`. The receipt HMAC uses the target-specific Edge key and `agov-admission-receipt-v2\n` domain. Relay checks every deterministic receipt field and verifies the signed Ed25519 binding against the original admission digest and offer epoch; Core verifies the HMAC during recovery. Relay does not possess the Edge key.

The Send-boundary adapter returns a prompt containing the exact `route_binding` JSON. The composer is refilled and read back with identical text and conversation identity before Send. If readback fails, no browser Send occurs. The model supplies `session_id`, stable `call_id`, `operation`, `arguments`, and the **exact signed `route_binding` object** to `agentic_governance_action`. It starts with `context.read` and then uses only Core-authorized operations. The Edge derives the connection hash from verified OAuth `clientId` and `family`; it checks the signed binding's owner against its trusted hash-to-owner map and chooses only the pinned target ID. It signs the full seven-field v2 call using that target's HMAC key. Core checks the exact stored route before duplicate receipt or new intent lookup. The 300000-byte request and response bounds stay in force. The Edge verifies the HMAC on raw bounded response bytes with `agov-action-response-v2\n` before JSON parsing.

## Recovery and idempotency

A lost admission acknowledgement is resolved by `/dot/observe` with the **same complete original outer body and six-field governance_scope**. Relay posts that unchanged envelope to Core `/v2/receipt`; Core returns the persisted original receipt and signed binding without a new admission. The Relay reconstructs the identical admitted prompt. An uncertain browser Send or Core action is not resubmitted under a new handoff or `call_id`. The client first reads the original observation/receipt. If a tool call is consciously reconciled, it repeats the **same** `session_id`, `call_id`, exact signed binding, and call body; Core duplicate suppression returns the stored result or uncertain state. HTTP 200, a health check, or a merely present receipt is not acceptance. Acceptance needs verified current reply, one ERP result, and no duplicate work.

## Activation and release status

Operator mode `ABIT_ORCH21_OWNER_ROUTE_PROTOCOL=2` requires private fixed-path pin files on Relay (`/srv/abit-dev-linux/relay-runtime/state/owner-route-v2.json`) and Edge (`/var/lib/abit-ai-agentic-gateway/owner-routes-v2.json`), with owner/target/public-key pins and local Core URL; Edge additionally pins each target-specific credential path. Invalid or missing pins stop startup. Default mode 1 remains unchanged and cannot be used as a fallback from an uncertain mode 2 call. Legacy HTTP 410 retirement is a separate outcome from authenticated owner-scoped dispatch. Production activation remains NO GO until ERP channel v2 source/deployment, Core route registry/prod pins, release manifest, independent verification, and approved canary are verified.
