# Governed relay and existing MCP connection

These are source stages for the existing abitdot browser relay and the existing
ABIT-DEV-LINUX OAuth MCP connection. They do not create an account, change the
owner's plugin settings, substitute a different execution provider, or install
anything automatically.

The boundary is `governed_action_gateway` over
`gateway_operations_and_managed_erp`. The owner's normal account plugins and
existing root-administrator privileges are explicitly outside this attestation.
The server still checks current native ERP authority and the original execution
lease for each new governed operation. A tool description or role prompt does
not grant an operation.

## Transport

- `relay.cjs`: `/dot/scope` forwards the exact scope to the fixed local Core
  `/api/v1/agentic/gateway/proof`. Intake validates the complete proof. Composer
  preparation derives a scoped job-capability reference without admitting it.
  Immediately before any browser Send, the relay **awaits** Core `/gateway/admit`
  and attaches the exact returned receipt to the original response. Failed or
  expired admission prevents Send. No admission proof is renewed silently.
- `/dot/observe` uses Core `/gateway/receipt`, which reads the exact original
  admission after expiry or Stop. It reconstructs the identical submitted prompt
  and observes the original tab; it never sends another message.
- `edge.mjs`: the existing OAuth bearer middleware runs first. The edge alone
  hashes its verified `clientId` and token `family`, hashes supported
  `_meta["openai/session"]`, and signs the exact Core `/gateway/call` envelope.
  A model supplies only the opaque admitted `session_id`, stable `call_id`,
  operation and structured arguments. It cannot select owner, role, repository,
  environment, credentials or Core URL.
  First use pins the authenticated client's session metadata. This proves
  possession of the admitted job capability on that connection, rather than
  independent attestation of a browser conversation ID.
- The new `agentic_governance_action` backend tool is a denying stub. Only the
  authenticated edge intercepts it. Ordinary tools keep their existing route.
  Missing supported session metadata denies new job actions. An authenticated
  `transport.describe` with `session_id="diagnostic-bootstrap"`, a stable call ID
  and `arguments={}` returns hashes/protocol availability only; it cannot admit
  a job or call Core.
- The authenticated edge augments `tools/list` with the exact governed tool
  descriptor on the terminal page. Existing ordinary descriptors and pagination
  remain intact. Auth-only activation leaves the backend process and its active
  jobs running; the backend patch remains staged for a later natural restart.
- The wire supports JSON with safe integral numbers. Fractional/unsafe numbers
  are rejected instead of being signed differently by JavaScript and Python.
  Calls have a 60-second transport bound; proof/admit have a 30-second bound.

Core errors expose only a bounded JSON string detail from the fixed trusted
endpoint. HTML, tracebacks, credential-like values and known transport secrets
are suppressed. An unconfirmed action keeps its original identity; transport
errors never authorize a replacement write.

## Credentials

Core control authentication uses the existing fixed server file. The new MAC
key uses `/var/lib/abit-ai-agentic-gateway/edge-token`. The fixed GitHub credential
uses `/var/lib/abit-ai-agentic-gateway/github-token`. Neither
key is placed in work packets, model prompts, diagnostics or API responses.
Core uses the edge key to HMAC-sign admission receipts and exact action HTTP
response bytes with separate domains. The relay passes the signed admission
receipt through; Core verifies it before saving or recovering a governed reply.
The OAuth edge verifies the action response header before parsing or presenting
the result. Existing unsigned governed receipts fail closed; non-governed legacy
receipts retain their separate contract. Rotating the edge key invalidates old
governed receipts unless a reviewed historical-key recovery plan is approved. The
only prompt reference is a narrow admitted job capability; active native
authority and authenticated MCP transport are also required to use it.

Deployment must preserve the verified service identities and protected new-file
permissions. This does not claim secrecy from the owner's existing authorized
root-administrator tools, which remain outside the boundary. No global account,
plugin or sudo policy is changed here.

## Reviewed application points

`relay-integration.patch`, `gateway.js.patch` and `workspace.js.patch` apply only
to the exact installed baselines in `stage-manifest.json`. The staged relay
retains its installed Dot observation/feed modules and other customizations.
No browser profiles, state, credentials or logs are in the stage. Reject a
baseline mismatch instead of overwriting newer customization. The historical
absolute stage copies may retain older bytes; rebuild and verify a fresh
detached stage against this source revision before any operator activation.

The associated server-owned delivery module uses fixed GitHub REST operations,
immutable per-invocation journals, actual private command logs, exact file/Git
hashes and draft PRs. Unknown write acknowledgments permit only original-object
GET reconciliation. QA reads the actual PR head independently and tests source
bytes matching that head. Repository preparation downloads only approved source
and test paths, excludes credential filenames, and atomically installs a private
working copy without replacing an unknown directory.

## Verification and current limits

Run `node --test scripts/test_agentic_gateway_transports.cjs`. The 27 focused
cases use actual loopback HTTP, the installed MCP SDK bearer middleware,
signed Core admission receipts and a raw-byte action-response MAC. The edge
checks the response MAC before parsing; floats and large integers remain exact
in the authenticated raw result text. Missing or altered signatures fail closed. Python tests cover proof/receipt propagation,
saved-original recovery, delivery, independent QA and workspace provenance.

These tests use controlled role and GitHub protocol fixtures. They do not prove
live provider execution, live GitHub entitlement, actual connected-client
metadata availability, production ERP permissions, or live activation. A real
authorized nonproduction end-to-end run remains necessary after the reviewed
release procedure and native source/permission checks.

## Owner route protocol 2 candidate

## Current installed Relay and Edge v2 application points

The currently installed Relay has a read-only `/dot/observe` handler with
original capture and account binding. `relay-send-boundary-v2-live.patch`
changes its v1 gateway initialization to the fixed operator-pinned v2 route
and refreshes the final signed admission into the same composer before Send.
It does not add a second Send or replace the original observation. The
separate `relay-send-boundary-v2.patch` applies to the preserved earlier
Relay stage. The current live Relay source preimage is SHA256
`ea69efdd4d4abfcd384b54415b72fd3666fd0532dd54e76de2bd138ce075fe45`.

The installed OAuth Edge gateway already intercepts the governed tool and
augments authenticated discovery. `gateway-v2-live.patch` changes only its
fixed v2 route loader and discovery descriptor selection; the installed
`edge.mjs` must be replaced with the exact reviewed v2 source in this folder.
The current gateway source preimage is SHA256
`db10fe4c7ee217c2d8a94d8f93678b70547cca9c0fa2c2582d2a6e9f8fffb223`.
Both patches require exact preimage readback and `patch --fuzz=0`; a changed
preimage needs a new review. With protocol 2 selected, missing canonical
owner route pin files stop startup. The v2 observer reads the one original
receipt through Core `/v2/receipt`, checks the signed binding, and observes
only the existing browser turn. An expired proof can identify an original
receipt but cannot admit another Send. The primary Core independently checks
the exact saved receipt and reply before accepting an outcome.

With `ABIT_ORCH21_OWNER_ROUTE_PROTOCOL=2`, the Core ERP Dot client requests
two Core-signed proof and route-offer pairs through the authenticated local
`/dot/scope` relay. It retains one 16-field original scope and sends the exact
six-field `governance_scope` with the original handoff. Primary Core checks a
public-only Ed25519 pin, owner, target, connection hash, epoch, session, packet
and admission digests. It reads the persisted original admission receipt from
fixed loopback `/api/v1/agentic/gateway/v2/original-receipt`, authenticated by
a distinct read-only token; the target secret and signer stay in the separate
route-only process. Missing trust or receipt preserves an unknown outcome;
it never authorizes another Send. Protocol 1 remains the default.

The route-only Core process also requires a distinct authenticated native ERP
reverse channel. Its guest client uses the fixed
`wss://abit.ai/api/v1/agentic/erp-channel/v2` path and exact version 2
target-bound hello/ready. Core requires the private
`agentic_erp_channel_v2` identity in its server config and its source-pinned
`/srv/abit-dev-linux/abit-ai/config/erp-assignment/control-token-v2`.
`ABIT_CORE_STARTUP_PROFILE=owner_route_only` selects that channel for
governed ERP calls and fails closed when it is unavailable; it cannot switch
to direct ERP HTTP. Existing primary Core and guest channel continue using
protocol 1. The governed action wire limit stays 300000 bytes; the separate
native ERP reverse channel retains its existing 3 MB body bound.

This is source only. The primary public trust file and read-only receipt
token are source-fixed under `config/erp-assignment/` with root:mcpdev
`0640` files in a root:mcpdev `2750` directory. Expected public target,
public key SHA256 and receipt token SHA256 are deliberately unset. The fixed
Core trust pins, localhost Core route, external proxy route, guest v2 client
installation, exact native image and rollback identity need release review
before activation. The primary Core service also needs a controlled rollout;
the route-only process alone cannot activate Dot protocol 2.
