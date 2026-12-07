# ABiT AI on ABIT-DEV-LINUX

## Current authority and runtime — verified 2026-12-07 UTC

| Item | Current value |
|---|---|
| Development and runtime host | ABIT-DEV-LINUX, hostname `abit-dev-linux` |
| Development access | Chat through the ABIT-DEV-LINUX MCP connector as `jimran@abitcons.com`; no Work Mode |
| Existing source checkout | `/srv/abit-dev-linux/abit-ai-orch21-pr32-integrated-20261128` |
| ABiT remote | `abit-origin`: `https://github.com/ABIT-LLC/abit-ai-platform.git` |
| Integration target | `abit-origin/main`; inspect and preserve the existing task branch and working changes |
| Production root | `/srv/abit-dev-linux/abit-ai` |
| Service and launcher | `abit-ai.service`; `venv/bin/python deployment/run-production.py` under the production root |
| Live runtime | `current/runtime/open_webui`; `current` resolves to `releases/20261031-live-0.11.4` |
| Application listener | `127.0.0.1:8888`, Python/Open WebUI 0.11.4 |
| Public application | `https://abit.ai`, through `abit-ai-tunnel.service` |
| Persistent database | `/srv/abit-dev-linux/abit-ai/data/webui.db`, including applicable WAL/SHM files |
| Other persistent state | Existing `data/uploads`, `data/vector_db` and private `config` files under the production root |
| Build and deployment system | Existing approved Azure DevOps Pipelines only |

The application is already running on Linux. Local and public `/health` and
`/api/config` returned HTTP 200 during this verification; configuration reported
ABiT AI 0.11.4 with authentication enabled. The Linux browser relay at
`127.0.0.1:8810` reported ready, authenticated and target-ready. These checks do
not establish login, chat or autonomous governance end-to-end acceptance.

The separate protocol-2 owner route is staged at `127.0.0.1:8891`. Its route
service is running, but its worker and SSH tunnel units are inactive/disabled;
the private ledger has no owner route, agent, invocation or inbox event. The
installed route, gateway and worker modules match the inspected source, and the
old-primary identity checks pass. `/health` is not a supported endpoint on 8891;
its HTTP 503 is intentional. The supported event-receipt GET without its exact
query returns HTTP 409 after passing the read-only private-worker boundary.
Provisioning, activation and the one-result/zero-duplicate canary still require
the current release controller and their own evidence.

Preserve the existing source folder, live-only customizations, active writers,
private configuration and current Linux data. Compare exact source/live files
and back up the data and files being replaced before an authorized release.
Run required API, build and acceptance checks through Azure; distinguish source
merged, pipeline verified, deployed and live feature verified.

**Dev-02 is not an application recovery target.** The Windows 8888 application,
its old database and its dedicated tunnel were retired at cutover. Their disabled
state is expected. Do not restart them or overwrite Linux from their old data.
The Windows source path and `abit-projects` branch below describe the historical
migration baseline, not the current development checkout or branch. An expressly
requested reverse migration would require fencing writers and reconciling the
current Linux data first.

## Archived Windows-to-Linux migration — 2026-11-01

The migration record below is retained for provenance, including its original
staging observations, prerequisites and cutover/rollback procedure. It is not a
current installation or recovery instruction. Do not rerun its privileged
connector repair, service installation or cutover steps for the active Linux
application. [CUTOVER-20261101.md](CUTOVER-20261101.md) records the completed
cutover; its Windows source-authority line is also historical.

> **HISTORICAL CUTOVER RECORD (2026-11-01):** Migration completed. Public `https://abit.ai` runs on `abit-dev-linux`; the Dev-02 application and old relay services are disabled. See [CUTOVER-20261101.md](CUTOVER-20261101.md) for the migration's verification and rollback record.

### Historical status — 2026-11-01 (Asia/Dubai)

**Historical pre-cutover assessment. The public application has since migrated to Linux.**

| Component | Verified state |
|---|---|
| Historical Windows source | C:\Code\open-webui-custom, branch abit-projects; baseline b2e892d1bf1f76a6efa645d970b38f1ec26fc7b2 |
| Application | Exact live 0.11.4 runtime and frontend preserved independently of the divergent working source |
| Data | Four SQLite stores passed integrity and every-table-count checks: 7 users, 3,186 chats, 659 folders, 27 files, 17 automations |
| Linux smoke app | Loopback 18888; health, branding, normal password login, authenticated APIs, model catalog and frontend assets checked; all 27 upload files exist |
| Background work | Automations, calendar, Telegram and chat timers suppressed only in the smoke copy; temporary test users removed |
| Models | Ollama 0.40.13; seven definitions and 19 unique blobs (17,405,491,414 bytes) transferred over authenticated TLS and verified by SHA-256 |
| Local inference | qwen3.5:2b and the configured bit-2.5:7b model generated responses on Linux |
| Catalog policy | Existing Ollama allowlist exposes bit-2.5:7b; the app returned 12 total models. The other stored models remain preserved without changing that policy |
| Cloud model | kimi-k3:cloud returned HTTP 402 on both Linux and Dev-02; this is an existing provider response |
| Browser relay | Existing Linux relay on 8810 is authenticated; original profile and matching token preserved. A bounded generation probe expired and the app relay-status probe returned HTTP 504, so end-to-end relay verification remains open |
| Service definitions | Application, dedicated tunnel, relay watchdog and Ollama units pass systemd validation; none installed or activated by this migration |

The snapshot is **online-staging-not-final-cutover**. Its counts describe that capture, not the continually changing source. Never promote the worker-disabled smoke database.

### Historical migration: Paths and provenance

- Permanent application root: /srv/abit-dev-linux/abit-ai
- Prepared release: releases/20261031-live-0.11.4; current points to it.
- Python environment: venv under the permanent root. The original migration venv path is a compatibility symlink.
- Private staged configuration: config. **No production data directory or final-snapshot marker has been installed.**
- Immutable transferred payload and test evidence: /srv/abit-dev-linux/abit-ai-migration-20261031/staging.
- Windows backup: C:\ProgramData\ABiT\OpenWebUIBackups\migration-linux-20261031.
- Existing relay runtime/profile: /srv/abit-dev-linux/relay-runtime.
- Ollama: permanent root /ollama. The existing cloud key pair is under its home/.ollama; the mcpdev home .ollama symlink points there. OLLAMA_MODELS points to /ollama/models. Neither service binds publicly.

The exact snapshot archive SHA-256 is ee4c91968f87aef4ac01b5e13d708a594a72bb710632ae8891d6823498634d5a.
The official Ollama amd64 archive SHA-256 is c9490e0f520be21271d969e6703f012268b1d39f8b70dd58854e5bfef7a75bb6.

Source runtime and installed dependencies differ from current source pins. requirements-live.txt captures the effective Windows application requirements; requirements-linux-lock.txt records all 266 installed Linux distributions. Use the CPU PyTorch index specified there.

Runtime edits are limited to Linux AD validation dispatch and the relay token-file environment override. Windows defaults remain intact. Existing unrelated automation changes are outside this migration commit.

### Historical migration: Administrative prerequisites

#### Connector sudo repair — rechecked 2026-11-01 Asia/Dubai

The user authorized sudo access for the connector. The actual running MCP process still has NoNewPrivs: 1; its unit has NoNewPrivileges=yes, RestrictSUIDSGID=yes and ProtectSystem=strict. Sudo therefore cannot grant privileges from the existing connector. The normal ubuntu administrator SSH key was rejected. The Hyper-V host administrator connection works, but it does not provide a Linux guest administrator shell.

The reviewed repair-mcp-sudo.sh must run from an **existing unrestricted administrator session inside ABIT-DEV-LINUX**, after active connector jobs have finished:

```sh
sudo bash /srv/abit-dev-linux/abit-ai/deployment/repair-mcp-sudo.sh --apply
```

This grants **mcpdev passwordless sudo to root for all commands**. It keeps the connector running as mcpdev and removes the unit restrictions that block the requested sudo and host configuration writes. ProtectHome, PrivateTmp and ProtectControlGroups remain in place. The script refuses execution inside the MCP service or a shell with inherited NoNewPrivileges.

The relay, Chrome and egress processes currently share the connector cgroup. A normal service restart would stop them. The repair temporarily uses KillMode=process while restarting the connector, checks the identities of the existing detached relay/browser processes, then restores the original KillMode. Active tracked connector jobs may be cancelled by the MCP shutdown handler. The repair does not move existing children into independent services; their original restrictions and future cgroup shutdown exposure remain until the planned service adoption.

The script validates sudoers and the unit, records private administrator-only audit state under /var/lib/abit-mcp-sudo-repair-v1, and automatically restores only its managed configuration if application fails. Its two persistent managed files are:

- /etc/systemd/system/abit-dev-linux-mcp.service.d/90-abit-mcp-sudo-managed.conf
- /etc/sudoers.d/90-abit-mcp-root-managed

Explicit rollback from the same administrator console:

```sh
sudo bash /srv/abit-dev-linux/abit-ai/deployment/repair-mcp-sudo.sh --rollback
```

Rollback refuses to remove managed files that have changed. The script is staged and syntax/guard checked; **it has not been applied or validated under a guest administrator session**. After successful application, reconnect the connector and verify sudo -n id through it before performing system installation.

#### Remaining prerequisites at staging

1. AD connectivity now succeeds from Linux to 192.168.1.198 on TCP 53/88/389/445/636; LDAP and Kerberos DNS SRV lookups also succeed. This task did not change the network. Recheck these transports at cutover and verify actual online SSSD authentication.
2. SSSD and pamtester are already present, but cached identity lookup does not establish online authentication. Install the reviewed root-owned pam-abit-ai policy. Review SSSD pam_trusted_users and pam_public_domains for mcpdev and abitcons.com; preserve other domain policies.
3. Test permitted login, rejected password, denied/expired account, and unavailable AD under the actual application service identity. Missing PAM policy already returns HTTP 503. Opaque pamtester rejection returns generic HTTP 401; it is not proof of an incorrect password.
4. Install native document/media dependencies required by enabled features. ffmpeg was absent during staging; review pandoc and tesseract requirements against actual feature use.
5. Review external provider and tool connections. API provider settings remain intact, including omniroute.abit.ai. Recovery tool-server entries on Windows loopback ports 3888/3889 need explicit review before recovery use.
6. Install reviewed definitions, without enabling or starting them:

    sudo bash /srv/abit-dev-linux/abit-ai/deployment/install-services.sh

The installer validates prerequisites and refuses conflicting existing definitions. run-production.py refuses startup without the verified final-snapshot marker, existing production database and dedicated PAM policy.

### Historical migration: Final cutover: one writer

1. Verify AD, local inference, relay response capture, provider access and persistent service prerequisites before scheduling the final transfer. Recheck current runtime/configuration and preserve any changes since staging.
2. Block new public writes and drain active chats, relay requests, automations, calendar and Telegram work. Record in-flight work and existing startup settings.
3. Stop the specific Windows service ABiTOpenWebUI and prevent its automatic restart. Disable/stop only the dedicated ABiT-OpenWebUI-Tunnel task and verify its identified cloudflared process exited. Leave other tunnels, IIS sites and legacy relay processes untouched.
4. Verify relevant writers are stopped. Create a fresh quiesced backup of all four SQLite stores, uploads, vector data, runtime and private configuration. Record quiescence evidence, integrity, table counts and file hashes in a new manifest. The online snapshot helper is not a final-cutover workflow.
5. Transfer and verify the final snapshot into a new private location. Apply only reviewed portability changes and translate embedded upload paths while retaining originals. Install final data at the permanent root. Preserve encryption/session keys and enabled production scheduling values.
6. Only after those checks, derive config/final-snapshot.json from the verified final manifest, with snapshotType quiesced-final-cutover and recorded source-writer fencing. Never relabel the online snapshot to satisfy the startup gate.
7. Adopt the existing relay processes under the reviewed watchdog after draining work and releasing the old watchdog lock. Preserve Chrome and its authenticated profile. The new definition disables the Windows reverse bridge; confirm no remaining consumer needs it.
8. Start dependencies and application, verify the expected process, final manifest and local behavior, then start the dedicated Linux tunnel. Never run the Windows and Linux production writers/connectors concurrently. Enable persistent services after successful cutover.

### Historical migration: Acceptance and rollback

Verify existing sessions/AD login, chats, projects/instructions, uploads, streaming, all configured providers, a captured relay answer, a controlled stored automation result, and enabled calendar/Telegram delivery without duplicates. Check service restart/reboot recovery and authenticated browser persistence. Reconcile data against the **final** manifest.

Before Linux accepts writes, rollback may stop Linux services/tunnel and restore recorded Windows startup/routing. After Linux accepts writes, fence both hosts, preserve the new Linux data, and reconcile or reverse-migrate it before restoring Windows. Starting the old Windows database would discard later changes.

Keep credentials, databases, browser profiles, model files and backups out of Git. Commit only reviewed migration files to abit-origin.

### Historical migration: Primary references

- https://manpages.ubuntu.com/manpages/noble/man1/pamtester.1.html
- https://manpages.ubuntu.com/manpages/noble/man8/pam_sss.8.html
- https://docs.ollama.com/linux
- https://docs.ollama.com/faq
- https://github.com/ollama/ollama/releases/tag/v0.40.13


## ORCH-21 protocol-2 staging design — historical baseline

> The following design and staging notes retain their original observations.
> Statements that pins are unset or files are uninstalled describe that earlier
> baseline. They are superseded by the current verification above; installed
> source pins and an active route process alone do not authorize activation.
> Use the current release manifest, controller and live readbacks for any release.


The separate Core owner route and ERP guest protocol-2 source files in this
directory are review artifacts. They do not install or start a service. The
existing `abit-ai.service`, serving ERP protocol-1 unit, ERP site, and
historical leases remain in place.

The Core `run-owner-route-v2.py` launcher selects only
`open_webui.owner_route_only` on loopback 127.0.0.1:8891. Its backend source
pins for the authoritative ledger, WebUI database, UID, control/config files,
signing key, edge key, receipt token, target and public trust remain unset.
The separate worker source has a reviewed private event loop and claim fence.
With a held owner route, each worker tick returns with zero external effects;
only a signed enabled E+1 route permits work. Runtime identity, ledger, trust
and old-primary pins are still unset, so the current source cannot start in
production. No unit depends on, stops, or restarts the old primary.

The guest `erp_channel_client_v2.py` is a separate native HTTP allowlist
client. It uses only the fixed
`wss://abit.ai/api/v1/agentic/erp-channel/v2` endpoint and sends protocol 2
plus the source-pinned target in its hello. The 3,000,000 byte body,
4 MiB frame and eight-request concurrency limits are unchanged. Its source
owner/target/epoch, private config path and control-token path are deliberately
unset. The private config contract is
`agentic-gateway/erp_channel_v2-config.schema.json`; no token or ERP API key
belongs in Git. The native POST client also requires a distinct source-pinned,
pre-existing 0600 `guest_post_v2` SQLite journal under a guest-owned 0700
directory. Its empty baseline is signed and backed up before route enable;
rollback preserves the latest confirmed and uncertain rows, never restores
an older snapshot over them, and never retries an uncertain native POST. The v2
unit pins a separate `erp-channel-v2` identity and a 0700 systemd state
directory for its pre-existing 0600 SQLite journal. The guest account does not
yet exist; exact UID/GID and directory readback must precede startup. The direct stop
script has no stop authority; only the signed operator route may stop v2.

`owner-route-v2-proxy-active.conf` is the source-reviewed exact event POST,
read-only receipt GET, and WSS route candidate, with only the fixed
`127.0.0.1:8891` upstream, no proxy retry, redirect or cache, and a strict
200000-byte event POST limit. Both event locations require a verified client
TLS certificate; the installed TLS vhost must supply the separately pinned
client CA. Core checks the unmodified POST body and
`X-ABIT-Timestamp`, `X-ABIT-Event-ID`, `X-ABIT-Signature` HMAC. The receipt
GET forwards only the original event ID, body digest, route-binding digest and
fresh `X-ABIT-Receipt-Read-Signature` HMAC. It cannot create or replay an
event. The old `owner-route-v2-proxy.conf` remains a held 503 template and is
not an activation route. The release manifest pins the active source, client
CA/certificate/key hashes and fixed read-only certificate binds. Signed live
probes must prove mTLS, invalid-HMAC rejection, exact POST/GET/WSS routing,
GET 404/409 and no uncertain POST replay before the first event.
`owner-route-v2-erp-rollback.json` names only the new v2 services and the
three ERP application image roles. It preserves the four data/ancillary
containers, old Core and old ERP channel, and requires original-outcome
reconciliation and an ERP site backup/restore probe. It performs no action.

The controller's `owner_route_v2` plan must pin every source hash, separate
guest module/config/token, three image roles, eight container identities,
same owner/target/epoch, and signed independent readbacks. The Core-side v2 WSS control-token file is source-pinned to
`/srv/abit-dev-linux/abit-ai/data/owner-route-v2/control-token-v2` under
the same separate 0700 Core-owned private ledger directory. Its file is
Core-owned 0600 and its signed stripped-byte digest must equal the
guest-local control-token digest. The public root:mcpdev 2750 trust directory
remains separate. The primary Core receipt-read token path
and digest are separate source pins. The Relay scope source must reject
protocol 1 in the route-only profile before credentials or network use.
The ERP event source holds one new
`PROJ-*` ID, matching owner and target, an independent event-secret path
and digest, and the actual old primary ledger path.

Before any canary Project is created, the ERP site must have the exact
`abit_agentic_v2_event_routes` entry
`{project_id, owner_id, target_id, route_epoch}` and the distinct
`abit_agentic_v2_event_secret` installed. Signed readback must show that
this Project and its v1 outbox/project route were absent when the v2 route
was installed. The new Core ledger/roster must be private and the Project
must be absent from the old primary roster, inbox and invocation tables.
The held Core route epoch must be exactly one less than the final
enabled epoch pinned in ERP site config and guest client. Core's private
worker schema and worker-enable literals are reviewed true behind missing
runtime identity/trust pins. Signed readback must prove worker dormancy while
the route is held and enabled-only effects after the original CAS. The
v2 `webui.db` must sit beside the private ledger, be owned by the route UID
at 0600, contain the required owner user, and have a distinct inode from the
old primary WebUI DB. Its signed source/path/inode readback, byte backup and
restore probe are release gates; old Core data is untouched. The
old ledger path must be proved from the running `abit-ai.service`
MainPID, start ticks, source-matching launcher/unit, command digest,
DATA_DIR and open ledger file identity. The six-field signed readback must
equal the literal `APPROVED_OLD_PRIMARY_IDENTITY` in Core source, including
ledger device/inode and launcher digest. A changed PID or ledger identity
holds activation. The dedicated worker must recheck old-Project
invisibility before each side effect.

After a separately approved v2 adapter exists, its operator journal must
record the original immutable command before each owner/epoch CAS, guest
start, proxy change and ERP image operation. Unknown acknowledgements
permit only original-command readback and hold; they never authorize a
second mutation. A first event must atomically create the immutable ERP
`outbox_project_route`, `outbox_route` and outbox, then the canary
receipt must bind those digests, the exact earlier route-install readback,
same owner/target/epoch/session, original packet/handoff/result/receipt,
one ERP result and zero duplicates. Durable native request replay
suppression across WSS reconnect remains a held Core/guest worker gate.
Rollback must hold the new route,
reconcile unknown operations, stop only v2 units, restore the three
application images from exact artifacts, and preserve old Core/v1 channel,
data containers and historical records.

The release provenance pins the merged `ABIT-LLC/AI_ERPNEXT` main commit
`7788b57f59d986e96aaad76b6813cfd5c4458c90` and tree
`75abbeb3f973febe365bbacc50979cde68d86f94`, plus the exact deployed
app commit/tree and signed build ancestry. The existing stop/start `apply_release` and acceptance path reject protocol
2. The separate controller has a source-held final activation path: it checks
the already staged private route, Core/WebUI DB and guest journal, writes one
durable epoch-CAS intent, requires an operator-signed acknowledgement, then
reads the exact enabled route and deployed identity. Unknown outcomes hold
without retry. Manual rollback requires a distinct signed release approval,
holds the new route at the next epoch, stops only new units, preserves the
latest native POST journal, restores only three ERP application images, and
checks all eight container roles and old services. The reviewed source now pins a versioned v2 runtime and gives the separate
worker unit one fail-closed launcher; the route process does not run a second
worker. Both separate Core units require the same root-owned private
`/etc/abit-ai/orch21-owner-route-v2.env` with a strong `WEBUI_SECRET_KEY`;
the launchers fail before Core imports when it is missing. These files are still uninstalled on the live host. The production
action adapter, remaining Core/guest source pins, proxy, signed backup/QA/approval
receipts, and exact deployed one-result canary remain required before GO.

The route-only unit may be active while the owner route is held, but the
separate worker must return with zero external effects on every held tick.
The signed Core pre-CAS readback must prove that dormancy. The fixed
`owner-route-v2-core-operator.py` accepts only one exact source-pinned route
CAS, writes a durable private intent fence before calling Core's
`OwnerRouteRegistry.operator_cas`, and refuses a repeated command ID after an
unknown outcome. The helper also exposes fixed read-only primary and private
WebUI DB checks: exact process command/start time and old ledger inode, separate
private DB inode, and a hashed private backup. `v2_operator_transport.py` uses
a fixed `sudo -n -u mcpdev`
argv and the SHA-pinned Laldin SSH config/host for read-only guest legacy
channel status. The separate `SignedV2RouteCas` signs only the exact one-shot Core route
enable/hold acknowledgement after its readback. It does not sign QA/release
receipts or switch ERP images; production `APPROVED_V2_ACTIVATION` remains
unset until a reviewed full action adapter and exact signed evidence exist.
