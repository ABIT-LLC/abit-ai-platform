# ABIT product changes

## Current Linux authority — verified 2026-12-07 UTC

- Use ABIT-DEV-LINUX (`abit-dev-linux`) through its Chat MCP connector as
  `jimran@abitcons.com`. Do not use Work Mode or Dev-02 for this application.
- Continue in the existing source checkout
  `/srv/abit-dev-linux/abit-ai-orch21-pr32-integrated-20261128`. Check the current
  branch, commit, working changes and active writers before editing; preserve
  unrelated work. Do not create another source folder or worktree.
- The ABiT Git remote is `abit-origin`, pointing to
  `https://github.com/ABIT-LLC/abit-ai-platform.git`. Integrate reviewed changes
  into `abit-origin/main` using the current task branch. The old Windows
  `abit-projects` instruction is historical and does not select this checkout's
  working branch. Do not push ABiT changes to upstream Open WebUI.
- Production is `/srv/abit-dev-linux/abit-ai`, served by `abit-ai.service` at
  `127.0.0.1:8888` and published at `https://abit.ai`. The observed runtime is
  Open WebUI 0.11.4; `current` points to `releases/20261031-live-0.11.4`.
  Source and installed runtime may differ. Compare and preserve valid live-only
  changes; do not copy the whole backend or replace live data.
- Preserve `/srv/abit-dev-linux/abit-ai/data`, including `webui.db`, applicable
  WAL/SHM files, uploads and vector data, plus the existing private `config`
  files. Use the established current-data backup and release procedure before
  any deployment or restart.
- Dev-02 was retired as the application writer at the Linux cutover. Its old
  data is not the current production database. Do not start its application,
  tunnel or old database as a recovery fallback. Windows migration and rollback
  notes are archival; any reverse migration needs explicit scope and current
  Linux data reconciliation.
- Use GitHub Actions for build management, frontend build artifacts, API checks
  and source tests, as authorized by the project owner on 2026-12-19.
  The Frontend Build workflow binds artifacts to the exact source commit and
  GitHub run. Build success is not release authorization.
- Preserve the existing protected release checks, current-data backup/restore
  proofs, signed role receipts, isolation checks, no-replay fences and production
  acceptance gates. Existing Azure release entry points remain protected;
  GitHub build artifacts must not be substituted for their required Azure
  evidence. Do not access Core, live data, signing keys or production credentials
  from GitHub-hosted build jobs. A passing build or HTTP health check alone does
  not prove governance execution acceptance.

See `deployment/linux/abit-ai/README.md` for current runtime facts and the
clearly separated historical migration record.

## API maintenance is required for every product change

Every ABIT.AI feature change must keep the supported API and the in-application
API & Developers module current in the same change.

- A new or changed business action must have an appropriate API operation with
  validation, permissions, request and response schemas, and useful errors.
  Pure presentation changes may leave the API unchanged, but still run the checks.
- Use the actual FastAPI routes and Pydantic models as the contract. The developer
  catalogue, OpenAPI document and Postman collection are generated from those
  routes. Do not maintain a separate hard-coded endpoint catalogue.
- Update route descriptions and relevant examples when behavior changes. Keep
  authentication and API-key requirements accurate. Never place credentials,
  private business data or session tokens in schemas or examples.
- Do not hide supported operations with include_in_schema=False to make checks
  pass. Infrastructure or compatibility exceptions must be explicit, narrowly
  scoped and justified in the API coverage policy.
- Preserve API compatibility. Breaking changes require a migration/deprecation
  plan and the corresponding contract and client updates.

## Required checks and release evidence

Run `npm run api:verify` for every change. It validates source coverage, dynamic
catalogue/export regressions, permissions, frontend examples and portal types.
Normal `npm run build` and `npm run build:developers` run the source coverage
gate automatically.

For changes to backend routes, models, authentication, permissions, API exports
or router registration, also run `npm run api:verify:integration`. That launcher
must retain its isolated data/static directories and disabled external services.
Never import the full application against a live environment merely to test it.

Pull requests and releases must pass the API coverage and documentation check.
Do not bypass a failed check or claim a change complete while its API behavior is
missing. Before publishing, validate the registered runtime catalogue, protected
exports and changed feature together using the existing authorization model.

Preserve unrelated source changes and live customizations. Never replace live
data, copy a whole backend over valid live-only changes, or restart a production
service without the established backup and runtime-preservation procedure.
