# Behavior changes by release (newest first)

What changes for an app when the runtime or the CLI is upgraded: an answer that
is different, something a builder has to change, or a new capability. Each entry
is one sentence followed by the topic that holds the full contract; read the
topic before you write code. `api(at:"<topic>")` is the MCP tool call; from the
CLI the same reference is `benmore api <app> <topic>`. A deployed app's `/health`
names the runtime version it runs, and `benmore version` names the CLI.

`## Next release` lists changes that no production release carries yet. An entry
is added there only when a working app behaves differently or a builder must
change something, and the section gets its version and date when the release is
tagged. Fixes and internal changes are not listed here.

## Next release

## 2.20.1 (2026-12-28)

- A flow can ask a language model with `run: ai`, without a key, on apps Benmore has switched AI on for. See `api(at:"ai")`.

## 2.20.0 (2026-12-28)

- New accounts on benmore.ai are by invitation: invite a person to an app and they can create one with the invited address. Existing accounts are not affected. See `api(at:"collaborators")`.
- Plans and add-ons are not sold on benmore.ai any more; an account keeps the allowance it has, and Benmore raises it on request. A `promote` refused for the allowance has no `upgrade_url`; `upgrade_required` and `error` are as before. See `api(at:"environments.publishing")`.

## 2.19.4 (2026-12-27)

- `/api/_billing/me` gives the right `current_period_end` and `cancel_at_period_end` when the Stripe webhook endpoint uses a newer API version: `api(at:"payments.subscription_sync")`.

## 2.19.0 (2026-12-25)

- The framework serves no UI components: `import ... from 'sdui'` and `/_internal/sdui.js` do not work, so an app that uses them must carry its own components. Build them on the `bm` SDK and `GET /api/_schema` (see `schema.descriptor`).
- **SQLite 3.55:** a flow `run: sql` script of several statements that runs as a query (it starts with SELECT or WITH, or holds RETURNING) runs every statement in it, so check that you want each of them to run. `ALTER TABLE ... ADD COLUMN` refuses a column named `rowid`, `oid` or `_rowid_`; declare it in CREATE TABLE. A time of day with hour 24 is read as a date only when it is exactly `24:00:00`. `UPDATE OR REPLACE` may move a row onto another row's unique key when `recursive_triggers` is on. See `api(at:"flows")`.

## 2.18.0 (2026-12-23)

- An app with `static/admin.html` serves it at `/admin` instead of a redirect to `/_admin`, and a page `title:` or `description:` that contains `{{ }}` is filled from the page's data. Read `api(at:"frontend")`, `how_routing_works` and `ssr_path_params`.
- An admin can download all tables of an app as CSV files in one zip from `GET /api/_admin/export`; `features.exports: false` turns it off, and an app with `compliance: hipaa` does not have it. See `api(at:"compliance")` (`export_all`).
- Deleting an account in the `/_admin` panel erases it and keeps the emptied row, so rows of your tables with `ON DELETE CASCADE` to `_benmore_users` stay; delete them in a flow, or delete the emptied row a second time. See `api(at:"auth.admin_panel_delete")`.
- `benmore check` warns about SQL in flows, hooks and cron jobs that skips what the API does for you: scoped rows with no caller in the WHERE clause, an encrypted column used without `benmore_decrypt()`, a workflow state set by an UPDATE, a `bool` input bound as text, and several writes without `transaction: true`. Nothing is refused. See `api(at:"flows.gotchas_sql_steps")`.
- `benmore tool`, `activity`, `git log`, `git show`, `delete-file` and `describe` exit 2 on an argument they cannot use, and `benmore api` exits 5 for a topic, key or table that does not exist: check scripts that pass extra words or read only the output. See `api(at:"cli-contracts.behavior")`.
- An `async` compute function gives the value it resolves to, and one that waits for something fails the step. A `crypto.hmacSha256` key must be text. See `api(at:"compute.sandbox")`.
- The cookie banner is a small card that moves away from your page's buttons and shrinks when there is no room; a stylesheet that sets its `left`, `right`, `top` or `bottom` keeps its own place, so remove those rules to get the new behaviour. Read `api(at:"analytics")`, `consent_banner`.
- Scheduled flows and cron.yaml jobs take `timezone:` (an IANA zone such as `America/New_York`). A cron.yaml that already has the key is read in that zone, so check the time you wrote. A run the busy database delayed starts up to 10 minutes late instead of being skipped, and each scheduled minute runs once. See `api(at:"cron.contract")`.
- Error groups are named by flow and step, or by route without record ids, so errors that were already resolved can open once more under the new name. See `api(at:"errors.grouping")`.
- A browser error report that has fields but no `message` answers 400; a native client that posts to /api/_errors must send one. See `api(at:"errors.client_report_body")`.
- Set `ERROR_EMAIL` to be mailed about an app's errors, and `request_log: { client_ip: false }` in app.yaml to store no client address. See `api(at:"errors.email")` and `api(at:"errors.request_log")`.
- `ExportButton` applies your `bm.table.before('read', …)` hooks, so an export holds the rows your lists show. Read `api(at:"components")`, `export`.
- Images and fonts a static export keeps under `static/**/node_modules/` are uploaded by `benmore deploy`; run it once for an app that showed missing icons. See `api(at:"existing-frontends.do_not_copy")`.
- `benmore check` and pushes warn about more flow mistakes, among them SQL that cannot run on the app's schema, a `respond` in a background run and a compute module that does not build. Nothing is refused. See `api(at:"flows")`.
- The generated `bm.d.ts` types the answer of a flow from the 2xx responses of its `on.request.contract`, so a type check can report code that reads a field the contract does not declare. See `api(at:"flows.request_contract")`.
- `run: broadcast` in a `transaction: true` flow is sent after COMMIT, and its `recipients` output is 0 there. See `api(at:"flows.broadcast_step")`.
- A request with a method the flow at that path does not take answers 405 with an `Allow` header, not 404. See `api(at:"errors.common_envelopes")`.
- A 429 from a flow's `rate_limit:` carries the seconds left in the caller's window as Retry-After, not the whole window. See `api(at:"flows.rate_limit")`.
- In a flow, `${{ a || b }}` reads a reference in any operand and keeps a list or object as it is; a word that names nothing is still text. A list or object inside a longer text is written as JSON. See `api(at:"flows.value_expressions")`.
- `POST /forgot-password` and `POST /reset-password` answer 200 with JSON to a request that sends `Accept: application/json` or a JSON body, not a redirect. See `api(at:"auth.redirects")`.
- A before-hook with several `WHEN ... THEN RAISE(ABORT, ...)` branches, or several statements, enforces all of them; check that writes your app makes satisfy every rule you wrote. See `api(at:"hooks.refuse_a_write")`.
- A queued flow with `max_attempts` also runs again when a mail or text message was certainly not taken by the provider, so keep its earlier steps safe to repeat. See `api(at:"async-flows.retries")`.
- A YouTube or Vimeo link in Markdown shows as a link unless `csp.frame_src` in app.yaml lists that host. Read `api(at:"markdown")`, `summary`.
- `bm.auth.me()` returns null only when nobody is signed in and throws on a limit or a server error. A page that treated every failure as signed out needs a `catch`. See `api(at:"frontend.gotchas")`.
- Sign-up and email change refuse an address whose domain has no dot, unless `auth.domain` or `auth.allow_emails` decides who may sign up. Existing accounts keep signing in. See `api(at:"auth.email_shape")`.
- `GET /api/_notifications` with `per_page` or `limit` over 100 returns up to 100 rows instead of 20. See `api(at:"notifications.endpoints")`.
- Outbound calls use HTTP/2 when the server offers it; remove a `Connection`, `Upgrade` or `Transfer-Encoding` header of your own. See `api(at:"flows.gotchas_outbound_calls")`.
- A semicolon, comma or line break in a `csp:` source list is reported by `benmore check` and is going to be refused: write each directive under its own key; workers go under `csp.worker_src`. Read `api(at:"csp")`, `gotchas`.
- A new `where:` argument on `@@unique` or `@@index` in schema.prisma is refused, because the index would cover every row: create a partial index in a migrations/ file. A schema that already has one still pushes. See `api(at:"schema.attributes")`.
- In an app with `auth.identifier: phone`, a sign-up without a phone number answers `phone is required`; with `auth.identifier: username`, the posted `username` is stored. See `api(at:"auth.app_yaml_flags")`.
- `benmore promote <app>` ships all of dev and refuses a second argument with exit 2. To put one file on production, use `benmore push <file> --env prod`. See `api(at:"environments.commands")`.
- `benmore pull` does not make files executable: a new file is written with mode 0644 and one you already have keeps its mode, so run `chmod +x` once on a script you start directly. See `api(at:"sync-status.safety")`.
- A push does not add `WHERE true` to an `INSERT ... SELECT ... ON CONFLICT` for you: it is refused with the line to add. See `api(at:"flows.upsert_select")`.
- `benmore push` with several files, and `benmore deploy` to an existing app, send nothing when one of the files is refused; add `--partial` to send the others. The app reloads once per push. A script that ran `benmore push a b` and relied on the good files landing needs `--partial`. See `api(at:"recovery.push_error_findings")`.
- A refused sign-in, sign-up, reset or verification step carries a stable code beside its sentence: `error_code` in the redirect, `code` in JSON. Some sentences changed (the password rules, the sign-up limits, the reset answer), so match the code, not the text. See `api(at:"auth.redirects")`.
- A retention.yaml policy whose `column` is a generated column runs: it deletes the rows older than its ttl, where it deleted nothing before. See `api(at:"retention")` (`keys`).
- A `role:` or `owner_or_role:` list that holds another access mode (`owner_or_role:manager,member-of:...`) is refused when app.yaml is written; it never matched anyone. Use a view for a row with several kinds of readers. See `api(at:"access.member_of")`.
- `bm.room` reports `open` once the server has confirmed the join; load the room's data on `open` and no message is missed. See `api(at:"websocket.bm_room_client")`.
- Set `EMAIL_REDIRECT_TO` on dev to send all of its mail to one address. `benmore email` masks recipients unless you add `--recipients`, and a send to the simulator's `bounce@`, `complaint@` or `suppressionlist@` box is refused. See `api(at:"email.gotchas")`.
- `benmore users <app> set-password` refuses an email the app does not have, with `--promote` too: make the account with `users create` or `createsuperuser` first. See `api(at:"auth.cli_user_provisioning")`.
- `POST /api/_upload` and `POST /api/_files` store every `file` part of a request (at most 20) and list them in `files`; a page that sends several and uses only the first now also stores the others. See `api(at:"uploads.multipart_bodies")`.
- When sign-up links and codes bounce too often, only mail to unconfirmed addresses is paused and the app's other mail still goes out; `benmore email` shows it as `unproven_paused`. See `api(at:"email.sending_health")`.
- A `sign:` block that names an unknown recipe, or an option its recipe does not read, is refused when you write the file. A deployed file keeps running. See `api(at:"sign.built_in_recipes")`.
- Bundles on production carry no source map, and a static file whose name ends in 20 or more hex digits is cached for a year: give a changed file a new name. Read `api(at:"frontend")`, `how_compile_works`.
- `benmore restore <app> --env prod --from <name>.db.gz` restores one of the hourly or pre-deploy snapshots listed under `stored_snapshots`. See `api(at:"recovery")` (`backup_inventory`).
- `benmore sync-status --diff` prints what differs between the deployed files and yours without a pull, and `--all --json` reports every pulled app as one array. See `api(at:"sync-status.commands")`.
- `benmore sync-status --json` lists only the files that need attention and gives `synced_count` for the rest; a script that reads every file adds `--all-files`. See `api(at:"sync-status.exit_codes")`.
- A sign-in with a temporary password goes to `/auth/change-password`, and its JSON answer has `password_change_required` and `redirect`. See `api(at:"auth.required_password_change")`.
- A create by a user who belongs to no tenant answers `{"error":"tenant_required"}` with a `message` you can show and a `hint` for you. Change a page that looks for the words "no group membership yet" in `error`. See `api(at:"scoping.tenant_bootstrap")`.
- In `tests/*.yaml`, a case with neither `as_user` nor `anon` keeps the cookies its steps are given, so the steps after a sign-in are signed in. Add `anon: true` to a case that must stay signed out. See `api(at:"verification.test_variables")`.
- When a trigger of yours refuses a generated create or update with `RAISE(ABORT, '...')`, the caller sees that text: make sure it says nothing you would not show them. See `api(at:"schema.cross_field_validators")`.
- The TypeScript and OpenAPI type of a table in `ies` is named by its singular in y (`Opportunity`, not `Opportunitie`). `bm.d.ts` keeps the other name as an alias; regenerate a client made from the OpenAPI file. With several foreign keys to such a table, `?include=` follows `opportunity_id` when there is one. See `api(at:"frontend.types_lifecycle")`.
- `benmore verify` and `browser_check` list a request the browser blocks (for example by a Content Security Policy) in `failed_requests`, so a journey that passed can fail until the page stops asking for it. A `confirm()` or `prompt()` is dismissed unless the action has `dialog: accept`. See `api(at:"browser_check.actions")`.
- A flow answers 413 to a body over the limit and 400 `invalid_json` to a body that is not JSON; `MAX_REQUEST_BODY_BYTES` in the app's env raises the 1 MiB limit up to 10 MiB. See `api(at:"flows.request_body")`.
- A push is refused when a flow condition uses a word as an operator (`not`, `and`, `or`, `is`, `in`, `contains`): write `!`, `&&`, `||` or `==`. See `api(at:"flows.gotchas_conditions")`.
- In an app with `groups:`, a write from a page that was loaded for another tenant (the person switched in another tab, or was removed) answers 409 `tenant_changed` instead of saving in the current tenant. The bm SDK does this by itself; a page that switches the tenant through its own flow must call `await bm.auth.refreshMe()` afterwards. See `api(at:"scoping.tenant_header")`.
- A person in several tenants signs in to the one they last switched into instead of the oldest. See `api(at:"scoping.membership_identity")`.

## 2.17.0 (2026-12-23)

- `benmore login` on one device leaves your other devices signed in. Account → Sessions lists each one and signs it out; `benmore logout` ends the login itself, so a CI secret copied from your computer's login stops with it: give CI its own login. A login unused for 90 days ends. See `api(at:"cli-auth.token_source")`.

## 2.16.7 (2026-12-23)

- `benmore push` refuses a file that is a symbolic link to something outside the app folder or to an env or secret file; copy the file in instead (`api(at:"harness")`).

## 2.16.6 (2026-12-22)

- `:name` and `{{name}}` inside a SQL comment in a flow or hook are text and bind nothing, one inside a longer quoted string in a flow is filled in as text, and one inside a quoted name (`"{{x}}"`) stops the flow step (`api(at:"flows.event_row_params")`).

## 2.16.3 (2026-12-22)

- `GET /api/_auth/users/{id}/roles` answers 404 for an account that does not exist, and a self-hosted encryption-key rotation is refused when env.yaml cannot be written: `api(at:"rbac")`, `api(at:"encryption")`.

## 2.16.2 (2026-12-22)

- A single-record read, and the lock, versions and permissions of a record, answer 500 with a request id when the database cannot be read. A 404 always means that the caller has no such record. See `api(at:"errors.server_errors")`.
- Rotating the encryption key keeps webhook subscriptions working. If you rotated a key earlier, `GET /api/_webhooks` marks the subscriptions that lost their secret as `secret_unreadable`: delete those and create them again. See `api(at:"webhooks")`.
- A viewer of an app sees end-user email addresses and IPs masked in analytics, client errors and record ids, as in the logs. Editors and the owner see them. See `api(at:"collaborators.roles")`.

## 2.16.1 (2026-12-21)

- `POST /api/_internal/encryption/rotate` answers `rotated` with a `warning` when the new key could not be saved, refuses a body it cannot read, and its audit rows name the admin: `api(at:"encryption.gotchas")`.

## 2.16.0 (2026-12-21)

- `GET /api/_approvals` lists who decided each request (`decided_by`, `decided_email`), which readers of the record can see. Topic: `scheduling` (`approvals`).
- A scheduled flow that stays `blocked` for 30 days becomes `failed` and does not run; schedule it again if it is still wanted. Topic: `scheduling` (`recovery`).
- A password reset or change, a confirmed email change and a member removal also remove the phones registered with `POST /api/_devices`. Register the phone on each app start and after each sign-in, or the app's own push flow cannot reach it. Topic: `auth` (`password_change`).
- The audit log has an `impersonate_end` row, with the reason and both times, when an admin's support session ends: `api(at:"audit.impersonation")`.

## 2.15.5 (2026-12-19)

- A flow with `secret:` and no `verify:` under `on.request` answers every request 401: add `verify:` so the signature is checked. See `api(at:"webhooks.inbound_verify")`.
- A `/.well-known/` name your app does not ship (under `static/.well-known/`) answers 404, never the index page, and is not counted in request logs. See `api(at:"frontend.how_routing_works")`.

## 2.15.2 (2026-12-18)

- Set `frame_ancestors` explicitly for external embeds of self-hosted pages (see `csp`).
- Use local or managed storage for private uploads and restrict access to existing private objects in your bucket (see `uploads.storage_backends`).
- Bind database, API and compute results as parameters in `run: sql` instead of including them in query text (see `sql-dynamic`).
- Refresh form tokens when the session changes (see `csrf.session_binding`).

## 2.15.1 (2026-12-18)

- Fix invalid verify.yaml or tests/journeys declarations before the first deployment or a local test run (see `verification.test_matches_push`).
- RecordForm and WizardForm ignore overlapping submissions and DataTable offers a retry on refresh failure (see `components.components`).

## 2.15.0 (2026-12-17)

- Pass one folder to `benmore deploy` and fix any local source errors before creating a hosted app (see `cli-contracts.behavior`).

## 2.14.2 (2026-12-17)

- Pass the previous_database name from restore or refresh unchanged to --from for the same instance, as described in api(at:"recovery.database_restore").

## 2.14.1 (2026-12-16)

- Scripts using `benmore doctor` must handle exit 1 for warnings or incomplete checks, and `benmore status` exits 1 for incomplete analysis, as described in api(at:"environments.doctor").

## 2.14.0 (2026-12-16)

- To sign in from your own mobile app with a passkey and a fixed HTTPS callback, configure NATIVE_OAUTH_CLIENTS as described in api(at:"oauth.native_sign_in").

## 2.13.0 (2026-12-16)

- Inspect and stamp edit-locked or digitally signed PDFs as unsigned copies, keep the original for proof and use `normalize: true` for private browser stamping (see `pdf.signature_steps`).

## 2.11.0 (2026-12-16)

- Check email health and resume eligible timed pauses in the selected environment, and retry recipients with repeated temporary failures after the cooldown (see `email.sending_health`).

## 2.9.0 (2026-12-16)

- The Apple app association file is served as JSON, and `String(bm.raw(safe))` returns the supplied markup. See `api(at:"frontend")`.
- A compute step’s timeout includes waiting for and compiling its module, so allow enough time for the first call after an edit. See `api(at:"compute")`.
- Each `for_each` item starts with fresh step results, repeated API calls replace missing fields, and SQL queries with leading comments return their rows. See `api(at:"flows")`.
- Managed DNS skips unsupported root CNAMEs and reports setup warnings alongside the records configured for the zone. See `api(at:"dns")`.

## 2.8.1 (2026-12-13)

- In an unlinked folder, pass `--app NAME` to `push`, `delete-file` or `validate-write`, and expect automatic hooks to skip local edits (see `benmore docs harness.edit_hooks`).

## 2.8.0 (2026-12-13)

- The CLI shares the platform release number, and a CLI built from source needs a rebuild to update (`cli-install.updates`).

## 2.7.347 (2026-12-13)

- To install or refresh agent skills, run `benmore skill install --agent all` for user copies or `benmore bootstrap` for full workspace setup including Claude hooks (`cli-install.agent_setup`).

## 2.7.346 (2026-12-12)

- Bounce rates count single-page sessions, and funnels require all preceding pages in the selected window (see `api(at:"analytics.summary")`).
- A damaged last-fire timestamp holds its scheduled job until repaired, and a failed enqueue leaves the schedule unchanged (see `api(at:"cron.contract")`).
- Use one scope and a string value for each key in an environment save, which commits all keys together before applying them to running instances (see `api(at:"environments.env_scopes")`).
- Admin deletion returns 409 for running jobs and unresolved connector effects, and a failed external transfer must be reconciled through its original operation (see `api(at:"async-flows.retention")`).
- Check for a successful media library confirmation after an upload because another upload can take the remaining space before registration (see `api(at:"uploads.storage_allowance")`).
- Submit one JSON object for a schedule or approval, specify reminder or flow when setting kind, and check last_error before rescheduling a failed task (see `api(at:"scheduling")`).

## 2.7.340 (2026-12-03)

- **A paused app stops its background work:** after `benmore disable <app>`, cron jobs, queued jobs, scheduled tasks, workflow timeouts, the retention sweep and web push wait, in dev and production, until `benmore enable <app>`: pending jobs run then, and a schedule missed while paused is not made up. See `api(at:"environments.pause")`.

## 2.7.339 (2026-11-29)

- **The CLI updates itself:** once a day the hosted CLI checks for a newer release and installs it in the background; the next command runs it. `benmore update` does it on request and `benmore update --check` only reports. Turn it off with `benmore update --auto=off` or `BENMORE_NO_AUTO_UPDATE=1`; it never runs where `CI` is set. A CLI older than this release has no updater: update it once by hand (`brew upgrade --cask benmore-studio/benmore/benmore-cli`, or run the installer again). See `api(at:"cli-install")` → `updates`.
- **A page left open for more than a day keeps working:** when a save from an installed app or a tab open past 24 hours answers 403 `Invalid CSRF token`, the `bm` SDK fetches a fresh token and sends the request again by itself. Code that calls `fetch()` directly has to do that: on that 403, `GET /api/_csrf` and send again. See `api(at:"csrf")`.

## 2.7.338 (2026-11-28)

- **Self-hosted PDF text needs the orientation data:** on a machine whose document tools lack `osd.traineddata`, `run: extract_text` and the connector's PDF reads fail `unavailable_provider` until `sudo scripts/install-doc-tools.sh` is run again. The server logs `[pdf] extraction is unavailable: <file> missing` once, naming the file. Hosted apps need no change.

## 2.7.337 (2026-11-28)

- An app's own request budget (RATE_LIMIT_PER_MIN) is charged per signed-in user, and per IP only for anonymous requests, so users who share an address each have their own; the hosted per-IP budgets apply to them together. Read `api(at:"environments.request_budgets")`.
- Browser runs return bounded results: a `script` result over 1 MiB is replaced by `{truncated, bytes, limit, preview}` and fails the journey (return the facts you assert on, not the page's data); a console message, error or failed-request line is cut at 8 KiB; a `record: true` recording ends at 50,000 events or 16 MiB while the run continues (`recording_truncated: true`). Read `api(at:"browser_check.limits")`.
- Browser runs (`browser_check`, `browser_batch`, journeys under `benmore verify`): a download the page starts is denied, and WebRTC in the page connects over TCP only (a TURN server over TCP or TLS works; a UDP-only media path does not). To test a download, assert on the link or fetch its URL in `script`. Read `api(at:"browser_check.egress")`.
- Connector command SQL may use `CURRENT_TIMESTAMP`, `CURRENT_DATE` and `CURRENT_TIME` in prepare, apply, readback and dependency statements. Read `api(at:"connector.connector_command_sql")`.
- **`run: convert_to_pdf` needs the PDF worker:** on a self-hosted machine that has Chrome but cannot run the sandboxed PDF worker (the one `inspect_private_upload` and `extract_text` need), the step fails `convert_to_pdf: unavailable_provider`. Hosted apps are not affected. Read `api(at:"pdf")` (`convert_to_pdf`).
- **Custom domains behind another CDN or proxy:** a verified domain stays on while requests for it still reach the app, and the owner is emailed before a certificate that cannot renew expires; point the domain directly at its `cname_target` so it can. Read `api(at:"dns")` (`gotchas`).
- **Word and PDF conversion in flows:** `run: convert_to_pdf` prints a private .docx to a private PDF and `run: export_docx` writes a private PDF's text to a private .docx (text only: layout, images and fonts are not kept). Both need `with.record` and run in async, enqueued or scheduled flows. Read `api(at:"pdf")` (`convert_to_pdf`, `export_docx`).
- **`run: convert_to_pdf` limits:** up to 32 MiB of image data prints. Text elements count toward the 100,000 element limit, the numbering part holds at most 20,000 list definitions, a part at most 10,000 relationships, one XML token at most 1 MiB, and an image that takes more than 48 MiB to decode (a 16-bit or interlaced PNG or a progressive JPEG well under 12 megapixels) is left out of the PDF. The step waits for the app's file slot before it reads the document, and the reading time is charged to the user's extractor-time budget with Chrome's. Read `api(at:"pdf")` (`convert_to_pdf`).
- **Account deletion removes converted and stamped copies:** the built-in account deletions (operator delete, and /settings/delete-account in an app with no erasure flow of its own) also remove the private files that `convert_to_pdf`, `export_docx` and `render_pdf_signatures` made from the deleted account's uploads, whoever ran the step. Remove outputs written on an earlier version with `run: delete_upload`. Read `api(at:"auth")` (`account_erasure_files`).
- **Document steps in data-event flows:** an `on: event` flow that holds `extract_text`, `convert_to_pdf`, `export_docx`, `inspect_private_upload` or `render_pdf_signatures` is queued when its row is written and runs in the background, one at a time per app in write order; the write never waits for it. The queue holds at most 1024 runs and 8 MiB of rows per app (a run past that is not started and the app log says so) and is lost when the app restarts. If every row must be processed, have the event flow `run: enqueue` an async flow, or pick up unprocessed rows from a scheduled flow. Read `api(at:"pdf")` (`extract_text_access`).
- **Connector file tools refuse packages built to hold memory:** a .docx, .xlsx or .pptx with one XML token over 8 MiB, more than 100,000 relationships, content types or cell formats in one part, or an archive directory far past 2,000 entries is refused as over its limits. Files written by office programs are not affected. Read `api(at:"connector")` (`connector_files`).
- Browser journeys can upload a file: `{do: upload, selector, file: {name, type, text | content_b64}}` in a journey file, a `browser_batch` journey or `browser_check`, and in a journey file also `file: {path: tests/fixtures/report.csv}` for a fixture in the workspace. At most 5 MiB per file and 5 MiB of files per call. `benmore qa draft` offers it for file inputs. Read `api(at:"qa.uploads")`.
- `run: render_pdf_signatures` writes the signed PDF on hosted apps. Re-run a document render job that failed with `private file storage returned 403`. Read `api(at:"pdf")`.
- **`record:` on `inspect_private_upload` and `render_pdf_signatures`:** add `record: { table: <table>, id: <row id> }` naming the row that stores `source_path`, as on `serve_file`. With it the step refuses a private file that the row's owner or tenant did not upload. Without it the step runs, and the app log names a file the caller did not upload. Read `api(at:"pdf")` (`signature_steps`).
- Fillable PDFs that carry Adobe Reader usage rights (many government notices) are accepted by `inspect_private_upload` and `render_pdf_signatures`, and a refused PDF fails with its reason. Read `api(at:"pdf.signature_steps")`.
- `PdfViewer` and `openPdf` show an uploaded PDF in the page, and `render_pdf_signatures` takes `flatten: true` to bake form fields into the stamped copy; read `api(at:"components")` and `api(at:"pdf")`.
- **`inspect_private_upload` and `render_pdf_signatures` wait their turn:** both steps share the app's one file slot with `extract_text` and `convert_to_pdf`, and count toward the signed-in user's 15 minutes of extractor time an hour. A step that cannot get the slot inside its time limit, or whose user is past the budget, fails `<step>: limit_exceeded`. Read `api(at:"pdf")` (`signature_steps`).
- The platform keeps a security record of every MCP tool call and of every dashboard or CLI request that changes an app or returns its data: the account, how it authenticated, the client IP address, the tool or route, the app, the outcome and sizes. It keeps argument names and a few identifiers (a file path, an env KEY name, a table name), never values: no file content, SQL text, env values, passwords or typed text. Records are kept 400 days. Nothing in the dashboard, the CLI or the tools can read them. Nothing changes in how an app behaves. Read `api(at:"audit.platform_record")`.
- `benmore push` and `benmore deploy` add the platform's mandatory ignore rules to the end of the workspace's root `.gitignore` when they are not its last block, and say so; `sync-status` does not report that file as changed after a push. Your own rules stay above the block. Read `api(at:"sync-status.root_gitignore")`.
- Browser runs (`benmore verify`, browser_check, browser_batch, qa_inventory) are charged to their own budget of 2000 requests a minute per app instance, not to the test user's 300 a minute, so a verify run needs no raised `RATE_LIMIT_PER_MIN`; the hosted 600 a minute per instance still applies. Read `api(at:"environments.request_budgets")`.
- A replay link made with `browser_check` `share: true` opens for 90 days (`share_expires_at` in the result) and can be stopped sooner by its creator or the app's owner: `browser_check` with `app` and `stop_sharing: <replay_url or share_url>`, or Stop sharing on the replay page. Stop a share link made on an earlier version the same way and share the run again. Share links answer on the platform's address only, so use `embed_html` or `share_url` as returned rather than a copy of the path under your app's address. Read `api(at:"browser_check.replays")`.
- A replay made with `browser_check` `share: true` masks what the run typed: input, textarea and select values and contenteditable text show as asterisks (`recording_masked: true`), in your own `replay_url` of that run too. Text the page itself prints is not masked. Stop a share link made on an earlier version from its replay page or with `browser_check` `stop_sharing`. A recording made without `share` cannot be shared later. Read `api(at:"browser_check.replays")`.
- Files named like a secret, a key or the database in any letter case (`ENV.YAML`, `.Env.local`, `Site.PEM`, `Brand.KEY`, `DATA.DB`) are treated like `env.yaml`, PEM files, `*.key` and `data.db`: deploy leaves them in the workspace, pull and the manifest do not list them, and the app's history does not record them. Put secrets in `benmore env`; give an asset another extension if it only looks like a key file.
- Web push: with `push: true` in app.yaml and `bm.push.subscribe()` called from a click, every notification stored for a user is also sent to their devices as a system notification (browsers and installed PWAs; iPhone and iPad after Add to Home Screen). Nothing changes for an app that does not set it. Read `api(at:"push")`.
- Web push follows the session: a device receives a notification's title, body and link only while the session that subscribed it would still be accepted, and nothing while the account must replace its password, verify its address (`auth.require_verified`) or enrol a second factor (`auth.require_mfa_for_roles`). For apps with `auth.idle_timeout` (always the case under `compliance: hipaa`): after the idle timeout a device gets a message with no content until the person signs in again (the app's name and "You have a new notification", opening the start page), and nothing once the session has been idle for 30 days. Read `api(at:"push.session_binding")`.

## 2.7.336 (2026-11-17)

- `run: extract_text` output has `engine: {pdftotext, tesseract}` (installed tool versions) beside `parser_version`; store both with the text you keep. See `api(at:"pdf")`.
- `run: extract_text` pages carry `ocr` and `confidence` (mean OCR word confidence, null for native-text pages), and `quality_flags` lists `ocr` once. See `api(at:"pdf")`.
- A `run: extract_text` page that OCR ran on but found no words in has `ocr: true` (with `confidence: null`); check `ocr` and empty `text` to route it to review. See `api(at:"pdf")`.
- Scanned pages that are sideways or upside down are read upright; `run: extract_text` pages carry `rotation` and `quality_flags` can hold `ocr_rotated`. `parser_version` is `poppler-tesseract-v4`. A self-hosted app needs `scripts/install-doc-tools.sh` re-run for the orientation data. See `api(at:"pdf")`.
- OCR renders pages at 300 dpi grayscale; OCR word boxes in the connector's file tools are in pixels of that render. See `api(at:"connector")`.
- A PDF page with fewer than 40 native words (a scan with a typed stamp, a slide) is OCR'd as well; extraction of such documents takes longer. See `api(at:"pdf")`.
- `run: extract_text` can fail `extract_text: resource_exhausted` when a PDF tool runs out of memory or CPU time; a corrupt file still fails `unsupported_file`. See `api(at:"pdf")`.

## 2.7.334 (2026-11-13)

- In an app with no flow that runs `purge_current_user`, `/settings/delete-account` deletes the private files the account uploaded (not the ones it uploaded as an admin, not public files, not your rows) once the account is erased. A request that asks for JSON gets `{ok, deleted, redirect, private_files_removed, private_files_failed, private_files_kept_admin}` instead of a redirect; in an app that has a purge flow it gets `private_files: "left to the app's erasure flow"` and no file is removed. `run: purge_current_user` removes no file: delete them in your flow, and `benmore check` warns when a purge flow does not. `api({at:'auth'})` → `account_erasure_files`.
- The `/_admin` panel checks an account's `email` as sign-up does (422 `admin_email_refused`), does not change the signed-in admin's own address (use the email-change flow) and shows `last_login_at` without writing it. `admin.yaml`'s `readonly:` (`true`, or a list of columns), `columns:` and `search:` take effect, and saving the file refuses a key the panel does not read. The jobs pages show payloads as `GET /api/_jobs/<id>` does. See `api(at:"auth")` → `admin_panel_accounts`, `admin_panel_config`.
- **`compliance: hipaa`: a trigger of the app may not write an audit table, and cron.yaml SQL is checked like flow SQL.** On a hipaa app, `CREATE TRIGGER` in a flow step, hook, cron job or migration is refused when its body inserts into, updates or deletes from `_benmore_audit_log` or `_benmore_read_audit`: add audit rows with an INSERT in a flow step or a hook instead. On every app, the write gate and `benmore check` refuse a cron.yaml whose `sql:` creates, drops or alters a `_benmore_*` object. See `api(at:"audit.append_only")` and `api(at:"schema.framework_tables")`.
- Approvals are bounded by tenant and membership: a requester who has left the record's tenant does not list the request or get the decision notification; the approver of a record on the `groups.bootstrap` org table or on a `member-of:` table must be a member of it; the approver of a free-form label must share a tenant with the requester (or be a global admin); and the notification carries the first 200 characters of the title. An approver outside these bounds is answered like an unknown address and is not notified. See `api(at:"scheduling")` (`approver_tenant`).
- **Audit log: account events and an opt-in sign-in trail.** Disconnecting a social provider (`DELETE /api/_auth/oauth-tokens/{provider}`) writes an `oauth_provider_disconnected` row, and a second factor removed by a password reset or an unverified-account claim writes its own `mfa_removed` row with a `reason`. Role changes, role grants, support sessions and act-as write their rows and are refused when the row cannot be written. To record who signed in and who was turned away, set `auth.sign_in_audit: true` in app.yaml (off unless you set it; recommended for `compliance: hipaa` apps): see `api(at:"audit.sign_ins")` and `api(at:"audit.account_events")`.
- A before_update hook reads the value stored before the change as `old_<column>`, in `when:` and as `{{old_<column>}}` in its SQL, on every update (PATCH, batch, `/api/_transaction`, restore, revert, approved commands) and on a workflow transition. See `api(at:"hooks.when_conditions")`.
- **A blind-index column stays in the app on every sender.** A `ws:` step, `run: proxy`, a `redirect` target built from step values and every hooks.yaml delivery (`webhook:`, `email:`, `sms:`, `notify:`, `ws:`) leave declared `<col>_blind` columns out of what they send, like `respond` and the other delivery steps: a `?<col>_blind=` query parameter is dropped from a redirect target, and a `{{<col>_blind}}` placeholder in a hook delivery is left as written. Hook `sql:` and `when:` read the column. To send the value on purpose, select it under another name in a flow. See `benmore docs encryption` (`flow_results`).
- The CLI refuses an `--env` value that is not `dev` or `prod` (`shared` too for `benmore env`) before sending anything and exits 2: check scripts that pass another value to `health`, `audit`, `requests` or `tool`. `benmore mcp check --summary` and `mcp review --reviewed --summary` print a short text instead of the JSON document, `benmore env unset` names the scope it removed from, `benmore billing` lists apps with their own storage limit, and `deploy`/`push` warn about files a nested `.gitignore` excludes. A flow file's load warnings appear once per start or reload in the app log. See `api(at:"environments")` → `context`, `api(at:"connector")` → `check_summary`.
- **app.yaml switches and refused values:** `features.<switch>: 0` turns the feature off and `1` turns it on. The write gate and `benmore check` refuse an `auto_memberships:` entry that is not a mapping (write `<parent>: {}` for the defaults), a `nav.theme` that is not a colour preset, and a `features:` mapping whose `enabled:` is not true or false; an app already deployed with one keeps loading. They warn about an `oauth:` entry named `google`, `github` or `microsoft` (skipped whole), a `member-of:` rule naming a missing table or column, and a `ws_rooms` pattern without a placeholder whose join column does not exist. See `api(at:"recovery")` → `configuration_loading`.
- **Errors outside `/api/`:** a busy database answers 503 with `Retry-After: 1` on sign-in, sign-up, password reset and change, sign-out, account deletion and the admin panel too (JSON body for a JSON caller, one line of text otherwise): retry on the status. An upload the server could not store answers 502 or 500 with `request_id`. `POST /settings/profile` and `POST /settings/delete-account` accept a JSON body. See `api(at:"errors")` `common_envelopes` and `api(at:"uploads")` `size_limits`.
- `benmore restore <app> --env prod` also lists the production instance's stored snapshots (`stored_snapshots`, with the final backup of a removed production marked), `benmore tail` of a removed production says so in a `note`, and the dry run of a migration file that names a framework table gives the start's verdict: see `recovery.backup_inventory`, `environments.no_production_instance` and `recovery.startup_migrations`.
- **A multipart update applies its text fields with every credential.** A `PATCH /api/<table>/<id>` sent as multipart/form-data (a `FormData` body) applies its text fields with a session cookie, an API token or a Bearer session. It stores no file part, and names each one in `X-Ignored-Fields`. A flow reads no field of a multipart body on any method: a cookie request to a PUT, PATCH or DELETE flow whose `run: parse` step reads multipart fields, or that sends its CSRF token only as a `_csrf` field of a multipart body, must send JSON or a URL-encoded form and the `X-CSRF-Token` header instead. See `api({at:'uploads'})` → `multipart_bodies`.
- **`USING` and `NATURAL JOIN` are refused next to protected tables.** Refused, with a message saying to write the join with `ON`: a page query (`queries:` or `<query>`) that names a framework table or a table with an encrypted field, a hidden column or read auditing (the page answers 500); connector read-flow SQL that names a framework table (`_benmore_*`); a hook's `sql:` or `when:` and a workflow transition's `when:` run by an approved command when it names a connector store (`_benmore_mcp_*`) or `sqlite_*`; and, at write time and in `benmore check`, a computed field or aggregate that names an encrypted table. Joins by column name between other tables, and in ordinary flow and hook SQL, run. See `api(at:"encryption")` (`authored_page_queries`, `computed_aggregates`) and `api(at:"connector")` (`connector_tools`, `connector_hooks_effects`).
- A statement that reads a SQL view whose own text joins by column name (`USING`, `NATURAL JOIN`) and names a protected table is refused like the join written in the statement itself: in `query_db`, `sql` reads and the SQL console (framework tables), connector read-flow SQL, page queries (framework tables and tables with encrypted fields, hidden columns or read auditing) and hooks run by an approved command (connector stores). Write the join with `ON` in the view. Writing a page or hooks.yaml, and `benmore check`, warn about such a join in the file's own SQL. A scoped API token or scoped session is recorded as a signed-out visitor by `POST /api/_errors` and `POST /api/_analytics`. See `api(at:"query.mcp_query_db")`, `api(at:"encryption.authored_page_queries")` and `api(at:"auth.scoped_credential_routes")`.
- A page with `engine: raw` is printed by `GET /pdf/<page>` as your own document, without the page shell. Relative addresses do not load in a PDF, the shell's own `/_internal/` scripts included: Tailwind utility classes do not reach a PDF, so style a printed page with inline styles or a `<style>` block. `bm.query.table(table, { background: true })` sends the read as polling (not activity for `auth.idle_timeout`) and caches it under the same key as the read without `background`; this ships with the browser SDK, so a page that looked such an entry up by a key containing `background: true` should use `bm.query.tableKey(table, opts)`. `bm.signedUrl`'s `ttlSeconds` is typed as seconds or a duration string (`'90s'`). A presence `leave` by a caller who was not present sends no `_benmore_presence` event. Under `compliance: hipaa` a `transaction: true` flow whose read cannot be audited rolls back and answers 500. See `api(at:"pdf")` (`gotchas`), `api(at:"sdk")` (`query_live`), `api(at:"audit")` (`read_coverage`).
- **A database restore does not bring back a record share that was revoked.** After `restore_db`, `benmore restore` or boot auto-recovery, a share (`POST /api/<table>/<id>/share`) is in the restored data only when the live database still held it unexpired: one revoked or expired since the snapshot stays gone, one lowered since keeps the lower permission, the earlier expiry stands, and a row deleted since the snapshot comes back without its shares (share it again). Shares made since the snapshot are not kept. Restoring a backup onto a recreated or new database keeps the shares on rows and to accounts that database never held. Under `auth.require_verified` an admin whose email is not verified does not count as the admin a restore must leave able to sign in. Membership-table rows are restored as the snapshot held them: after a restore, remove again any member removed since the snapshot. Counts are in `recovery.credentials.record_grants`: `api(at:"recovery.restore_roles")`.
- In an app with tenant roles, `admin` on a gate that has no tenant column means the app's global admin: a workflow transition `role: admin` on a table without the groups key, and a `{{#role "admin"}}` section, pass for the global admin and not for a tenant member whose membership role is `admin`, and that membership role opens no other role's section. Give the tenant role its own name for such a transition, and show a tenant admin's content with `{{#if user.app_role = "admin"}}`. See `api({at:'workflows'})` transition_roles and `api({at:'ssr'})` mustache.
- A scoped API token or scoped session is held to its scopes on these routes. Broadcast slugs and WebSocket rooms follow the presence rule: `<membership table>:read` of the room's `ws_rooms` pattern to subscribe, read stats or join, `:write` to publish, heartbeat, stop or send, and a room no pattern declares needs a wildcard scope (`*:read`, `*:write`). `POST /api/_upload` and `POST /api/_files` need a `table` field naming the app table the file is for and that table's write scope. `POST`/`DELETE /api/_devices`, `GET /api/_usage`, `POST /api/_feedback` and `GET /api/_webrtc/ice` answer it 403. Give the integration's token the scopes of the tables it works on, or use an unscoped token. Browser sign-ins and unscoped tokens are not affected. See `api(at:"auth.scoped_credential_routes")`.
- **`benmore test` fails a `save:` that saves nothing, and names test files one way.** A step whose `save:` entry finds no value (the response has no such top-level field, the field is null, the response is not a JSON object, an SQL step returned no rows) fails with the fields the response did have. Fix the field name, or drop the entry. A `{{name}}` nothing saved in a path, body, `sql` or `set_auth` adds a `WARNING:` to the test's result and does not fail it. The `load` result of a test file that cannot be loaded is named `<file>` (the path is in its message): update anything that matches that result by name. A `users:` entry may be `{email: "boss@example.com", role: admin}`. See `api(at:"verification.test_variables")`.
- `GET /api/<table>/<id>/transitions` and the `<transitions>` tag list only moves the transition route would accept: a caller who may read the row but not change it (update rule, write scope or update row scope) gets an empty list. See `api(at:"workflows.transition_writes")`.
- `benmore check` and the check after a push warn, and refuse nothing, in two places: in any app with encrypted fields, a flow that responds with a whole `SELECT *` row of a table with encrypted fields (the response holds the decrypted values; name the columns the caller should get); and under `compliance: hipaa`, a cron.yaml job whose own SQL writes a table without inserting an audit row. Read `benmore docs encryption` (`flow_results`) and `benmore docs audit` (`flow_writes`).

## 2.7.333 (2026-11-12)

- On an app with `compliance: hipaa`, every tool that signs in as one of the app's users needs a stated reason, not only `benmore probe --as`: browser_check, browser_batch and qa_inventory take `reason` with `as` (1-500 characters; one reason covers a whole batch), `benmore verify --reason "why"` covers the run's signed-in journeys (`benmore ship --promote --reason "why"` passes it on), and `benmore qa draft --as <user> --reason "why"` covers the crawl. Without one the call is refused before any page is loaded, and the reason is kept in the app's audit log with each session. `benmore encrypt-backfill` takes `--reason "why"` too, so it can run on such an app. Journeys that sign in as nobody, and every other app, work as before; upgrade the CLI to get the flags. See `api(at:"compliance.workforce_reads")`.
- The `/_admin` panel reads a table `admin.yaml` hides nowhere (dashboard counts, Related lists, Recent Activity, the audit log's rows about it and its `<table>_history` included), its Tools page also lists a POST flow whose `role:` names `admin` in a list, its create and edit forms offer no inputs for columns a create or an update does not store (computed, workflow state, tenant key on edit, `deleted_at`, timestamps, owner), and a full-text index's tables (`<table>_fts`, `<table>_fts_data`, ...) are shown and refused on write with 403 `admin_table_read_only`: see `api(at:"auth.admin_panel_tables")`.
- The audit log records these account events: MFA enrollment and removal (`mfa_enrolled`, `mfa_removed`), backup codes issued and used, an email change requested and confirmed, an API token minted and revoked, and a session ended by its owner each write one `_benmore_audit_log` row, with no secret among its values. `GET /api/_audit` and the admin panel list them, and an app that already inserts its own row for one of these from a hook has two. See `api(at:"audit")` (`account_events`).
- **A blind-index column does not leave the app through a delivery step.** When `run: webhook`, `api`, `email`, `sms`, `broadcast` or `notify` is handed rows of a table with `blind_index:` (a `SELECT *`, `t.*` or `RETURNING *` passed through whole, or the whole flow context a webhook posts with no body), the `<col>_blind` keys the app declares are left out of what the step sends, at any depth, and a payload key, form field or query parameter named like one is not sent; every other column is sent, and the steps of the flow read and bind the value. To send it on purpose, select it under another name (`SELECT ssn_blind AS match_key`) or reference the single value under another key. `run: enqueue` is not affected. `benmore docs encryption.flow_results`.
- A request that could not get the database's write lock in time answers 503 `{"error":"database_busy","message":"the database is busy, retry shortly","request_id","docs"}` with `Retry-After: 1` on every built-in /api/ route (create, update, delete, restore, batch, ingest, `/api/_transaction`, workflow transitions, record locks, sharing, role grants, ...) and from a flow whose writes were not kept. Nothing the request tried to write is kept, so send it again after Retry-After seconds; a client should branch on the status or on `database_busy`, not on the message text. See `api(at:"errors")` (`common_envelopes`) and `api(at:"recovery")` (`write_lock`).
- **`auth.identifier` and `oauth.<name>.trust_email` are read as written.** `identifier: Username` (any letter case) means username sign-in. `trust_email: yes`, `on` and `1` mean true, so that provider's addresses are trusted. A value that is neither (`identifier: mobile`, `trust_email: sometimes`) is refused when app.yaml is written and by `benmore check`. See `api(at:"auth")` → `app_yaml_flags` and `api(at:"oauth")` → `configuration_notes`.
- An account whose `_benmore_users.deactivated_at` holds an empty string is a deactivated account everywhere: its sessions and API tokens are refused, it cannot sign in, is not listed by GET /api/_auth/users, is not auto-joined by `auto_memberships` and does not count as a usable admin. A social (OAuth) sign-in of any deactivated account returns to the login page with `Invalid credentials`. Reactivate an account with `benmore users <app> reactivate <email>` or by emptying Deactivated At in /_admin; in your own SQL test `deactivated_at IS NULL`. See `api(at:"auth")` -> `account_state_signin`.
- **A migration file may name framework tables on a new database:** a file in `migrations/` that puts a trigger on `_benmore_password_resets`, inserts into `_benmore_user_roles`, reads `_benmore_audit_log` or names another of the tables listed under `api(at:"recovery")` `startup_migrations` also runs on a database built from scratch (`benmore test`, a dev database built again, a first promote). The sign-in tables are there only for an app that has sign-in.
- **Read-only SQL shows `****` for a value computed from an encrypted column.** In query_db, `benmore sql` and the dashboard SQL console, a statement that reads an encrypted.yaml column keeps the values of table columns selected by name (the encrypted one decrypted) and shows `****` for every computed result column: `substr(ssn, 2)`, `ssn || ''`, `length(ssn)`, `COUNT(ssn)`, `ssn IS NULL`, and `COUNT(*)` when the statement filters on the column. Select `id` with the filter and count the rows instead. A statement that names a framework table (`_benmore_*`) and joins with `USING` or `NATURAL` is refused: write the join with `ON`. `api(at:"query")` -> `mcp_query_db`.
- A `run: respond` step sends the body that was written in these two cases: an empty or whitespace-only `body:` beside a `json:` sends the JSON (`with: { status: 403, body: "", json: { error: forbidden } }` answers 403 with the JSON), and a `body:` or `json:` written as an unquoted date or timestamp (`body: 2026-11-12`) is sent as that text, typed like the same text in quotes. A `body:` that is not blank is the one sent beside a `json:`, and a number or boolean is sent as that JSON value. `benmore docs flows.respond_bodies`.
- **A database restore does not bring back a role that was taken away.** After `restore_db`, `benmore restore` or boot auto-recovery, an account holds no role above the one it holds in the live database: a primary role (`_benmore_users.role`) or role grant (`_benmore_user_roles`) removed or expired since the snapshot stays removed, and an account deleted since the snapshot comes back with role `user` and no role grants (give them again after the restore if you restored to get such an account back). Restoring a backup onto a recreated or new database keeps every role and grant of the accounts that database never held. Roles given since the snapshot are not kept. The answer's `recovery.credentials.roles` has the counts and a `warning` when admin standing had to be kept so the app still has an admin: `api(at:"recovery.restore_roles")`.
- A scoped API token or scoped session is held to its scopes on the routes beside the generated API: `/api/_approvals`, `/api/_scheduled`, `/api/_query/views` and presence need `<table>:read` to read and `<table>:write` to change for the table a request names (403 `scope denied: ...` otherwise, and lists hold only the tables the token reads), and `GET /api/_billing/me`, `POST /api/_billing/portal` and `GET /api/_auth/passkeys` answer it 403. Mint the integration's token with the scopes of the tables it works on, or use an unscoped token. Browser sign-ins and unscoped tokens are not affected. See `api(at:"auth.scoped_credential_routes")`.
- On a table whose record sharing is turned off, `sdui.ShareDialog` shows "Sharing is turned off for this table." in place of its email form (stored grants stay listed and revocable for the owner), and `GET /api/_schema` reports the switch for every table as `capabilities.sharing`. Read `api(at:"permissions")` → `sharing_switch`.
- A stale `mcp.yaml` review is reported by `benmore check`, `benmore serve`'s start-up check and the check after a write as a warning with source `mcp_review`, so `benmore check` exits 0 and `benmore test` passes when it is the only finding; the message names `benmore mcp review <appdir> --reviewed`. See `api(at:"connector.stale_review")`.

## 2.7.332 (2026-11-12)

- **The admin panel shows framework tables read-only.** `POST /_admin/api/<table>/create`, `/update/<id>` and `/delete/<id>` answer 403 `admin_table_read_only` for every table whose name starts with `_benmore_`, and those pages have no Create, Edit or Delete control. `_benmore_users` is the exception and is edited there, and so are the app's own tables. Change a framework table through its feature's endpoint (sharing, locks, jobs, scheduled tasks, approvals, webhooks, custom fields, notifications, roles): `api(at:"auth")` -> `admin_panel_accounts` lists them.
- **The admin panel shows a versioned table's history read-only.** `POST /_admin/api/<table>_history/create`, `/update/<id>` and `/delete/<id>` answer 403 `admin_table_read_only`, and the history pages have no Create, Edit or Delete control. Read versions with `GET /api/<table>/<id>/versions` and restore one with `POST /api/<table>/<id>/revert/<version>`; a table of your own whose name only ends in `_history` is edited in the panel. A write to a table `admin.yaml` hides through `POST /_admin/api/<table>/...` answers 404, whatever letter case the URL uses: `api(at:"auth")` -> `admin_panel_accounts`.
- A create does not store a `deleted_at` it is sent: POST /api/<table>, batch, NDJSON ingest, `/api/_transaction`, `/api/_groups/create` and the admin panel drop the value and create a live row, and a single-row create names the column in `X-Stripped-Fields`. Only DELETE soft-deletes a row and only POST /api/<table>/<id>/restore brings it back; to insert a row that is already soft-deleted (an import of archived records), write it from a flow's SQL. See `api(at:"scoping")` (`how`).
- `run: delete_upload` deletes one of the app's own PUBLIC uploads when the step names the row that owns it (`record: { table, id }`); without `record:` a public reference is refused. Cached copies outlive the delete (up to a year on the hosted media CDN). `benmore docs uploads.public_deletion`.
- **A flow response does not carry a blind-index column.** When a `respond` step returns rows of a table with `blind_index:` (a `SELECT *`, `t.*` or `RETURNING *` passed through whole), the `<col>_blind` keys the app declares are left out of the response at any depth; every other column is sent, and the steps of the flow read and bind the value. To return it on purpose, select it under another name (`SELECT ssn_blind AS match_key`) or reference the single value under another key. `benmore docs encryption.flow_results`.
- A flow's `on.request.role` takes several roles: `role: "warehouse, manager"` or `role: [warehouse, manager]` admits a caller who holds any of them (and a global admin). `admin` in a list is the global admin only, never a tenant role named admin. An empty name (`role: "warehouse,"`, `role: []`) is refused when the file is written. See `api(at:"flows.role_gate")`.
- A migration file written for an older shape of the schema does not stop a new database from loading: on a database built in that load from the current schema (the copy `benmore test` runs on, a new instance, a dev database built again), a statement that names a table or column the schema does not have is skipped with a `WARNING` line and listed under `migration_skipped_drops`, and the rest of the file runs; on a database that already holds your tables such a statement fails, and a statement that names a framework table (`_benmore_*`) is never skipped. Keep type-change files in the source, and read each warning, because a misspelt name is skipped the same way. See `api(at:"schema")` (`unapplied_changes`) and `api(at:"recovery")` (`startup_migrations`).
- Deleting an app user as the operator (`benmore users <app> delete`, MCP `delete_app_user`) also deletes the private files that account uploaded, including ones attached to other people's rows, and every signed URL already issued for one stops working; the answer counts them (`private_files_removed`, `private_files_failed`). Private files the account uploaded while it was an admin are kept and counted (`private_files_kept_admin`); remove one with a flow (`run: delete_upload`). Public files and the app's rows stay, so delete or detach rows that referenced a removed file. See `api(at:"auth")` (`account_erasure`).
- A signed-in user with no tenant reads the rows of the `groups:` membership table that name them, active or not: a member whose membership is switched off through `groups.active_field` gets their own row from `GET /api/<membership table>`. The row gives no tenant, no tenant role and no right to change it. See `api(at:"scoping.missing_group")`.
- On an app with `compliance: hipaa`, a probe that acts as a user needs a stated reason: `benmore probe <app> <METHOD> <path> --as <user> --reason "why"` (probe_route: `as` with `reason`, 1-500 characters). Without one the probe is refused before any request is sent, and the reason is kept in the app's audit log with the session the probe opens. A probe without `--as`, and every other app, work as before; upgrade the CLI to get `--reason`. See `api(at:"compliance.workforce_reads")`.
- Record sharing can be turned off in app.yaml: `features.sharing: false` for the whole app, `access.<table>.share: off` for one table. While it is off, `POST /api/<table>/<id>/share` answers 403 `sharing_disabled` and grants already stored give no access (they come back when the switch is turned on). Sharing stays on unless you set one of them. See `api(at:"permissions.sharing_switch")`.
- **A restore keeps the audit history of account and credential changes.** After a database restore, `_benmore_audit_log` holds the rows of password changes and resets, role changes and grants, passkey, session and account events recorded since the restored snapshot. Each copied row keeps its time, actor and values, may have a new `id`, and has the column `restore_carried_at` set (it is NULL on every other row and appears in `GET /api/_audit` and in a `SELECT *` over the table). See `api(at:"recovery.restore_audit_rows")`.
- A scoped API token or scoped session does not open a server-rendered page that requires sign-in (an `auth`, `role` or `require` gate) or its `GET /pdf/<page>`: both answer 403 `scoped_credential_page`. A page with no gate renders for it as for a signed-out visitor. Integrations read data through the API routes their scopes name; one that must fetch a page or PDF needs an unscoped token. Browser sign-ins and unscoped tokens are not affected. See `api(at:"auth.credential_limits")`.
- Self-hosted on macOS or Windows (a disk that ignores letter case): a local upload is reached only by the exact reference its upload returned. Another letter case or Unicode normalization of the name answers 404 (400 from `GET /api/_signed_url`, a failed `run: delete_upload`), as on Linux and on hosted storage. Use one spelling per upload folder. `benmore docs uploads.file_identity`.
- **Emptying Deactivated At in the admin panel reactivates the account, and `benmore users <app> deactivate|reactivate <email>` do it from the CLI.** Saving a `_benmore_users` row in `/_admin` with the field empty stores NULL: the account signs in and its sessions and API tokens answer again. An account stored with an empty value stays refused until its row is saved again or `benmore users <app> reactivate <email>` is run. See `api(at:"auth")` -> `account_state_signin`.

## 2.7.331 (2026-11-11)

- **An admin cannot take admin away from another admin, and the admin panel does not edit role grants.** `POST /_admin/set-role` to a non-admin role, and revoking or putting an expiry on the global admin grant through `/api/_auth/users/<id>/roles`, answer 403 `admin_demotion_protected` when aimed at another admin; an admin steps down from their own account, and another admin is cut off by deactivating the account. Grants are made with the role API, not the panel's `_benmore_user_roles` table. `benmore docs auth.admin_panel_accounts`.

## 2.7.330 (2026-11-11)

- **The admin panel does not write an account's sign-in factor, and changing a sign-in address there signs the account out.** `POST /_admin/api/_benmore_users/create` and `/update/<id>` drop `totp_secret`, `backup_codes`, `mfa_last_totp`, `mfa_last_totp_at` and `email_grandfathered` (named in `X-Stripped-Fields`), and the user forms have no input for them. Changing another admin's `email` (or the `auth.identifier` column) answers 403 `admin_identifier_protected`; changing any other account's, or your own, saves it and ends that account's sessions, API tokens and connector grants and cancels its unused reset links. `benmore docs auth.admin_panel_accounts`.
- Flow, hook and page SQL cannot create, drop or alter framework objects (`_benmore_*` tables, indexes, triggers and views, or an index or trigger on such a table) or set `PRAGMA writable_schema`: the step fails with `app SQL may not ...`. Under `compliance: hipaa` it also cannot UPDATE or DELETE audit rows. Reading and writing rows of framework tables, and DDL on your own tables, are allowed. See `api(at:"schema.framework_tables")` and `api(at:"audit.append_only")`.
- In an app with `groups:`, an approval request on a tenant's record is assigned only to an approver in that tenant: naming an account of another tenant (or of none) answers 200 `pending`, but that account is not notified and neither lists nor decides the request, and an approver who leaves the tenant stops listing and deciding it. See `api(at:"scheduling")` (`approver_tenant`).
- An approved connector command runs the SQL it declares for every caller who holds the command's permission: the table's `access:` rule and row scope are not applied to that SQL, and in an app with no `roles:` block every account holds every `<table>:write` scope. Write the owner, tenant and role predicate into the prepare and apply SQL of each command, bound from the actor (`${{ user.id }}`, `${{ user.group_id }}`, `${{ user.role }}`). See `api(at:"connector")` (`connector_hooks_effects`).
- `benmore deploy` and the save hook leave hidden directories outside `static/` (such as `.cache/` or `.notes/`; not `.well-known` or `.github`) in the workspace and do not upload them, and `benmore sync-status` lists them as `kept_local` and the ones an app already holds as `server_kept`: keep source the app needs in a plain directory or send it with `benmore push <file>`, and read `api(at:"sync-status")` → `excludes`.
- Some refusals answer the documented status; no successful request is affected. `/api/_transaction` answers 404 for an update or delete of a row that is missing or outside the caller's scope. A create or update naming a parent row that does not exist answers 422 naming the column when the parent table is readable by everyone, and for admins. Admin-only endpoints such as `/api/_audit` and `/api/_jobs` answer 401 when the request carries no valid credential. `/sse/events` and `/ws` answer 403 `mfa_enrollment_required` / `password_change_required` to a held account, and MFA setup answers an API token 403. Check client code that branches on those statuses. `POST /settings/password` accepts a JSON body, and `GET /api/_audit` is recorded in the read audit. See `api(at:"batch")` (`cross_table_transaction`), `api(at:"scoping")` (`foreign_keys`), `api(at:"auth")` (`credential_limits`) and `api(at:"mfa")` (`existing_credentials`).
- `run: extract_text` page text reads as lines: the words of a line are separated by a space, lines by a newline and paragraphs by a blank line, so `LIKE` phrase searches over stored text match. Text stored by an earlier version has one word per line until you extract the file again; code that splits `text` on newlines to get words should split on whitespace. Read `api(at:"pdf")` → `extract_text`.
- A `transaction: true` flow whose respond step cannot produce its answer (a `${{ }}` reference with no value: 500 `template_unresolved`) rolls the transaction back: no row, queued job or notification of that request is kept, so it can be sent again; a flow without `transaction: true` is not affected. See `api(at:"flows")` (`transactional_responses`).
- A flow gated `on.request.role: admin` answers 403 to a caller who holds `admin` only as a tenant role (a `groups.role_field` value, `groups.bootstrap.founding_role: admin`, or a grant scoped to one group): only a global admin passes it, as a request, an async job, a scheduled run or a connector tool. Flows gated on any other role name are unchanged. If a tenant's own admins should call the flow, check the caller's membership row in its first step, or gate it on a tenant role with another name. See `api(at:"rbac")` (`gotchas`).
- A write of a flow file, `benmore check` and the app log warn about an `on.request.role` name the app declares nowhere when `roles:` is declared, and about `role: admin` where tenant members hold a role named admin; the warnings change nothing about who passes a gate. See `api(at:"flows")` (`role_gate`); `transaction` is the key for `on.request.transaction`.
- A migration file cannot set `PRAGMA writable_schema`, create a trigger whose name starts with `_benmore_`, drop a `_benmore_*` trigger from a `_benmore_*` table, or create a TEMP table or view with a `_benmore_` name; under `compliance: hipaa` it cannot change the audit tables or their rows. The file fails with `a migration may not ...`. Columns, indexes and your own triggers on framework tables are allowed. See `api(at:"schema.framework_tables")`.
- PDFs from `GET /pdf/<page>` hold only the page: the cookie-consent banner, the feedback widget and Chrome's print header and footer (date, title, page count, address) are not printed on it, and connector PDF artifacts carry no such header or footer either. To number the pages, use a CSS page margin box in the page's own `<style>`, e.g. `@page { margin: 20mm; @bottom-right { content: counter(page) " / " counter(pages); } }`: read `api(at:"pdf")` → `gotchas`.
- **The admin panel shows the audit and credential tables read-only.** `POST /_admin/api/<table>/create`, `/update/<id>` and `/delete/<id>` answer 403 `admin_table_read_only` for `_benmore_audit_log`, `_benmore_read_audit`, `_benmore_sessions`, `_benmore_api_tokens` and the other credential tables, and their pages have no Create, Edit or Delete control. Read-audit events of a support session carry `impersonator_user_id` / `impersonator_email`, and `GET /api/_audit/reads` returns them. `benmore docs audit.impersonation`, `audit.read_history`, `auth.credential_limits`.
- A `/ws` `subscribe` delivers exactly the tables it named. A name the app has no table for is answered with `{type:'error', tables:[...], body}` and subscribes nothing; a subscribe whose names are all unknown leaves no table's events on (the generic `{type:'change', action:'refresh'}` still arrives), so check the table names your client sends. `_benmore_notifications` and `_benmore_presence` are names a connection can subscribe to: a connection that sent a table subscribe gets the recipient's notification event when it names `_benmore_notifications`. A presence `leave` from a caller who is not a member of the slug's `ws_rooms` room answers without `members`. See `api(at:"websocket")` (`protocols`), `api(at:"notifications")` and `api(at:"presence")` (`endpoint`).
- A `run: respond` with a status and no body (`with: { status: 204 }`, a refusal written as `with: { status: 403 }`) answers that status with an empty body and ends the run. Check any respond step you wrote without a body: the run stops there. See `api(at:"flows")` (`step_types`, `response_reachability`).
- A version revert (`POST /api/<table>/<id>/revert/<version>`) writes only the columns whose value it changes, and its `before_update` hooks get only those in `_submitted` and in their SQL placeholders. A hook that refuses a client-set column refuses a revert only when the revert would change that column; a hook that expects a column in every update does not find it on a revert that leaves the column as it is. See `api(at:"versioning")` (`revert_security`).
- An approval request that names an app table in another letter case (`Docs` for `docs`) is an approval on that table: the requester must be able to read the record, the approver of a tenant's record must be in the tenant, and `table_name` is stored with the table's own spelling. See `api(at:"scheduling")` (`approvals`).
- `bm.query.tableKey(table, opts)` returns the key `bm.query.table(table, opts)` caches under, so `bm.query.subscribe(bm.query.tableKey(t, opts), render)` renders the read and its live refetches; code that matched its own cache entries by the old `['table', name, spec]` shape should use the returned key instead. Read `api(at:"sdk.query_live")` and `api(at:"sdk.query_live_snippet")`.
- `GET /api/_signed_url` (and `bm.signedUrl`, which calls it) reads `expires_in` as whole seconds or a duration (`30s`, `90m`, `2h`), and answers 400 with `code: "invalid_expires_in"` for a value it cannot read or one under a second (`abc`, `0`, `-5`, `1.5`). `bm.signedUrl(path, { ttlSeconds: 0 })`, a negative or a fractional `ttlSeconds` throws. Leave the value out for the default, or send whole seconds from 1 to 21600. See `api(at:"signed-urls")` (`lifetime`).
- On a table with the `groups:` key whose rule is `group`, `owner_or_role:`, `role:`/`perm:` or not declared, a signed-in user with no tenant (removed from it, or never in one) does not reach a row that carries a tenant because its `user_id` is theirs: list, read, `?include=`, `/api/_query`, `/api/_my-data`, versions, locks, signed URLs, sharing, update and delete answer as for a row that is not theirs, until they are a member of that tenant again. Not affected: an action declared `self` (declare it for rows that stay with their owner whatever tenant they name), rows shared with them, their own rows with an empty tenant key, and their own row of the groups membership table. See `api(at:"scoping")` (`missing_group`).
- **`benmore test` checks what a test wrote, so some tests change result.** `{{name}}` is read inside `expect`: a `not_contains: "{{name}}"` compares the saved value, and an `expect` that names a variable nothing saved fails its step. A cookie-authenticated step with no body (`api: "DELETE /api/notes/1"`) sends the CSRF token in a header and gets the app's own answer. `users:` accounts are created before `setup:` runs, and a step acts as one with `set_auth: "bob_token"`. `benmore docs verification.test_variables`, `verification.test_json_csrf`.
- A workflow transition's `when:` sees who makes the transition: `user_id`, `user_email`, `user_role`, `user_roles` and `user_group_id` are the caller's (the row's owner is `old_user_id`), and `old_<column>` holds the stored value, so `when: "old_user_id != user_id"` keeps a requester from deciding their own request. A before_update hook fired by a transition also sees `old_<column>` (`old_status` is the state it leaves). `GET /api/<table>/<id>/transitions` and the `<transitions>` tag do not list a move whose `when:` is not met for the caller, nor any move of a command-owned state column, and list targets in alphabetical order. Check each transition `when:` that names one of those keys or `old_`. See `api(at:"hooks")` (`when_conditions`) and `api(at:"workflows")` (`transition_writes`).
- A refused file answers 415 (type or extension) or 413 (size) on a multipart `POST /api/<table>` and on `POST /api/_files` as on `POST /api/_upload`, and with `features.uploads: false` the two upload routes answer a JSON 404 with `error: uploads_disabled`. A multipart create stores a file part only when its field is a column it writes; any other file field is named in `X-Ignored-Fields` or `X-Stripped-Fields`. Read `benmore docs uploads.multipart_bodies`.

## 2.7.327 (2026-11-10)

- `benmore docs` reads the reference offline in every edition, the framework edition included: `benmore docs <topic>` prints a topic (a large one as an index of its keys), `benmore docs <topic>.<key>` one key, `benmore docs index` every topic and `benmore docs --search "<words>"` the keys that answer a question, with the answers `api(at:"<topic>")` gives; `benmore docs auth` prints that topic, while `connector` and `harness` print their guides (`--reference` reads the topic). See `benmore docs --help`.
- `benmore test` fails a test it cannot read in full: a key the runner does not read (`expects:` for `expect:`), no steps, a step with no action or more than one, or an `expect` key the step's action does not check (`contains` on a `sql` step). See `api(at:"verification")` (`test_keys`).
- On the hosted platform, each account has a media storage allowance from the owner's plan, summed over all its apps: an upload that would exceed it answers 507 `storage cap reached` with code `media_storage_limit`, while stored files keep serving and can be deleted. See `api(at:"uploads")` (`storage_allowance`).
- On the hosted platform, the first `benmore promote` of an app needs a free live-app slot on the app owner's plan and is otherwise refused with `upgrade_required` and the way out, while an app that is already published can always be promoted; collaborators take seats on the owner's plan. See `api(at:"environments")` and `api(at:"collaborators")`.
- On the hosted platform, `benmore remove-production <app>` (owner only) takes an app out of production and frees its live-app slot; nothing is deleted, and `benmore promote <app>` publishes it again on the kept data. See `api(at:"environments")` (`remove_production`).
- A refusal names where its rule is documented: a refused write and a `benmore check` finding end with a `docs: api(at:"<topic>.<key>")` line, and JSON answers (check findings, the common auto-CRUD, flow and sign-in errors, a failed connector tool call's `_meta`) carry a `docs` field with that address, so a client that compares a whole error body must allow that field. See `api(at:"errors.docs_field")`.
- A scheduled `kind: flow` task interrupted by a crash is re-run only when its flow declares `idempotent: true`; otherwise it ends as `failed`. See `api(at:"scheduling")`.
- A YAML test can run one sweep of due scheduled tasks with `flush: scheduled`. See `api(at:"scheduling")`.
- `run: email`, `run: sms` or `run: webhook` inside a `transaction: true` flow sends even when a later step rolls the transaction back: push and `benmore check` warn about each such step, so queue the send with `run: enqueue`. See `api(at:"flows")`.
- `auth.require_mfa_for_roles` accepts `*` to require a TOTP factor for every account. See `api(at:"mfa")`.
- `auth.idle_timeout` (for example `15m`, at least `2m`) ends a session after that long without a request; background polling and heartbeats do not count as activity, and `bmr_` API tokens are unaffected. See `api(at:"auth")`.
- app.yaml `compliance: hipaa` opts an app into stricter defaults (private uploads, MFA for every account, a 15-minute idle timeout, append-only audit tables, no GitHub sync, no production data in dev); once deployed the key cannot be removed. See `api(at:"compliance")`.
- Push and `benmore check` refuse a workflows.yaml `field:` that is not a column of the table; a `table:` or `field:` whose letter case differs from the schema is read as the schema spells it. See `api(at:"workflows")`.
- A create, a bulk import, the founding membership of `/api/_groups/create` and a member-of auto-join always start a workflow row in `initial`, whatever state value was sent; push and `benmore check` refuse a state column `@default` that differs from `initial:`. See `api(at:"workflows")` and `api(at:"import")`.
- Push and `benmore check` refuse a workflow with `timeout:` on an encrypted state column. See `api(at:"workflows")`.
- A workflow timeout fires the table's on_update hooks, webhook subscriptions and on_update flows, like any other transition. See `api(at:"workflows")`.
- Flows can read the text of an app-private PDF page by page with `run: extract_text` (`with: { source_path, record: {table, id}, ocr? }`); it runs only in async, enqueued or scheduled flows, and `record:` must name the row that owns the file. See `api(at:"pdf")`.
- Platform email and SMS daily quotas, and the cap on SMS messages to one number, are also counted across all apps of the owner's account, and the number of apps an account can create in a day is limited. See `api(at:"email")` and `api(at:"sms")`.
- A database restore does not run finished work again: queued jobs and scheduled tasks in the snapshot take the outcome they already had, or are held as `failed`/`cancelled` with the reason, and `every <interval>` cron schedules count from their last real run. See `api(at:"recovery")`.
- `?q=` matches every word whatever its length; more than 8 different 1-2 character words in one search answers 400. See `api(at:"search")`.
- `probe_route`, `benmore probe` and an `api` call follow a redirect only inside the app; one that points anywhere else is returned as its 3xx with `location`. See `api(at:"harness")`.
- The testing-mode reset (`POST /api/_testing/reset`, the admin panel's Reset & Reseed) accepts a seeds.sql of app-data INSERT/UPDATE/DELETE/REPLACE/WITH statements only, and a refused or failing seed answers 422 naming the statement, with no data changed. See `api(at:"recovery")`.
- `POST /signup` starts MFA enrollment (`{mfa_setup_required, redirect}` or a 303, and no session) when the new account's role is in `auth.require_mfa_for_roles`, as `/login` does. See `api(at:"mfa")`.
- A schema field, custom field or table can be named with an SQL reserved word (`order`, `group`, `from`, `to`, `index`, `select`). See `api(at:"schema")`.
- `DELETE /api/_scheduled/{id}` answers 200 `cancelled` only when it cancelled the task, 409 `{error, status}` for a task of yours that is running or finished, and 404 for an id that is missing or someone else's. See `api(at:"scheduling")`.
- `/api/` refusals such as the request limiter's and NDJSON ingest's 429 and `admin required` on `/api/_analytics/*` answer the JSON error envelope; ingest's 429 carries `Retry-After`. See `api(at:"errors")`.
- `benmore test` answers an account held for MFA enrollment or a password change as the server does (403 `mfa_enrollment_required` / `password_change_required`, or the redirect on a page). See `api(at:"verification")`.
- `/api/_schema` marks a column `writable` only when a create stores it, and the OpenAPI `Create<Model>`/`Update<Model>` schemas list only columns a request stores (no computed columns, workflow state column, command-owned columns or tenant key). See `api(at:"schema")` and `api(at:"machine-discovery")`.
- Promote refuses code whose migration would fail on production's data (the dry run and the preview say `would_fail`; force overrides it), and `restore_db` refuses a snapshot the current code cannot migrate unless forced. See `api(at:"environments")` and `api(at:"recovery")`.
- A support (impersonation) session ends with the admin sign-in that started it and with any revocation of that admin's credentials. See `api(at:"auth")`.
- An approval addressed by `approver_email` belongs to the account that has verified that address: an unverified account neither lists nor decides it, and the address is matched in any letter case. See `api(at:"scheduling")`.
- Auto-CRUD list filters and `/api/_query` where values on a DateTime column compare instants when the value is an ISO-8601 date or date-time; sorts on a DateTime column other than `created_at`/`updated_at` order by instant. See `api(at:"scoping")`.
- Every app answer with status 400 or above carries `Cache-Control: no-store` (added to a flow's own value), so a CDN cannot store an error. See `api(at:"flows")`.
- `on.request.contract` describes a flow's request body, query, required headers and responses in the developer OpenAPI (it adds no runtime validation); with `docs: false`, only an admin on an unscoped credential can read `/api/_openapi`. See `api(at:"flows")` and `api(at:"machine-discovery")`.
- A query or form value that differs from a `:param` path value of the same name answers 400 before any flow step; a JSON body value of that name is ignored (the path wins). See `api(at:"flows")`.
- Read audit also records flow `run: sql` reads, `/_admin` pages and background reads (`system:<kind>`), with the client IP. See `api(at:"audit")`.
- A workflows.yaml write (or a promote, checked against production's rows) that removes a state rows still hold is refused; `benmore check` names rows left in an undeclared state. See `api(at:"workflows")`.
- `benmore help` shows the common workflows and `benmore help all` every command; commands that change something print a `target:` line on stderr naming the app and environment, repeated selector flags with different values exit 2, and `benmore verify` marks skipped checks `not_run` and lists `next_steps`. See `api(at:"cli-contracts")` and `api(at:"verification")`.
- App errors from the browser and the server are grouped and scrubbed in the app, shown by `benmore errors`, the `get_errors` MCP tool and the dashboard, and can be forwarded to Sentry or Slack; cron jobs can report check-ins (`monitor:` in cron.yaml). See `api(at:"errors")` and `api(at:"cron")`.
- Nobody approves their own request: `POST /api/_approvals` naming yourself as `approver_email`, and `/decide` on a request you made, answer 403, for admins too. See `api(at:"scheduling")`.
- `POST /api/_approvals/{id}/decide` answers 409 `{error, status}` for the opposite decision on an approval already decided, and 404 (admin) or 403 for an unknown id; repeating the same decision stays 200. See `api(at:"scheduling")`.
- `auth.session_duration` takes a positive Go duration (`12h`) or whole days (`7d`); push and `benmore check` refuse any other value (`1w`, `12`, `0`), and a deployed app that has one keeps loading, with a warning. See `api(at:"auth")`.
- Push refuses a table named like a framework route (`_upload`, `_jobs`, `_notifications`, ...) and suggests an `@@map` name. See `api(at:"schema")`.
- An admin's scoped API token or scoped session cannot read the feedback inbox or the detailed `/health` report, stop another user's stream, release another user's lock or decide someone else's approval; those need an admin sign-in or an unscoped token. See `api(at:"auth")`.

## 2.7.326 (2026-11-05)

- Acquiring a record lock answers `expires_at` in RFC 3339 form (`2026-11-05T04:04:21Z`), like the lock status and the 409 answer. See `api(at:"locks")`.
- Batch create and NDJSON ingest write one `insert` audit entry per created row with its id. See `api(at:"audit")`.
- Auto-CRUD list filters on a Boolean column accept `true`/`false` or `1`/`0` and answer 400 for any other value. See `api(at:"scoping")`.
- Auto-CRUD reads name an `include` entry or a sort they did not apply in the `X-Ignored-Params` response header, and `?include=` also accepts the Prisma relation field name. See `api(at:"scoping")`.
- After a key rotation, equality filters on a blind-indexed column find rows written before the rotation; an app whose key was rotated on an earlier runtime needs one `blind-backfill --confirm` per blind-indexed column. See `api(at:"encryption")`.
- With `auth.require_verified`, signup, login and the token exchange give an unverified account no session and answer 403 `email_verification_required`; a deactivated account's sign-in answers exactly like a wrong password. See `api(at:"auth")`.
- On a page with `layout:`, `{{...}}` text that arrives in a URL parameter or a stored row is shown as text and is not expanded. See `api(at:"ssr")`.
- `refresh-dev` with data revokes every session, token, passkey and connector grant in the copy dev receives, so users sign in to dev again. See `api(at:"environments")`.
- When `roles:` does not declare `admin`, a global admin holds every scope; declare `admin` under `roles:` to narrow it. See `api(at:"rbac")`.
- Declare `on.request.permissions:` on every flow that an integration calls with a scoped token: a scoped call to a flow that declares none is refused where the rule is enforced, and elsewhere it runs and the app log names the flow. `GET /api/_auth/users` requires `_benmore_users:read` on a scoped credential. See `api(at:"flows")` and `api(at:"auth")`.
- Push and `benmore check` refuse a computed field or an aggregate that reads an encrypted column (a null test and `COUNT(col)` stay allowed); an app that already has one keeps loading. See `api(at:"encryption")`.
- A refused `run: purge_current_user` answers 400 `confirmation_required` or 403 `credential_not_allowed`. See `api(at:"auth")`.
- `bm.room()` reconnects and joins again after the server closes its socket, queues up to 16 sends while disconnected and throws when a send cannot be queued; a refused join stops it and reaches `on`/`onAny` as `bm:error`. See `api(at:"websocket")`.
- `auth.require_mfa_for_roles` holds every existing session and API token of an account with a listed role and no TOTP factor: until it enrolls, APIs answer 403 `mfa_enrollment_required` and pages redirect to the setup page. See `api(at:"mfa")`.
- A root server-rendered page named `event-:id.html` serves `/event/:id` and binds `:id`; push and `benmore check` refuse a malformed `:` filename or a route that another page or flow already answers. See `api(at:"ssr")`.
- The last-admin guard counts only permanent, usable admins (not deactivated, not on a temporary password, not on an expiring grant) and also covers deactivating or deleting that account; make another account a permanent admin first. See `api(at:"rbac")`.
- `RecordForm` and `WizardForm` send only the fields that changed, save a DateTime as the local time entered and send Booleans as true/false; `/api/_schema` reports a column's `default` as the plain value and leaves out `now()`/`uuid()` defaults. See `api(at:"schema")`.
- A change to a table with no tenant key (or a `groups.shared` catalog) is announced to its readers in every tenant, and a WebSocket that never sends `subscribe` receives change events for every table it may read. See `api(at:"realtime")` and `api(at:"websocket")`.
- Profile values under `user.<column>` and the caller's email count as request input: push and `benmore check` refuse them in `run: sql_dynamic` text and in the scheme or host of a credentialed `run: api` call, so bind them with `:name` in `run: sql`. See `api(at:"flows")` and `api(at:"sql-dynamic")`.
- `for_each` iterates JSON text of an array and fails the step when a non-empty source is not a list; push and `benmore check` refuse a `steps.<id>` reference that names no step in the flow. See `api(at:"flows")`.
- `auth.api_tokens: false` also stops existing `bmr_` tokens and token-exchange sessions while it is off (401); they work again when it is switched back on. See `api(at:"auth")`.
- A role grant that carries `group_id` answers 400 in an app without `groups:`. See `api(at:"rbac")`.
- `pwa:` also applies to `static/*.html` pages (manifest link, theme color, service-worker registration), and `offline: true` answers a failed navigation with the offline page, never a stored page. See `api(at:"mobile")`.
- `benmore env <app> list` names the scope of each value and `--env shared` lists only shared values; `env unset KEY --env <scope>` exits 5 when the key has no value in that scope. See `api(at:"environments")`.
- Only a dev instance admits the anonymous `/sse/events` reload stream; a testing-mode production instance answers 401. See `api(at:"sse")`.
- Flows can notify a user with `run: notify` (`with: { user_id, title, body?, link?, type? }`), from any trigger including cron. See `api(at:"flows")` and `api(at:"notifications")`.
- A JSON `POST /login` for an account that must pass or set up MFA answers `{mfa_required | mfa_setup_required, redirect}`, and `bm.auth.signIn` goes there; a sign-in page that calls /login with its own fetch must do the same (`if (data.redirect) location.href = data.redirect`), or an account with two-step sign-in cannot finish; scaffolds ship the step pages under `static/` (`verify-mfa.html`, `mfa-setup.html`, `verify-otp.html`, `forgot-password.html`, `reset-password.html`), which an app scaffolded on an earlier version copies from a new scaffold. See `api(at:"auth")` and `api(at:"mfa")`.
- A `<query>` template key that names no page value stops the page with a 500 and a request id (URL values are `{{param_<name>}}`); POST forms need no hand-written `_csrf` field. See `api(at:"ssr")`.
- `/.well-known/security.txt` answers 404 unless `seo.security_contact` is set or the app ships its own file, and `bm.d.ts` types nullable columns as `T | null`. See `api(at:"frontend")`.
- Push, `benmore delete-file` and `benmore check` build the TSX bundles a change affects and refuse an import outside `static/`, an import that does not resolve, a missing export, a bare package import, deleting a module another script imports, and an `<include>` whose target is missing. See `api(at:"frontend")`.
- In a `transaction: true` flow, the `on_error` handler does not see the outputs of writes the rollback undid. See `api(at:"flows")`.
- An update that sends back the `****` mask of an encrypted field keeps the stored value and names the field in `X-Ignored-Fields`. See `api(at:"encryption")`.
- A computed column that encrypted.yaml also lists is stored encrypted when its row is written; run `UPDATE <table> SET <column> = <column>` once to encrypt the rows written on an earlier version. See `api(at:"encryption")`.
- `GET /api/_aggregates` and `{{aggregate.<name>}}` serve only the aggregates app.yaml declares, and a failing aggregate keeps its last value and is listed with `stale: true`, `stale_since` and `error`. See `api(at:"GET /api/_aggregates")`.
- A version revert keeps hidden credential columns (`*_token`, `*_secret`, `api_key`, ...) at their current value and lists them in `kept` with reason `hidden`. See `api(at:"versioning")`.

## 2.7.325 (2026-11-04)

- A masked encrypted field reads `****` for every non-NULL value, numbers and Booleans included. See `api(at:"encryption")`.
- gotmpl page `queries:` bind `:param_<name>` and the route's parameters as SQL NULL when absent or empty, so `(:param_status IS NULL OR status = :param_status)` is an optional filter; a page render error shows its text only to a signed-in admin and the request id to everyone else. See `api(at:"frontend")` and `api(at:"errors")`.
- `benmore push` and `benmore deploy` exit non-zero and print each error when the files are saved but the app's source check reports errors, such as two flows on one route. See `api(at:"recovery")`.
- `benmore test` runs on a disposable copy of the app's source, so it works in a workspace linked by deploy or pull and never touches the workspace's `data.db`. See `api(at:"verification")`.
- A workflow transition's `role:` takes an any-of list (`role: "owner, manager"` or `role: [owner, manager]`); push and `benmore check` refuse a `role:` that names no role. See `api(at:"workflows")`.
- Reverting to a version older than a column keeps that column's current value, and the answer lists every column left as it was in `kept: [{column, reason}]`. See `api(at:"versioning")`.
- `DownloadMyData` downloads the signed-in user's own data from `GET /api/_my-data` (profile, every row they own, the latest 1,000 audit events). See `api(at:"compliance")`.
- `/api/_query` accepts `contains`, `starts_with` and `ends_with` (literal text) beside `like`. See `api(at:"query")`.
- An MCP command dependency must return exactly one `id` column: review, `benmore mcp check`, push and `benmore check` refuse any other shape, and a constraint failure in an approved write answers `constraint_failed` with `retryable: false`. See `api(at:"connector")`.
- When the server defers a reload (5 reloads in a minute, or a slow last reload), `benmore push` and `benmore deploy` say the change is saved but not live yet and wait up to 3 minutes for it; `write_file` and `edit_file` answer `reload: {scheduled_at, reason, deferred, message}`. See `api(at:"recovery")`.
- Insert events (webhook subscriptions, a hook's default `webhook:` body, event flows) carry the row as stored, with typed values and defaulted columns, and outbound payloads leave out `user_admin_bypass` and `user_act_as_group_id`. See `api(at:"webhooks")` and `api(at:"hooks")`.
- Batch create honours `X-Idempotency-Key`. See `api(at:"idempotency")`.
- `run: serve_file` and `run: delete_upload` take `with: { record: { table, id } }` naming the row that owns a private upload. With it the step refuses a file that the row's owner or tenant did not upload; without it the step runs and the app log names a private file the caller did not upload. Add it to every step that serves or deletes user uploads. See `api(at:"uploads")`.
- `verify: benmore` (with `secret:`) accepts deliveries from another Benmore app's webhook subscription; push and `benmore check` refuse `secret:` without `verify:` and a string `verify:` without `secret:`. See `api(at:"verify")`.
- A `run: webhook` with no `body:` does not post values derived from env (name a secret in `body:` or `payload:` to send it), and a failed job's stored error is redacted like a synchronous flow failure. See `api(at:"flows")` and `api(at:"async-flows")`.
- Push refuses, and `benmore check` reports as an error, config that names a column, table or field the schema does not have (encrypted.yaml, versioning, computed.yaml, `@@fulltext`) and a schema.prisma that removes a model or field another file still names; remove the reference first, or `benmore deploy` both together. See `api(at:"schema")`.
- `GET /api/_webhooks` rows carry `status`; a subscription whose secret the app's encryption key cannot read has `secret_unreadable` and has to be deleted and created again. See `api(at:"webhooks")`.
- `POST /api/_groups/create` fires on_insert hooks, event flows, webhook subscriptions and realtime for the founding membership row, like a CRUD insert; a member-of write refusal is the JSON 404 `{"error":"Not found"}`. See `api(at:"scoping")`.
- In `run: proxy`, a path value that is not written literally must be one plain segment (a `/`, `\` or dot segment fails the step); set `path_slashes: true` for a stored file key such as `users/42/a.png`. See `api(at:"flows")`.
- `bm.flows` and `bm.api` resolve a 2xx answer that is not JSON as data (a Blob for an image, audio, PDF or ZIP, the text for `text/*`). See `api(at:"sdk")`.
- In an app scaffolded earlier, add `method="POST"` to the forms in `static/login.html` and `static/signup.html`: a push otherwise rewrites them, or refuses them when the app has a reviewed `mcp.yaml`. See `api(at:"connector")`.
- Uploads are stored per instance: a dev instance keeps its uploads apart from production's, serves production files copied by `refresh-dev`, and refuses to delete them with `run: delete_upload`. See `api(at:"uploads")`.
- `/pdf/<page>` answers 501 `PDF generation unavailable` with a reason header when the renderer cannot run; only root-level server-rendered pages are printable. See `api(at:"pdf")`.
- A failed flow job (`mode: async`, `run: enqueue`) runs once and its `on_error` once; `on.request.max_attempts: N` (at most 5) opts into re-running the whole flow after a transient failure. See `api(at:"async-flows")`.

## 2.7.324 (2026-11-04)

- Flows can stream an outside service's answer (audio, a generated PDF or CSV, an image) to the caller with `run: proxy`; the scheme and host are literal or from env, only allow-listed media types are served and the body is capped (10 MiB by default). See `api(at:"flows")`.

## 2.7.323 (2026-11-04)

- A flow with `verify:` binds nothing from the URL query string (path parameters bind); send everything the flow reads in the signed body. See `api(at:"verify")`.
- When the platform cannot complete a request it says whether the request ran: `X-Benmore-Outcome: not_delivered` (503, safe to retry) or `unknown` (500, check before resending); ingest, uploads and import chunks have 5 minutes for their body, synchronous flows 30 s. See `api(at:"flows")` and `api(at:"ingest")`.
- `run: parse` with a `source` other than `body` or `headers` is refused at push and by `benmore check`. See `api(at:"parse")`.
- `/api/<table>/<id>/versions` reports `_changed_by` (the caller's user id) for versions recorded by API updates, deletes, reverts and workflow transitions. See `api(at:"versioning")`.
- `ExportButton` exports every readable row (up to `maxRows`, default 50,000), and a list request above the 500-row page cap gets the header `X-Limit-Capped: 500`. See `api(at:"components")` and `api(at:"pagination")`.
- `verify: <header name>` checks only that header (a bearer secret, `X-Webhook-Secret` or `X-Signature` sent in its place is not accepted), and push refuses a `verify:` that is neither a provider nor a header name. See `api(at:"webhooks")`.
- `${{ params.<name> }}` reads only the request field: when a step id, `set` key or loop variable has the same name and the request omits the field, the value is missing (use `| default:`). See `api(at:"flows")`.
- A validators.yaml rule passes when a column it compares is NULL, like an SQL CHECK: `end_date >= start_date` accepts a row that has only one of the dates. See `api(at:"schema")`.
- A string the caller sent stays a string in a `respond:` JSON body, a `run: api` body, a webhook body and a broadcast payload; JSON text of an object or array is not decoded into structure there. See `api(at:"flows")`.
- A webhook subscription's `data` keeps the row's own `user_id`/`user_email` columns; the acting user is in the envelope as `triggered_by` and `triggered_by_user_id`. See `api(at:"webhooks")`.
- `POST /api/_query` answers 400 for an aggregate key it does not read (accepted: `fn`, `col`, `as`). See `api(at:"query")`.
- A synchronous flow has a time limit, 30 s by default and `on.request.timeout:` per flow (at most 95 s hosted): past it a `transaction: true` flow rolls back and answers 503 `outcome: rolled_back`, any other flow stops and answers 500 `outcome: stopped`; declare `timeout:` or use `mode: async` for longer work. See `api(at:"flows")`.
- Audit `old_values` on an insert and `new_values` on a delete are NULL (rows written on an earlier version hold `''`). See `api(at:"audit")`.
- A push of `schema.prisma` or `migrations/*.sql` whose migration would fail on the instance's data is refused with SQLite's error and the statement. See `api(at:"recovery")`.
- Page queries (mustache `<query>` tags and gotmpl `queries:`) mask encrypted fields for the viewer and drop hidden columns, like `/api/_query`; a failed query answers 500 with the request id. See `api(at:"frontend")` and `api(at:"encryption")`.
- On a groups membership table keyed by `user_id`, a create that names another user answers 422; add members with an invitation or a flow. See `api(at:"scoping")`.
- `run: parse` with `source: headers` is refused in async, scheduled and data-event flows; parse in the request flow and pass the value on with `run: enqueue`. See `api(at:"parse")`.
- `benmore push` waits for the reload after every file that changes what the app loads, and fails when the app stops answering afterwards. See `api(at:"recovery")`.
- Push refuses a `verify:` with `skew_seconds` above 86400, and the `hmac_sha256_body` and `hmac_timestamp_dot_body` recipes require a declared `prefix:`. See `api(at:"verify")`.
- The default CSP `connect-src` allows WebSockets only to the app's own origin and to hosts in `csp.connect_src`; declare any other WebSocket host with `csp: {connect_src: "wss://<host>"}`. See `api(at:"csp")`.
- A hosted instance stopped after repeated start failures answers 503 `App unavailable`. See `api(at:"recovery")`.
- A membership table scoped by itself (`room_members: member-of:room_members(room_id, member_id)`) shows and edits only the rows of rooms the caller belongs to. See `api(at:"access")`.
- On a tenant-keyed table, `member-of:` membership counts only inside the caller's tenant; a caller with no tenant reaches nothing through membership rows. See `api(at:"access")`.
- A pushed or written `migrations/*.sql` that drops a table or column still holding data on the target instance (directly, or by a rename or rebuild that loses rows or values) is refused unless `--allow-table-drop` / `allow_table_drop` is given. See `api(at:"schema")`.
- `benmore describe <app> table <t>` and `api(at:"table:<t>")` report each operation's effective access mode and which rows a signed-in non-admin reaches. See `api(at:"access")`.
- `POST /api/_query` clamps a `limit` above 1000 to 1000 rows. See `api(at:"query")`.
- `sign: { recipe: bearer_token, prefix: "" }` sends the raw token (for example with `header: x-api-key`) instead of `Bearer <token>`. See `api(at:"sign")`.
- `GET /api/<table>/<id>?fields=a,b` returns only those columns. See `api(at:"scoping")`.
- Version history records one version per update or delete and none per insert; a computed-field recalculation and the `@updatedAt` rewrite after a raw UPDATE add no versions of their own. See `api(at:"versioning")`.
- `benmore push` and `benmore deploy` print the reload error and exit non-zero when the app rejects the pushed source at reload (it keeps serving its previous configuration). See `api(at:"recovery")`.
- A queued hook (every on_insert hook) renders the row's integers as integers: `{{id}}` gives `4`, not `4.0`. See `api(at:"hooks")`.
- In a `respond:` JSON body (and an api `json:` or webhook `payload:`), a whole-value `${{ ... | length }}`, `| count` or `| cents` is a JSON number, not a string such as `"20"`. See `api(at:"flows")`.
- An `on_error` handler's `${{ error }}` is the redacted one-line error text (env and env-derived values read `[redacted]`). See `api(at:"flows")`.
- `GET /health?deep=1` answers 503 with a `reason` (`database_timeout`, `database_error`, `memory_pressure`) when users would see a stall; point uptime monitors at it (plain `/health` is unchanged). See `api(at:"recovery")`.
- `benmore test` fails on a file `benmore push` would refuse, and sends `X-CSRF-Token` on cookie-authenticated JSON steps so a signed-in JSON request can be tested without Bearer. See `api(at:"verification")`.

## 2.7.322 (2026-11-04)

- A hosted reload that takes 1 s or more delays the next reload of that instance by three times its duration (at most 2 minutes). See `api(at:"recovery")`.

## 2.7.321 (2026-10-30)

- A write transaction is rolled back after 60 s (migrations, imports and key rotation are exempt), and read-only transactions do not take the write lock. See `api(at:"recovery")`.

## 2.7.319 (2026-10-27)

- gotmpl pages can declare `sources:`: single-table queries in the `/api/_query` spec that run with the viewer's access rules and masks and bind as lists at `.sources.<name>`, with optional `tenant_scope: current` and `overflow: error`. See `api(at:"query")`.

## 2.7.316 (2026-10-26)

- Every `edge-<slug>` address answers 410 Gone, there are no `paste_*` MCP tools and no `benmore edge` command, and `auth.edge_scopes` is refused; build a shareable page inside the app. See `api(at:"frontend")`.
- Hosted dev instances send `X-Robots-Tag: noindex, nofollow` on every response and leave the Sitemap line out of the generated robots.txt; production and custom domains are unchanged. See `api(at:"environments")`.

## 2.7.315 (2026-10-26)

- Writes made through the dashboard's data views and the MCP data tools (`sql write:true`, `create_superuser`, `reset_and_seed`, ...) leave `data_*` rows in the app's audit log naming who made them. See `api(at:"query")`.

## 2.7.311 (2026-10-24)

- `benmore restart` exits 1 when the app never answers healthy, and `benmore pull <app>` run inside that app's workspace refreshes it. See `api(at:"recovery")` and `api(at:"sync-status")`.
- `bm.flows.saveNote` calls `flows/save-note.yaml`, `bm.table().list()` sends `orderBy`, `include`, `fields`, `page` and `per_page` and warns on other keys, and `bm.auth.me().group_id` is the current tenant. See `api(at:"frontend")`.
- In flow SQL a boolean `${{ }}` value binds as 1/0 and an omitted flow input takes its `default:`; in an `on_transition` hook `{{user_id}}` is the caller and the row's owner is `{{old_user_id}}`. See `api(at:"flows")` and `api(at:"workflows")`.
- `benmore import <app> <table> <file> --owner EMAIL` assigns every imported row of a `user_id` table to that user; without it, a table whose `user_id` is required is refused before upload. See `api(at:"import")`.
- `benmore restore` refuses a backup that the app's current `ENCRYPTION_KEY` cannot decrypt, before anything is stopped. See `api(at:"recovery")`.
- A PATCH names the columns it never writes (a workflow state column, `user_id`, the tenant key, timestamps) in `X-Stripped-Fields` and `stripped_fields`, with a `hint` pointing state changes at `/transition`. See `api(at:"workflows")`.
- `/api` error bodies are JSON (a failed flow's text line is in `message`), and a create, update or delete refused on a table the caller may read answers 403. See `api(at:"errors")` and `api(at:"access")`.
- A push names the schema.prisma changes the live database will not make (a type, nullability or default change, a removed field) under `schema_not_applied`, as do `benmore check` and promote's preview; promote does not require force for them. See `api(at:"schema")`.

## 2.7.310 (2026-10-24)

- The page CSP allows unpkg, jsDelivr, esm.sh or Skypack only when the app's own files name that host; a CDN URL built from data or env needs `csp: script_src`. See `api(at:"csp")`.
- `benmore restore` refuses a snapshot that the app's current code would drop data from again at start (a removed model, or a drop in an unapplied migration file); `--force` overrides. See `api(at:"recovery")`.
- Promote refuses, without force, a copied migration file that would drop a production table or column holding data, and answers `ok: false` (CLI exit 1) when production does not come back healthy. See `api(at:"environments")`.
- A schema.prisma push that removes a model whose table holds rows is refused unless `--allow-table-drop` / `allow_table_drop` is given. See `api(at:"schema")`.
- `/static` refuses a `run: compute` module and every file it imports. See `api(at:"compute")`.
- In `run: compute`, a backtracking regex that hits its 5-second match limit throws a RangeError. See `api(at:"compute")`.

## 2.7.309 (2026-10-23)

- Hosted CLI commands refuse an unknown flag with a did-you-mean hint, and treat `--help` anywhere on the line as a request for help. See `api(at:"cli-contracts")`.
- A flow on a route the framework registers (per-table `/share`, `/permissions`, `/versions`, `/transition`, `/health`, ...) is refused at push; give it a free path. See `api(at:"flows")`.
- Auto-CRUD routes whose access op is `off` are left out of OpenAPI and the docs, and `api(at:"*")` lists them under `crud_access_off`. See `api(at:"access")`.
- A flow or auto-CRUD request body over its limit (1 MiB for a flow's JSON body, otherwise `MAX_REQUEST_BODY_BYTES`, default 10 MiB) answers 413 with the limit. See `api(at:"flows")`.
- A failed flow step's 500 carries a fixed `reason`; the step's own error text is in the answer only for a signed-in app admin, and always in the app's log with the request id. See `api(at:"flows")`.
- `${{ }}` values take the `if:` expression grammar (`${{ params.id && 'yes' || 'no' }}`), and an expression that does not parse is refused at push. See `api(at:"flows")`.
- A `/static/` file is cached as immutable only at the exact `?v=` the served HTML writes for its current bytes; any other request revalidates against a content ETag. See `api(at:"frontend")`.
- `run: serve_file` signs private audio and video for 4 hours (2 minutes for other files), and `with.expires_in` accepts up to 6 hours. See `api(at:"uploads")`.

## 2.7.305 (2026-10-23)

- `on.schedule.transaction: true` runs a scheduled (cron) flow inside one transaction. See `api(at:"flows")`.
- An MCP command's SQL after-hooks can read the tool name as `{{_mcp_command_name}}`. See `api(at:"connector")`.

## 2.7.304 (2026-10-23)

- A list filter or sort that an encrypted column cannot answer (no blind index, a range or LIKE, a sort) answers 400. See `api(at:"encryption")`.
- An `if:` that reads a `steps.<id>.outputs.<name>` column the SQL step does not return is refused at push. See `api(at:"flows")`.
- `benmore deploy` fails when the app does not come back healthy, and a push refuses `versioned:` or encrypted.yaml tables the app does not have. See `api(at:"encryption")` and `api(at:"recovery")`.
- `/static` does not serve TS/JSX source files or `run: compute` modules, and a table the caller is denied answers 404 like an unknown path. See `api(at:"compute")` and `api(at:"access")`.
- Flow SQL never returns `_benmore_users` credential columns, and push refuses `run: sql_dynamic` text that reads `params.X`; bind request values with `:name` in `run: sql`. See `api(at:"flows")` and `api(at:"sql-dynamic")`.
- Push refuses `${{ }}` inside a quoted SQL string in a flow, and data-event flows bind the triggering row's columns as `:name`. See `api(at:"flows")`.
- Numbers of a million or more reach flow SQL and templates in full (`1234567`, not `1.234567e+06`). See `api(at:"flows")`.
- `run: api` with `json: ${{ steps.x.outputs }}` sends the referenced object, and any other text under `json:` is refused at push. See `api(at:"flows")`.
- Push and `benmore check` refuse a `static/` or `src/` script that does not parse, naming file, line and column. See `api(at:"compute")`.
- `benmore env set` returns after the app has restarted with the new value, and instances the key does not apply to are not restarted. See `api(at:"recovery")`.
- Framework answers about an unreachable app use 503 (the CDN replaces the body of a 502 or 504), and `benmore check` warns on a flow response with status 502 or 504. See `api(at:"flows")`.
- `static/` URLs without a version (images in TSX, CSS `url()`, icons) are revalidated, so a replaced file shows without `?v=2`. See `api(at:"frontend")`.
- `for_each` iterates lists of strings or numbers. See `api(at:"flows")`.
- Flows accept `auth: optional`: signed-in callers get `${{ user.* }}` and anonymous callers get null, on one route. See `api(at:"flows")`.
- `<meta name="bm-cookie-banner" content="off">` leaves the consent banner off one page, for example an embed. See `api(at:"analytics")`.
- Auto-CRUD names unknown body fields in the `X-Ignored-Fields` response header and list filters it did not apply in `X-Ignored-Params`. See `api(at:"scoping")`.
- With an up-to-date CLI, `benmore help <cmd>` shows that command, `benmore logs -n N` prints recent lines and `-f` streams. See `api(at:"cli-contracts")`.
- With an up-to-date CLI, a schema push copies the `migrations/*.sql` files the server generated back into the workspace. See `api(at:"schema")`.
- MCP file tools read DOCX paragraphs and tables and PPTX slides, as text only. See `api(at:"connector")`.

## 2.7.303 (2026-10-22)

- With an up-to-date CLI, `benmore users <app> delete <email> --confirm` accepts `--env dev|prod`. See `api(at:"auth")`.
- Reviewed MCP command SQL may call `json_array_length` and `json_group_array`. See `api(at:"connector")`.
- MCP file tools can bind `handler.file_column` to one reviewed file reference, constrain the caller's live group membership, expose a metadata-only `status` operation and opt into `handler.upload_tenant: current`. See `api(at:"connector")`.

## 2.7.300 (2026-10-21)

- A record share grants edit and delete separately, and listing a record's permissions requires current sharing authority. See `api(at:"permissions")`.
- Push and `benmore check` refuse `onDelete`/`onUpdate` arguments on `@relation`, which the runtime ignores; existing foreign keys keep their behavior. See `api(at:"schema")`.
- Flow mail supports CC and BCC, and opt-in `unsubscribe_one_click` (one recipient and an HTTPS URL). See `api(at:"email")` and `api(at:"flows")`.

## 2.7.298 (2026-10-16)

- Encrypted Boolean fields read as true/false (or null) in reads, projections, history and create responses. See `api(at:"encryption")`.
- `/api/_query` refuses an operation an encrypted column cannot answer. See `api(at:"query")`.
- Adding `@relation` to an existing table installs the foreign key in the database; a table whose rows reference a missing parent, or a new required reference with no default on a populated table, stops the migration until an explicit migration fixes the data. See `api(at:"schema")`.

## 2.7.297 (2026-10-16)

- A create response returns encrypted numeric fields as numbers, like a read. See `api(at:"encryption")`.
- Full-text search works on tables with UUID or text primary keys (create, edit, delete and search). See `api(at:"search")`.

## 2.7.296 (2026-10-16)

- Push and `benmore check` refuse a schema field with an unsupported or undefined type, or a scalar list. See `api(at:"schema")`.
- A flow SQL parameter whose whole value is a boolean binds as 1/0. See `api(at:"flows")`.
- Prisma `@default(uuid())` generates version-4 UUIDs on create, batch, ingest and import; raw SQL inserts into an existing table still use the column's stored default. See `api(at:"scoping")`.

## 2.7.295 (2026-10-16)

- Create-time cross-field validators see the schema default of a field the request leaves out. See `api(at:"schema")`.
- `for_each` reads arrays nested in compute results and in request objects. See `api(at:"flows")`.
- A transactional flow rolls back before its `on_error` handler runs, so the handler's own writes are kept. See `api(at:"flows")`.
- The SDK clears private query state and rebinds live subscriptions when the session or tenant changes; a custom sign-in flow finishes with `bm.auth.refreshMe()`. See `api(at:"sdk")`.

## 2.7.294 (2026-10-16)

- An update refused by a database constraint answers 400 on PATCH, batch and `/api/_transaction`. See `api(at:"errors")`.
- Workflow role guards and server-rendered role checks use the tenant role from `groups.role_field`. See `api(at:"workflows")`.
- `/batch` runs hooks for each row, streaming ingest runs before-hooks only, and bulk import runs no per-row hooks. See `api(at:"batch")`, `api(at:"ingest")` and `api(at:"import")`.

## 2.7.288 (2026-10-14)

- A reviewed MCP read tool can declare `artifact:`, and `artifact.create` exports its result as XLSX, a branded HTML report or PDF. See `api(at:"connector")`.

## 2.7.286 (2026-10-14)

- Browser journeys check every action target before acting; set `sequential_actions: true` when an earlier action renders or replaces a later control. See `api(at:"verification")`.
- `csp.frame_ancestors: "'none'"` denies all framing, and a source list that mixes `'none'` with other sources is rejected. See `api(at:"csp")`.
- MCP connector pages share one branded layout (app name, favicon, `theme:`/`brand:`) and name workspaces from `groups.label`. See `api(at:"connector")`.
- MCP command tools can declare `title`, `review_summary`, `labels` and `review_changes` in mcp.yaml; review pages show labelled before-and-after rows, and prepared calls return `approval_reason`. See `api(at:"connector")`.
- Flow SQL can call `benmore_today('America/New_York')` for the current date in an IANA time zone. See `api(at:"flows")`.
- The flow steps `inspect_private_upload` and `render_pdf_signatures` inspect an app-private PDF or PNG signature and stamp a separate private PDF. See `api(at:"flows")`.

## 2.7.282 (2026-10-13)

- `features.account_settings: false` closes account self-service while sign-in, logout, login MFA and required password replacement keep working. See `api(at:"auth")`.
- Browser journeys can declare expected same-origin 4xx denials by method, path and status; every declared denial must occur. See `api(at:"verification")`.
- `features.exports: false` turns off the framework's HTTP PDF and user-data exports. See `api(at:"pdf")`.
- `features.uploads: false` closes both HTTP upload endpoints. See `api(at:"uploads")`.
- `run: parse` with `source: headers` exposes the inbound headers by canonical name, each as an array of values. See `api(at:"parse")`.
- `bm.api` accepts custom headers and an AbortSignal. See `api(at:"sdk")`.
- `on.request.strict_json: true` caps the request at 32 KiB and rejects duplicate JSON keys, malformed or trailing JSON, non-object bodies and non-JSON media types before any step runs. See `api(at:"flows")`.
- `auth.signup: false`, `auth.password_reset: false` and `auth.api_tokens: false` close public account creation, end-user password recovery and user token issuance; all three default to on. See `api(at:"auth")`.
- `benmore users <app> create <email> --password-stdin` reads the password from standard input and refuses an existing account; `benmore users <app> list --all` includes deactivated accounts. See `api(at:"auth")`.

## 2.7.280 (2026-10-13)

- MCP commands can draw server-generated tokens (`generated:`, for example for invitation links), sign a removed member out with `run: revoke_user_sessions`, and declare their own triggers with `app_triggers:`. See `api(at:"connector")`.

## 2.7.279 (2026-10-13)

- With an up-to-date CLI, `benmore login --device` signs in without a terminal. See `api(at:"cli-auth")`.

## 2.7.277 (2026-10-13)

- An MCP command declared `approval: grant` applies in one call when the owner ran `benmore mcp enable <app> --writes --auto-approve` and the user agreed at consent; other writes return `batch_review_url` so a connection's pending changes are approved together. See `api(at:"connector")`.
- An app can list and revoke the signed-in user's connected AI clients with `GET /api/_mcp/grants` and `DELETE /api/_mcp/grants/{id}`. See `api(at:"connector")`.

## 2.7.276 (2026-10-13)

- With `table_scopes: access`, declaring capability `roles:` (for example for MCP tool permissions) does not put every auto-CRUD call behind a scope; `access:` decides table access. See `api(at:"rbac")`.
- `benmore serve <app> --mcp-local [--mcp-writes]` serves the reviewed MCP connector on the local machine with OAuth, so a connector can be tested before deploy. See `api(at:"connector")`.

## 2.7.272 (2026-10-11)

- A flow response to a signed-in caller is sent `private, no-store`; a `run: api` or `run: webhook` step with a missing input stops before sending, and a webhook step fails unless the receiver answers 2xx. See `api(at:"flows")`.

## 2.7.271 (2026-10-11)

- Flow step values are sent as written: a `run: webhook` `payload:` (or a map `body:`) is the JSON body, a respond `status:` written as `${{ }}` or a quoted number is used, `run: api` sends a map `body:` as JSON, and respond `headers:`/`content_type:` are sent through an allowlist. See `api(at:"flows")`.
- A server error from a built-in route or a flow keeps its status and shape but answers the route's generic text with a request id (`X-Request-Id`, JSON `request_id`), never the database's error text; the detail is in the request log. See `api(at:"errors")`.

## 2.7.270 (2026-10-10)

- The database engine is SQLite 3.53: a number computed in SQL and written as text or JSON (`json_object('total', price * qty)`, `CAST(.. AS TEXT)`, a `SUM()` of REAL prices) keeps up to 17 digits (`434.99999999999994`, not `435.0`), so round it in the statement with `round(.., 2)`. See `api(at:"flows")` and `api(at:"query")`.

## 2.7.269 (2026-10-10)

- A flow step key that its step type does not read is refused at push (for example `retry`, `on_error`, `if` or `id` under `with:`, or `params` on `sql_dynamic`). See `api(at:"flows")`.

## 2.7.268 (2026-10-10)

- `expect_rows` is checked on every `run: sql` and `run: sql_dynamic` step: rows returned for a SELECT or a `RETURNING` write, rows affected otherwise; an assertion that cannot be checked is refused at push. See `api(at:"flows")`.
- `${{ steps.<id>.outputs.rows_affected }}` resolves, and a condition on it compares the number of rows the step changed. See `api(at:"flows")`.

## 2.7.267 (2026-10-10)

- A hard-bounce email pause ends by itself after 24 hours, then after 72 hours, then needs a manual resume (complaint pauses stay manual); accepting an ownership transfer is refused while the app uses paid features the recipient's plan lacks. See `api(at:"email")` and `api(at:"collaborators")`.

## 2.7.266 (2026-10-10)

- Generic CRUD writes to the groups membership table need a tenant admin unless the table declares its own access rule; `POST /signup` allows 30 sign-ups per 10 minutes from one client address, and `auth.signup_rate_limit` changes that. See `api(at:"scoping")` and `api(at:"auth")`.
- In flow email a `to:` value is one recipient (use `| recipients` for a list), and HTML bodies escape values (use `| raw` to keep markup). See `api(at:"email")`.

## 2.7.265 (2026-10-09)

- `self` and `group` access answer 404 on a table with no owner or tenant column; declare `everyone` if every signed-in user should reach it. See `api(at:"access")`.

## 2.7.264 (2026-10-09)

- `/sitemap.xml` and `/robots.txt` serve the app's own `static/sitemap.xml` and `static/robots.txt` when present. See `api(at:"frontend")`.
- A hook `ws:` broadcast with no declared payload sends only `{}` or `{"table": ...}`; declare the payload fields to send. See `api(at:"hooks")` and `api(at:"realtime")`.
- A tenant role does not pass a `perm:` gate on a table without the tenant key. See `api(at:"access")`.

## 2.7.263 (2026-10-08)

- An email change is applied when the user confirms it with a button on the linked page, and it revokes the account's tokens and grants; `/api/_schema` follows the caller's RBAC scopes. See `api(at:"auth")` and `api(at:"schema")`.

## 2.7.262 (2026-10-08)

- A stale `mcp.yaml` review turns only the connector off: the app keeps reloading from its files and writes warn `mcp_connector_withheld`; review again and push `mcp.yaml`, or delete it if the app serves no connector. See `api(at:"connector")`.

## 2.7.260 (2026-10-08)

- An app can serve its own MCP connector, authored in `mcp.yaml` from app files, reviewed with `benmore mcp review` and deployed with the manifest last (`benmore docs connector`). See `api(at:"connector")`.
- `benmore mcp status|enable|disable <app> [--writes] [--export] [--publication] [--revoke] [--env dev|prod]` are the owner's switches for what an app's MCP connector exposes. See `api(at:"connector")`.
- MCP command tools only prepare a write (operation id, exact preview, 15-minute expiry, review link); a person approves it in the browser, then `_commit` applies it once and `_status` reads its state. See `api(at:"connector")`.

## 2.7.259 (2026-10-08)

- `pwa.service_worker: /static/sw.js` serves the app's own service worker at `/sw.js`. See `api(at:"mobile")`.

## 2.7.258 (2026-10-08)

- New apps start with a read-only MCP starter, which enables no connector access by itself; source review is explicit with `benmore mcp review <appdir> --reviewed`. See `api(at:"connector")`.

## 2.7.257 (2026-10-07)

- A tenant role does not pass a `role:` gate on a table without the tenant key; list shared catalogs under `groups.shared`. `GOMEMLIMIT` and `GOGC` are reserved env keys. See `api(at:"access")`.

## 2.7.256 (2026-10-07)

- `bm.auth.passkey.register(name, { password })` needs a proof such as the current password; a tenant role named `admin` is not a global admin, and a `perm:` mode needs `roles:` in app.yaml. See `api(at:"auth")` and `api(at:"rbac")`.
- Batch and ingest run the single-row gates; a foreign key must name a parent the caller can read (422 otherwise); a has-many `?include=` returns at most 100 children per parent and marks the cut with `_include_truncated`. See `api(at:"scoping")` and `api(at:"batch")`.
- `run: api` URL values are encoded for the position they land in: split `owner/repo` into two values and put query strings in `with.query`. See `api(at:"flows")`.
- On row-scoped tables other readers receive the generic realtime refresh; gotmpl pages have no Sprig `env` or DNS helpers; `sql write:true` takes one statement; collaborator invitations must be accepted. See `api(at:"realtime")`, `api(at:"frontend")`, `api(at:"query")` and `api(at:"collaborators")`.

## 2.7.255 (2026-10-07)

- A password change revokes the account's MCP connector grants. See `api(at:"connector")`.

## 2.7.254 (2026-10-06)

- `bm.auth.passkey.register()` and `.signIn()` add passkey sign-in (Face ID, Touch ID, a phone) to any app; it is on by default, `auth.passkeys: false` turns it off, and a passkey works only on the host it was created on. See `api(at:"auth")`.
- A hook or webhook subscription delivery counts as delivered only when the receiver answers 2xx. See `api(at:"webhooks")` and `api(at:"hooks")`.
- The built-in MCP tool `artifact.export` returns the receipt of a committed command as XLSX, HTML or PDF. See `api(at:"connector")`.
- `command.owns: [table.column]` on a command flow makes generic CRUD refuse that column with 403 `field_owned_by_command`, admins included; flows, hooks and other commands can still write it. See `api(at:"scoping")` and `api(at:"connector")`.
- MCP file tools read a private upload referenced by a row the caller can read: CSV and XLSX with cell coordinates, PDF as layout text with OCR (at most 200 pages; encrypted PDFs are refused). See `api(at:"connector")`.

## 2.7.253 (2026-10-05)

- A flow whose `auth:` is `true`, `yes` or a misspelling requires sign-in. See `api(at:"flows")`.
- Push refuses config keys the loader does not read (in flows, workflows.yaml, access ops, app.yaml `auth`/`features`, cron.yaml) and conditions that can never be true; a hosted app cannot set `PATH`, `LD_*`, `GIT_*` or transcribe binary paths in its env. See `api(at:"flows")`, `api(at:"workflows")`, `api(at:"access")` and `api(at:"environments")`.

## 2.7.250 (2026-10-03)

- `write_file` and `edit_file` validate only the source they wrote (app-load and drift checks are in `benmore check`), `write_file` takes `reload: false`, and `benmore deploy` reloads once per batch. See `api(at:"environments")`.

## 2.7.249 (2026-10-03)

- Each hosted app instance has its own request budget of 600 requests a minute per client IP, within 1200 a minute per IP overall; every 429 carries `Retry-After`. See `api(at:"environments")`.
- `run: api` can capture listed 4xx answers with `with.handled_statuses: [400]` instead of failing the step; 5xx, transport errors and answers over 1 MiB stay errors. See `api(at:"flows")`.
- A `transaction: true` flow sends its response only after the commit, buffers at most 1 MiB and may not use `serve_file`. See `api(at:"flows")`.
- `on.request.permissions: [projects:read]` makes a flow require a signed-in caller holding every listed scope. See `api(at:"flows")`.

## 2.7.248 (2026-09-29)

- A list filter or sort on a hidden column (`share_token`, `*_api_key`) answers 400; read those values through a flow. See `api(at:"scoping")`.
- `run: sql_dynamic` text may not use a step output built from request input (bind it with `:name` in `run: sql`), `run: enqueue` needs a literal `flow:` name, and a before-update hook's row holds only the columns being written. See `api(at:"flows")`, `api(at:"sql-dynamic")` and `api(at:"hooks")`.

## 2.7.247 (2026-09-26)

- Flow `if:` and `success_when:` take `&&`, `||`, `!` and parentheses; a hook or workflow `when:` is an SQLite condition over the row (`status IN (...)`, `old_x != x`) and is checked against schema.prisma at push. See `api(at:"flows")`, `api(at:"hooks")` and `api(at:"workflows")`.

## 2.7.246 (2026-09-26)

- A value substituted into a flow or hook template is never expanded again (a submitted `{{env.X}}` stays text); `if:` and `when:` compare numbers numerically, and `${{ user.group_id }}` in a flow is the session's tenant. See `api(at:"flows")` and `api(at:"hooks")`.
- Page frontmatter `require:` and `role:` are enforced, and a new workflow row starts in `initial`. See `api(at:"frontend")` and `api(at:"workflows")`.

## 2.7.245 (2026-09-25)

- `run: compute` receives a `${{ env.NAME }}` argument as its value, and a bare `if: ${{ env.NAME }} == 'x'` compares that value. See `api(at:"compute")`.

## 2.7.244 (2026-09-25)

- The default cookie banner text describes only the framework's analytics: an app that adds its own trackers names them in `seo.cookie_notice` (with `seo.privacy_url`) and loads them only after `window.bmCookieConsent() === "accepted"` or the `bm:cookie-consent` event. See `api(at:"analytics")`.

## 2.7.243 (2026-09-25)

- String verifiers such as `verify: stripe` accept `secret: "${{ env.NAME }}"` and reject every request when it does not resolve; top-level `idempotent: true` on an async flow requeues its jobs after a crash. See `api(at:"webhooks")` and `api(at:"async-flows")`.
- `bm.notifications.list({limit, offset, unread})` and `bm.notifications.onNew` are available. See `api(at:"notifications")`.

## 2.7.242 (2026-09-24)

- Restoring a database backup rolls back data but not sign-in state: current passwords, MFA and deactivations carry over, and sessions, tokens and grants revoked since the backup stay revoked. See `api(at:"recovery")`.
- At the plan's storage limit, creates, tenant bootstrap and imports answer 507 `storage cap reached`. See `api(at:"recovery")`.
- A password that `create_superuser` or `benmore users set-password` sets on an existing account is temporary (the user must replace it before using the app) unless `--no-change-required` is passed. See `api(at:"auth")`.
- `benmore login` and `benmore bootstrap` take a token from `BENMORE_TOKEN` or `--token`; email/password flags and `benmore signup` answer 403 on a platform that requires the emailed sign-in code, so sign in through the browser there. See `api(at:"cli-auth")`.

## 2.7.240 (2026-09-23)

- Flow `run: sql` and `run: sql_dynamic` writes emit the same `{table, action}` live events as auto-CRUD, after commit; `run: broadcast` sends a server message to the members of a WebSocket room. See `api(at:"flows")` and `api(at:"websocket")`.

## 2.7.239 (2026-09-23)

- Over HTTPS the session cookie is `__Host-benmore_session`, so everyone signs in once after the upgrade; in apps that key grants by email, an account that never verified its email verifies it at the next password sign-in. See `api(at:"auth")`.

## 2.7.238 (2026-09-23)

- Browser bundles and `run: compute` modules may import only files inside `static/`, and a compute result must be JSON-serializable; admin-only management endpoints need an unscoped admin credential. See `api(at:"frontend")`, `api(at:"compute")` and `api(at:"auth")`.

## 2.7.237 (2026-09-23)

- Columns named like a credential (`*_token`, `*_secret`, `api_key`, ...) are hidden on every API read; `{{var}}` in a server-rendered page is escaped for the place it lands in (HTML, URL attribute, script), and a templated redirect must stay on the app's origin. See `api(at:"scoping")`, `api(at:"frontend")` and `api(at:"flows")`.
- `PATCH /api/_auth/profile` writes only the built-in profile columns, `auth.signup_fields` and the columns listed in `auth.profile_fields`; any other column answers 403. Before-hooks can read `{{_submitted}}`. See `api(at:"auth")` and `api(at:"hooks")`.

## 2.7.229 (2026-09-21)

- `qa_inventory` lists every page, control and declared access, flow and workflow expectation and drafts `tests/journeys/*.yaml`; `benmore verify` and `browser_batch` replay the journeys in a headless browser. See `api(at:"qa")` and `api(at:"verification")`.

## 2.7.224 (2026-09-19)

- Malformed configuration is refused at start and at reload, before migrations run. See `api(at:"recovery")`.
- The platform MCP tool `query_db` runs read-only SQL against an app's database with bounded results and cancellation. See `api(at:"query")`.

## 2.7.223 (2026-09-19)

- An account on a temporary password must replace it before it can reach protected data. See `api(at:"auth")`.

## 2.7.219 (2026-09-05)

- Inbound `verify:` recipes cover providers that sign the raw body with HMAC-SHA1, with current and previous secrets, and a path-bound HMAC-SHA256 bearer credential. See `api(at:"verify")`.
- The server-only flow step `run: purge_current_user` erases the signed-in account; it takes no target id and needs a confirmed, transactional POST or DELETE flow. See `api(at:"auth")`.
- Bulk import loads CSV or NDJSON into a table in resumable chunks, all or nothing (`benmore import`); an owner can also run an SQL restore. See `api(at:"import")`.

## 2.7.213 (2026-08-01)

- `run: api` steps honor `with.timeout` (`570s` or bare seconds, default 30 s; a step-level `timeout:` wins), and steps gated by `if:` keep their timeout, retry, `expect_rows` and `on_error`. See `api(at:"flows")`.
- The CLI can report local Claude and Codex token counts to the platform on an explicit sync, with an account opt-out; transcripts and paths are never uploaded. See `api(at:"agent-usage")`.
- An existing frontend (Vite, a Next static export, CRA) is built outside Benmore and deployed by copying only its generated output into `static/`. See `api(at:"existing-frontends")`.
- Install the CLI with Homebrew on macOS or the checksum-verifying installer on Linux and CI, not with the npm package `@benmore/cli`. See `api(at:"cli-install")`.
- CLI commands accept `.` for the workspace's app, `benmore open` prints the dev address when dev is selected, and usage, auth, not-found and transport failures have stable exit codes. See `api(at:"cli-contracts")`.
- An empty declarative query returns `{rows: [], count: 0}`, never `rows: null`. See `api(at:"query")`.
- With docs enabled, the authenticated OpenAPI 3.1 document is served identically at `/api/_openapi`, `/openapi.json` and `/api/openapi.json`, and the public docs at `/llms.txt` and `/.well-known/llms.txt`. See `api(at:"machine-discovery")`.
- External frontends import the zero-dependency ESM package `@benmore/bm` (native apps keep `import 'bm'`), and `benmore types [app] --out PATH` writes the generated schema types. See `api(at:"sdk")`.
- `benmore hooks` adds Claude edit-validation and push hooks without replacing existing settings, and `benmore sync-status --all` checks every pulled app. See `api(at:"sync-status")`.
- The server-only flow step `run: delete_upload` removes one of the app's own private uploads and fails the flow on any other reference. See `api(at:"uploads")`.

## 2.7.210 (2026-07-21)

- `run: sms` in a flow (`with: { to, body }`) and `sms:` in hooks.yaml send a text message; push refuses a hooks.yaml key the runtime does not read. See `api(at:"sms")`.
- `run: transcribe` turns an audio file into text on the server (`with: { file, model?, language? }`, result in `steps.<id>.outputs.text`). See `api(at:"transcribe")`.
- An app can have up to 10 custom domains: `benmore domain <app> <domain>` adds one, and `--verify` / `--remove` act on one domain or, without a domain, on all. See `api(at:"dns")`.
- `bm.markdown(text)` renders on the server (CommonMark, GFM, syntax highlighting, mermaid, sanitized), with `bm.markdownBatch()`, the `{{ body | markdown }}` pipe and a `<Markdown>` component. See `api(at:"markdown")`.
- `benmore sync-status` compares a workspace with the server, and push, pull, deploy and delete refuse to overwrite changes they have not seen; reusable `feature.yaml` packs can be installed into an app. See `api(at:"sync-status")` and `api(at:"feature-packs")`.

## 2.7.202 (2026-07-02)

- GitHub sync mirrors an app's history one way to a repository you own: connect in the dashboard under Version Control, and every commit is pushed (production to `main`, dev to `dev`). See `api(at:"github")`.

## 2.7.201 (2026-07-01)

- `benmore deploy <dir>` starts a first deploy from a bare scaffold (no demo files merged into the app) and reports each file that failed to push while the rest still ship. See `benmore help deploy`.

## 2.7.200 (2026-07-01)

- Managed social login (Google and Microsoft without your own OAuth client), Stripe Connect with separate keys per environment, and managed DNS zones. See `api(at:"oauth")`, `api(at:"payments")` and `api(at:"dns")`.

## 2.7.199 (2026-07-01)

- Hosted apps can send transactional SMS with no setup, and an app can have its own dedicated number. See `api(at:"sms")`.

## 2.7.197 (2026-07-01)

- Hosted apps can send email with no setup; an app can send from its own domain (DKIM), within quotas, a suppression list and automatic pauses. See `api(at:"email")`.

## 2.7.194 (2026-07-01)

- A field that cannot be decrypted reads `[unavailable: decryption failed]`; hosted apps with encrypted fields get a persistent `ENCRYPTION_KEY` when they are provisioned. See `api(at:"encryption")`.

## 2.7.191 (2026-06-26)

- `read: owner_or_role:<roles>` gives a row to its owner and to holders of a listed role. See `api(at:"access")`.
- Flows take `rate_limit: "5/hour per ip"` (429 with `Retry-After`) and `expect_rows:` to fail when a guarded write changes no rows. See `api(at:"flows")`.
- In a `mode: async` flow, `respond:` and `redirect:` do nothing in the worker; `benmore check` warns about them. See `api(at:"async-flows")`.
- `benmore status` and `benmore diff` show how dev and production differ, and `benmore doctor` checks release readiness before a promote. See `api(at:"environments")`.
- `benmore test` runs an app's YAML tests, migrations apply in one transaction, and `benmore restore --pitr --as-of` restores a hosted app to a point in time when point-in-time recovery is on for it. See `api(at:"recovery")` and `api(at:"verification")`.
