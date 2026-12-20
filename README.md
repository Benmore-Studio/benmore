# Benmore

Build a self-hosted web app with a Prisma schema, HTML or TSX pages, and
YAML for application logic. A single binary runs the SQLite database, compiles
the frontend and serves the API. You can build and test an app without a
Benmore account, Node.js or a separate frontend build.

## Install the framework

Download the binary for your system from
[Releases](https://github.com/Benmore-Studio/benmore/releases) or use the
[installer](install.sh) on macOS or Linux. Install
[cosign](https://docs.sigstore.dev/cosign/system_config/installation/) 2.4 or later
before running the installer. It verifies the signed checksum list against the
release workflow and the requested tag, then checks the archive. A release
without a signature bundle cannot be installed with this script.

```sh
curl -fsSL https://raw.githubusercontent.com/Benmore-Studio/benmore/main/install.sh | sh
benmore version
```

The version output should say `framework`. The framework and cloud CLI
both use the command `benmore`. For hosted deployment, see the separate
[cloud CLI](https://github.com/Benmore-Studio/benmore-cli/releases).

## Run your first app

Start with Notes, a web app with a sign-in page and a working editor.
Run these commands in a directory where you can create a new folder.

```sh
benmore new myapp
benmore check --local myapp
benmore test myapp
```

Open `myapp/schema.prisma` to see the data model and
`myapp/static/views/notes.tsx` to follow a read and a write.
The source check works offline. Tests run on a disposable copy and
need permission to bind a temporary loopback port.

To self-host the app, choose a persistent directory for its data and
configure network access and process supervision for your environment.
Start the service with `benmore serve myapp --port 8080`. Serving applies
migrations and writes to the app's database.

## Build from source

Use the Go toolchain specified in [go.mod](go.mod) or newer, a C compiler
and cgo. From a clone of this repository run the following commands.
The `sqlite_fts5` build tag enables full-text search for `@@fulltext`.

```sh
go build -tags sqlite_fts5 -o benmore .
./benmore version
```

## Documentation

- [App guide](docs/agent/build.md) covers the schema, access rules, pages,
  flows and browser SDK. Run `benmore docs build` offline. Sections marked
  hosted require the cloud CLI.
- [Reference](docs/reference/README.md) is built into the binary. Use
  `benmore docs index` or `benmore docs --search "access"`.
- [Agent guidance](docs/agent/harness.md) explains which commands each
  edition provides. Start with the generated `myapp/AGENTS.md`.
- [App connectors](docs/agent/connector.md) explains exposing a reviewed
  app through MCP. Run `benmore help mcp` for the available commands.
- [Changes](docs/agent/changes.md) lists behavior changes by release.

### Try an API without a server deployment

```sh
benmore new --list
benmore new contacts --starter private_contacts
benmore test contacts --app
benmore docs tasks.private_contacts
```

Look for a passing `contacts_are_private` test. It checks that a second
account cannot read or edit the first account's contact. Open
`contacts/tests/ownership.yaml` to see how the test works.

## What you get

- **Generated APIs** for exposed tables include GET/POST/PATCH/DELETE, batch ops, pagination
  (offset + keyset), soft-delete, optimistic concurrency, idempotency keys.
- **Auth**: cookie sessions + Bearer tokens, CSRF, MFA (TOTP), OAuth, password
  reset, email verification, brute-force lockout.
- **Multi-role RBAC** with scopes, inheritance, granular per-record ACLs, and
  multi-tenant group scoping.
- **Business logic**: before/after hooks, custom HTTP flows (incl. async jobs
  and server-side JS `compute` via an embedded JS engine), state-machine
  workflows, outbound API signing + inbound webhook verification.
- **Data**: field-level AES encryption with blind-index search, content
  versioning, computed columns, materialized aggregates, custom fields,
  TTL retention, full audit trail.
- **Real-time**: SSE, WebSocket (stdlib RFC 6455), WebRTC helpers.
- **Frontend**: on-the-fly TSX→JS via embedded esbuild, a typed `bm` SDK,
  Tailwind/HTMX/Alpine/Chart.js/Lucide served from the binary. Optional Go
  `html/template` SSR mode for SEO pages.
- **Operations** include PDF generation, signed URLs, rate limiting and
  circuit breakers. Self-hosters manage backups and restore testing.

## Get involved

Read [Contributing](CONTRIBUTING.md) to build and test changes or
[Support](SUPPORT.md) to get help. Report security issues privately
using [Security](SECURITY.md).

## License

MIT - see [LICENSE](LICENSE). "Benmore" and related marks are trademarks of
Benmore Technologies and are not licensed for use without permission. Security
reports: see [SECURITY.md](SECURITY.md).
