# Contributing to Benmore

Thanks for your interest in the Benmore framework.

## Build & test

No Docker, no make, no frontend build step.

```bash
go build -tags sqlite_fts5 -o benmore .   # build
go vet -tags sqlite_fts5 ./...            # static analysis (must pass)
go test -timeout 30m -tags sqlite_fts5 ./...   # tests (about ten minutes; Go stops a package at 10 by default)
./benmore new sample
./benmore check --local sample
./benmore test sample --framework
```

The `sqlite_fts5` tag is required (the SQLite driver uses cgo, so you also need
a C toolchain).

For complete Linux PDF tests under race detection, install the fixed tools and
build a non-race child from the same clean checkout. The parent remains under
`-race`; the child retains the production sandbox and resource limits. Tests
verify its source revision, hash, toolchain, platform, and edition before use.

```bash
sudo bash scripts/install-doc-tools.sh
pdf_test_root=$(mktemp -d)
python3 scripts/build-pdf-test-worker.py "$pdf_test_root/worker" --edition framework
BENMORE_REQUIRE_PDF_INTEGRATION=1 \
BENMORE_PDF_TEST_WORKER="$pdf_test_root/worker/pdf-worker.test" \
BENMORE_PDF_TEST_WORKER_MANIFEST="$pdf_test_root/worker/manifest.json" \
go test -timeout 30m -race -buildvcs=true -tags sqlite_fts5 ./...
```

Missing or mismatched helpers fail mandatory PDF qualification. The hard-memory
limit regression itself still runs in a race-instrumented child.

Codex and Claude can read [AGENTS.md](AGENTS.md); the app scaffold also emits a
shared instruction contract. Do not invent an `example/` directory or a hosted
command in the framework edition. See `benmore help` and `benmore docs`.

## Guidelines

- Keep the framework **app-agnostic**: no hardcoded domains, emails, or
  branding. Configuration comes from `app.yaml` / `env.yaml` / CLI flags.
- All SQL is parameterized - never concatenate user input into queries.
- `go vet -tags sqlite_fts5 ./...` must pass before you open a PR.
- Match the style of the surrounding code.
- If an app-building agent gets stuck in a loop, stop and inspect the loop
  before adding code. The framework may already support the behavior and the
  missing piece may be documentation, generated types, or a harness check.
- For app-builder behavior, update the relevant entry in
  [the reference](docs/reference/README.md) and include a regression test.
  Check the result with `./benmore docs <topic>.<key>` after rebuilding.
- Keep pull requests focused. Describe the behavior, include a minimal
  reproduction and list the checks you ran. Use synthetic data in fixtures.
- For app development, follow the scaffolded app's own `AGENTS.md`.
  This repository's instructions apply to the framework itself.

## Reporting issues

- Bugs and feature requests: open a GitHub issue.
- Security vulnerabilities: **do not** open a public issue - see
  [SECURITY.md](SECURITY.md).
