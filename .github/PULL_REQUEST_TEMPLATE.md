<!-- This report is public. Use a made-up example such as sample-app.
Remove customer names, app identifiers, project numbers, private links,
credentials and production data from text, logs and screenshots.
Send sensitive reports privately to support@benmore.tech. -->

## What this changes


## Why


## Checklist
- [ ] The description, commits, fixtures, screenshots and logs contain only public or synthetic data
- [ ] `go build -tags sqlite_fts5 -o benmore .` builds
- [ ] `go vet -tags sqlite_fts5 ./...` passes
- [ ] `go test -timeout 30m -tags sqlite_fts5 ./...` passes
- [ ] Framework stays app-agnostic - no hardcoded domains, emails, or branding
- [ ] All SQL is parameterized (no user input concatenated into queries)
- [ ] Docs updated (`docs/reference/` / `benmore docs`) if behavior changed

## Notes for reviewers

