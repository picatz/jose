# Contributing

Use the Go version in [go.mod](../go.mod) or a newer release. Run the
following checks from the repository root.

```sh
go mod tidy -diff
go vet ./...
go test -race -short ./...
```

The short suite includes executable examples and local HTTP servers.
Run `go test ./...` for the additional checks against public issuers.
Put package overviews in `doc.go` and give examples deterministic output
so `go test` runs them.

## Updating GitHub Actions

Use full release versions in workflows. GitHub reads the exact action
commits and repository IDs from [actions.lock](workflows/actions.lock).
Install [GitHub's generator](https://github.com/github/gh-actions-lock)
once with `gh extension install github/gh-actions-lock`. After changing
a dependency, run these commands and review both diffs.

```sh
gh actions-lock
gh actions-lock --no-fix
git diff -- .github/workflows
```

Review changes to action owners, repository IDs and commit hashes, including
transitive actions. Investigate moved tags before accepting any new commit.
The lockfile does not pin the Go toolchain, Go tools or container images.
Review updates to the scanner version and the sandbox image digest separately.
