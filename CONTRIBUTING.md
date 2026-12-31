# Contributing

Thanks for helping. Bug reports, missed detections and new detectors are all
welcome.

## Development setup

You need Go 1.24 or newer and, for linting,
[golangci-lint](https://golangci-lint.run/) v2.

```sh
git clone https://github.com/roei10101/pqscan
cd pqscan
make test    # go test -race ./...
make lint    # gofmt, go vet, golangci-lint
make cover   # coverage summary
make build   # ./pqscan with the version from git describe
```

pqscan uses only the Go standard library. Please keep it that way; open an
issue first if you think a dependency is unavoidable.

## Adding a detection

1. If none of the existing rules in `internal/finding/rules.go` fit, add a
   new one. Rule IDs are stable, so never reuse or renumber one.
2. Add the pattern to the language file in `internal/source/` (or to
   `internal/config`, `internal/terraform`, `internal/cloudformation`,
   `internal/kubernetes` or `internal/keys`).
3. Add a test with at least one positive case and one look-alike that must
   not match.
4. If the change affects `examples/legacy-service`, update
   `cmd/pqscan/e2e_test.go` and the README example output.

Never commit real private keys. Generate key material inside the test, as
`internal/keys/keys_test.go` does.

## Commit style

[Conventional Commits](https://www.conventionalcommits.org/): `feat(source): ...`,
`fix(config): ...`, `test(keys): ...`, `docs(readme): ...`, `ci: ...`.
Keep each commit to one logical change. Explain the *why* in the body when it
is not obvious, and reference issues (`Fixes #12`).

## Pull requests

- CI must pass: lint, tests on Go 1.24 and stable.
- Add an entry under `Unreleased` in `CHANGELOG.md` for any change users will notice.
