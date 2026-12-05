# Contributing

Bug reports with a small reproducing snippet are the most useful contribution: a false positive, a
missed crypto call, or a `fix` rewrite that is wrong. Please include the pqshift version
(`pqshift version`) and the Go version.

## Development

Go 1.27 or later.

```
go build ./cmd/pqshift
go test ./...
go vet ./...
gofmt -l cmd internal
```

Tests run the analyzers on the small modules in `testdata`. Every expected result is marked inline, and
the tests fail on a missing **or an unexpected** result:

```go
priv, err := ecdh.P256().GenerateKey(rand.Reader) // want PQ-ECDH-KEYGEN
return [64]byte(sig)                              // sink PQ-IMPACT-ARRAY
```

Third-party libraries are stubbed under `testdata/*/stubs` with a `replace` directive, so tests need no
network access.

## Adding a rule

1. Add the rule to `internal/rules/rules.go`. Take symbol names from the library's source, not from
   memory; a wrong name never matches and fails silently.
2. Add a use to a fixture with a `// want` marker, and a nearby use that must **not** be flagged.
3. Check `pqshift rules` and the `plan` output for the new finding.

## Evaluation corpus

`scripts/corpus.sh` runs pqshift over 16 open-source projects and `scripts/corpus_table.py` summarizes
the results (see `docs/evaluation.md`). Run it after changes to the analyzers and compare against the
previous run.

## Commits

One-line, imperative commit messages ("Detect DNSSEC signing in miekg/dns"). Keep each commit to one
change, with its tests.
