# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub: open the repository's **Security** tab and
choose **Report a vulnerability**. Do not open a public issue. You should get a reply within a week.

Examples of what counts: pqshift executing code it should only analyze, a crafted module or file
making pqshift write outside the paths it was given, or a `fix` rewrite that silently weakens security.

A missed finding or a false positive is a bug, not a vulnerability; please open an issue for those.

## Supported versions

Only the latest release receives fixes.

## What pqshift executes

- `scan`, `impact`, `plan` and `fix` load and type-check code. They never run it. They do invoke the
  `go` command, which may download modules and Go toolchains (per `GOPROXY` and `GOTOOLCHAIN`) and runs
  the C compiler's preprocessing for cgo packages.
- `verify` runs `go build`, `go vet` and `go test`, so it **executes the tests** of the code it checks.
  `verify -probe` opens TLS connections to the endpoints you name and sends no application data.
- `fix -w` writes only to files inside the analyzed module.

Analyze untrusted code in a sandbox, as you would build it.
