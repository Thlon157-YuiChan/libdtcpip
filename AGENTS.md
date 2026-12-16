# AGENTS.md

## Project

Go port of `pydtcpip` (DTCP-IP with DLNA/UPnP) as a reusable library + C shared library.
Module: `github.com/Thlon157-YuiChan/libdtcpip`. Go 1.27.

## Layout

- `dtcpip/` — Go package (core: crypto, SRM, PCP, AKE, Move; client; store; models)
- `shared/` — `package main` for `c-shared` build (`//go:build cshared`)
- `reference/pydtcpip/` — original Python source (do not edit; reference only)

## Commands

- Build library: `go build ./...`
- Tests: `go test ./...`
- Vet: `go vet ./...`
- Shared lib (Linux): `go build -buildmode=c-shared -tags cshared -o libdtcpip.so ./shared`
- Run example: `cd /tmp/testdtcpip && go run .`

## Conventions

- Custom DTCP elliptic curve is defined in `dtcpip/crypto.go` (a = -3 mod p, so `elliptic.CurveParams` generic impl applies).
- DTLA authority keys are package-level and mutable via `SetAuthorityKeys` (tests).
- Errors are typed (`*DTCPError`, `*DLNAError`, `*MoveCommitmentRejectedError`); use `errors.As`.
- `SRM` is immutable value type; use `ParseSRM`.
- `Sink` is an interface; `FileSink` writes to `.<name>.part` and commits via rename.

## Gotchas

- `OpenAKEConnection` sets IP TTL to 3 via syscall before connect; do not replace with plain `net.Dial`.
- `Authenticate` expects a single `net.Conn` (read+write), not separate reader/writer.
- `MoveTransaction` holds an open control connection; call `Close()`.
- `DeviceCredentials.Validate()` must pass before use.
- No network in build/test environment; only stdlib + `golang.org/x/crypto` if needed.
- DLNA is intentionally not ported; callers provide `Resource` with DTCP endpoint fields.
