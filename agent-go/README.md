# FH Go Local Agent (prototype)

A minimal, read-only Go agent scaffold for the FH Network hybrid architecture.

## Scope in this stage
- Binds only to IPv4 loopback: `127.0.0.1:8766`.
- Exposes GET-only `/healthz` and `/v1/status` endpoints.
- Reports process uptime, Go runtime OS/architecture, and a truthful network state of `NOT_CONNECTED`.
- Rejects unexpected Host headers and does not enable CORS.
- Has no file access, shell execution, remote command, Supabase credentials, VPN configuration, or private-key handling.

This is a local status prototype, not a Windows service, installer, VPN client, or Server/Client connection. It does not connect to Supabase or WireGuard. The existing Python agent remains separate and unchanged.

## Requirements
- Go 1.22 or newer.

## Run on Windows
From this directory:

```powershell
go test ./...
go run ./cmd/fh-agent
```

Then open these local endpoints:
- `http://127.0.0.1:8766/healthz`
- `http://127.0.0.1:8766/v1/status`

Stop the process with Ctrl+C.

## Build a Windows executable

```powershell
$env:GOOS = "windows"
$env:GOARCH = "amd64"
go build -o fh-go-agent.exe ./cmd/fh-agent
```

## Next stages
1. Run tests and build on the target Windows computer.
2. Add a narrowly scoped local pairing/authentication layer before dashboard integration.
3. Add a read-only Supabase status adapter using the existing authenticated dashboard flow; do not place service-role keys or private keys in the agent or browser.
4. Only later, design and separately review WireGuard lifecycle integration and explicit owner approval.

No Supabase schema, RLS policy, or cloud data is changed by this prototype.
