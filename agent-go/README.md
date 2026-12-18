# FH Go Local Agent

A read-only Go agent scaffold for the FH Network hybrid architecture.

## Scope in this stage
- Binds only to IPv4 loopback: `127.0.0.1:8766`.
- Exposes GET-only `/healthz` and `/v1/status` endpoints.
- Reports process uptime, Go runtime OS/architecture, and a truthful network state of `NOT_CONNECTED`.
- Generates a fresh 256-bit pairing token at each start; the token exists only in process memory and is printed once in the local terminal.
- Requires the pairing token for both status endpoints using a constant-time comparison.
- Allows browser CORS only from the official FH GitHub Pages origin, for GET requests with the Authorization header.
- Rejects unexpected Host headers and untrusted browser origins.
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

The agent prints a one-time local pairing token. Keep it private; do not paste it into chat, GitHub, screenshots, or logs. Restarting the agent creates a new token.

Test from a second Git Bash window, replacing `YOUR_LOCAL_TOKEN` with the token shown only in your own terminal:

```bash
curl -H "Authorization: Bearer YOUR_LOCAL_TOKEN" http://127.0.0.1:8766/healthz
curl -H "Authorization: Bearer YOUR_LOCAL_TOKEN" http://127.0.0.1:8766/v1/status
```

Stop the agent with Ctrl+C.

## Build a Windows executable

```powershell
$env:GOOS = "windows"
$env:GOARCH = "amd64"
go build -o fh-go-agent.exe ./cmd/fh-agent
```

## Boundaries
- The token is a local pairing secret, not a Supabase credential or VPN key.
- The agent listens on loopback only and does not accept LAN connections.
- The endpoints are read-only; no file operations or commands are exposed.
- No Supabase schema, RLS policy, or cloud data is changed by this prototype.
- A successful local status response does not mean WireGuard, WebRTC, or a remote peer is connected.

## Next stages
1. Verify pairing and trusted-origin tests on the target Windows computer.
2. Add the read-only Go status panel to the dashboard without replacing the existing Python agent connection.
3. Add a read-only Supabase status adapter using the existing authenticated dashboard flow; do not place service-role keys or private keys in the agent or browser.
4. Only later, design and separately review WireGuard lifecycle integration and explicit owner approval.
