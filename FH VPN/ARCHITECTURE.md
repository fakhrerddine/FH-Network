# FH Hybrid Network — Go + WireGuard + Supabase Architecture

**Status: architecture milestone / not deployed.** This document records the selected design. It does not install a VPN, create a tunnel, provision a server, or change Supabase.

## 1. Intended topology

The first development target is one Windows computer hosting two logical FH roles:
- **FH Server role:** coordinates approved local services and maintains the host's control state.
- **FH Client role:** represents the same Windows host as an enrolled endpoint.
- **Supabase:** central control plane for authenticated identity, device enrollment metadata, presence, connection requests, approvals, and audit events.
- **Go agent:** the planned Windows-native agent that owns local lifecycle, health reporting, and explicitly approved operations.
- **WireGuard:** the encrypted network tunnel layer when a real peer topology exists.
- **WebRTC (optional):** a later direct peer data channel for selected application data; it is not a VPN and does not replace WireGuard.

The two logical roles on one physical Windows host are useful for local development and orchestration tests. They do **not** prove a VPN path between independent devices. A real WireGuard connectivity test requires a separately identified peer and a valid network path.

## 2. Component responsibilities

| Component | Responsibility | Must not do |
|---|---|---|
| Go Windows agent | Local service lifecycle, health, device identity, status reporting | Execute arbitrary dashboard commands |
| WireGuard for Windows | Encrypted IP tunnel and tunnel lifecycle | Store private keys in Supabase |
| Supabase Auth + existing RLS | Authenticate users and scope cloud records | Carry VPN packets |
| Supabase Database / optional Realtime | Device metadata, requests, approvals, presence and audit records | Act as the VPN transport |
| WebRTC (later, optional) | App-level peer data channel with signaling | Be presented as a full VPN |

## 3. Security boundaries

- Keep WireGuard private keys and device secrets on the relevant device. Never write them to browser storage, GitHub, logs, or Supabase rows.
- Keep existing Supabase schema and RLS policies unchanged in this milestone. Any future schema or policy change requires a separate reviewed proposal and explicit approval.
- Do not expose the current local Python agent to the LAN or internet. Its current loopback-only boundary remains in place.
- Do not add arbitrary remote shell, PowerShell, or command execution.
- Require explicit owner approval for device enrollment and any future privileged tunnel change.
- Report only observed states. Use PLANNED, NOT CONNECTED, CONNECTING, CONNECTED, and ERROR only when the local agent can substantiate them.
- Do not put credentials, private keys, access tokens, or recovery codes in dashboard forms or issue descriptions.

## 4. Development sequence

1. **Architecture and interface contract** — this document; agree on state names, roles, and security boundaries.
2. **Go agent skeleton** — read-only health/status process, local configuration validation, structured logs with secrets redacted. No tunnel changes yet.
3. **Supabase control-plane adapter** — use the existing authenticated user and current RLS model; initially read-only presence/status. No schema migration in this step.
4. **WireGuard Windows integration** — evaluate the supported WireGuard for Windows service/tunnel management approach; add only explicit, user-confirmed local actions.
5. **Single-host role simulation** — validate server/client role registration and control-plane lifecycle without claiming a peer VPN connection.
6. **Independent-peer test** — only when a second authorized peer is available; verify handshake, route reachability, disconnect, and recovery.
7. **Optional WebRTC** — evaluate only after the core control plane and peer identity model are stable.

## 5. Acceptance criteria

- The dashboard distinguishes logical Server and Client roles from physical devices.
- Supabase reports coordination state only; it never implies that it transports tunnel packets.
- The local agent reports its real state and cannot be marked connected by a browser-only toggle.
- No private key or credential is sent to Supabase or committed to the repository.
- Existing FH records, schema, RLS, and the main branch remain unchanged.
- A successful single-host simulation is labelled as such; VPN connectivity is marked verified only after an independent-peer WireGuard test.

## 6. Current repository baseline

- The existing agent/fh_local_agent.py is a user-started Python local agent bound to 127.0.0.1. It provides local metrics and approved file/backup functions; it is not a WireGuard agent.
- The existing FH VPN/FH VPN Dashboard.html is a planning interface and explicitly reports that no WireGuard server or tunnel is deployed.
- The existing Network Center reads/writes FH cloud records, but this alone does not establish a live VPN or Realtime peer connection.

**Current result: design documented only. No VPN tunnel, Go service, Supabase schema change, or live peer connection has been created by this milestone.**
