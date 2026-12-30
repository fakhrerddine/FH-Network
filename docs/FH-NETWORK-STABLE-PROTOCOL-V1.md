# FH Network Stable Protocol V1

Status: Draft specification
Target: FH Go Local Agent, FH Network Dashboard, and future peer services.

## 1. Purpose

The local agent implementation may evolve, but its public API and peer protocol must remain stable across ordinary feature development. Dashboard and Supabase updates must not require rebuilding or replacing the local agent unless a separately approved agent release is necessary.

The existing FH Local Agent (Python) is a separate working component and is out of scope. It must remain unchanged.

## 2. Component boundaries

- FH Go Local Agent: user-started Windows process; owns local device identity.
- Dashboard: displays authenticated status and user-approved actions. It does not start the agent, start a VPN, or silently control network settings.
- Supabase: peer coordination and signaling only. It is not a transport tunnel and must never store private identity keys or session secrets.
- Peer transport: separate authenticated device-to-device service. Successful local dashboard pairing does not prove a peer connection.

## 3. Local API V1

### Binding and browser access

- Default listener: 127.0.0.1:8766 over TCP.
- Never bind to 0.0.0.0, a LAN interface, or a public interface by default.
- Browser access is restricted to the approved FH Network HTTPS origin.
- CORS preflight must support the methods and headers used by the dashboard.
- The local API must not be exposed through Supabase or a public relay.

### Endpoints

| Method | Path | Authentication | Purpose |
|---|---|---|---|
| GET | /healthz | No bearer token; approved browser-origin policy still applies | Liveness and API identification |
| GET | /v1/status | Per-process bearer pairing token | Authenticated read-only status |

All responses are JSON and use Cache-Control: no-store. Unknown paths return 404; unsupported methods return 405.

### Health response

The canonical agent identifier is fh-go-agent. The display name is a separate field.

    {
      "ok": true,
      "agent": "fh-go-agent",
      "display_name": "FH Go Local Agent",
      "version": "0.3.0",
      "api_version": "1.0"
    }

### Authenticated status response

Required V1 fields:

    {
      "ok": true,
      "agent": "fh-go-agent",
      "display_name": "FH Go Local Agent",
      "version": "0.3.0",
      "api_version": "1.0",
      "state": "RUNNING",
      "role": "peer",
      "os": "windows",
      "architecture": "amd64",
      "node_id": "<64-character-lowercase-hex-sha256-of-ed25519-public-key>",
      "public_key": "<lowercase-hex-ed25519-public-key>",
      "identity_source": "windows-dpapi",
      "network_status": "NOT_CONNECTED",
      "listen_address": "127.0.0.1:8766",
      "capabilities": [
        "status.read",
        "identity.ed25519",
        "identity.dpapi"
      ]
    }

The current Go Agent already emits the public key as lowercase hexadecimal; retain that encoding. The status schema may gain optional fields, but V1 field names, meanings, JSON types, and established enum values must not be changed or removed.

The software version may change between releases. API version remains 1.0 for compatible additive changes.

### Authentication

- Generate the pairing token using cryptographically secure randomness when the agent process starts.
- Token validity is limited to that process lifetime.
- The user obtains the token from the local agent console.
- Compare bearer tokens in constant time.
- Never write the token to Supabase, repository files, persistent browser storage, or support chats.
- Health is a liveness check; /v1/status is the authenticated identity/status check.

## 4. Stable identity

- Device identity uses Ed25519.
- NodeID is the lowercase hexadecimal SHA-256 digest of the raw Ed25519 public key.
- The private key remains local and is protected by Windows DPAPI on Windows.
- A normal restart must preserve NodeID.
- If an existing identity cannot be decrypted or validated, fail closed. Never silently replace it with a new identity.
- Public keys may be shared for peer authentication; private keys must never leave the device.

## 5. Peer protocol and LAN

The peer protocol is separate from the local HTTP API. It must use explicit protocol versioning and authenticated peer identities.

Before reporting a peer as connected, the implementation must:
1. Resolve the peer from an explicitly trusted peer record.
2. Verify that the peer public key maps to the expected NodeID.
3. Perform mutual Ed25519 authentication and ephemeral X25519 key agreement.
4. Derive directional session keys using a reviewed KDF and a transcript bound to both identities and ephemeral keys.
5. Protect frames with authenticated encryption, strict sequence numbers, replay rejection, and bounded message sizes.
6. Close the session on authentication, framing, sequence, or integrity failure.

LAN discovery is advisory only. Discovering an address does not establish trust. No public listener, router port forwarding, or Internet exposure is enabled by default. Any future LAN listener requires explicit user configuration and a documented firewall/binding policy.

The agent must report NOT_CONNECTED until an authenticated peer transport session is actually established. Local dashboard pairing is not a peer connection.

## 6. Supabase coordination

Supabase may coordinate peer presence and signaling metadata, subject to RLS and explicit authorization.

Permitted data may include NodeID, public key, protocol capability/version declarations, temporary reachability metadata, and short-lived signaling messages with expiry.

Forbidden data includes private identity keys, derived session keys, bearer pairing tokens, decrypted peer messages, and unrestricted local file contents.

Supabase signaling does not itself provide encrypted device-to-device transport. Each peer must authenticate the remote identity and establish its own end-to-end secure session.

## 7. Compatibility and release policy

- V1 endpoint paths and required response fields are immutable for compatible releases.
- Add optional fields only; consumers must ignore unknown fields.
- Do not change a field's type, meaning, or established enum values.
- A breaking change requires a new versioned path such as /v2/, a documented migration period, and explicit support for the old version during that period.
- Dashboard and Supabase changes must remain compatible with the latest stable agent and must not force an agent update for unrelated server-side features.
- Agent upgrades are separate, explicit, release-verified operations. No silent replacement or overwrite.
- Maintain a compatibility test that checks dashboard requirements against a captured V1 response fixture.
- A stable release must pass gofmt, go test -count=1 ./..., go vet ./..., and Windows build/tests.

## 8. Current compatibility findings

The inspected dashboard currently expects:
- agent equals fh-go-agent;
- state equals RUNNING;
- role, os, architecture, and capabilities;
- health and status responses from /healthz and /v1/status.

The inspected Go Agent currently reports:
- agent equals FH Go Local Agent;
- version 0.3.0;
- node_id, public_key, identity_source, network_status, and listen_address;
- no state, role, os, architecture, or capabilities fields.

This mismatch explains why the current dashboard and agent cannot be considered contract-compatible. The dashboard's old error text mentioning V0.2.0 is stale and must be corrected when the dashboard is updated.

## 9. Implementation sequence

1. Review and approve this contract.
2. Add V1 response compatibility to the Go Agent without changing stable identity storage or listener security.
3. Update the dashboard Go Agent panel to consume V1 and report accurate errors.
4. Add contract tests and run the complete Windows Go test, vet, and build suite.
5. Complete and test TCP peer transport separately; do not advertise peer connectivity before real transport tests pass.
6. Integrate Supabase discovery/signaling only after peer trust and transport boundaries are implemented.
7. Release the agent as a stable artifact. Subsequent dashboard/server development must preserve V1 compatibility.

## 10. Safety and user authority

The agent is user-started. It does not silently start VPNs, change firewall/router settings, execute arbitrary remote commands, or overwrite/delete user files. Sensitive operations require clear user approval and must be auditable.
