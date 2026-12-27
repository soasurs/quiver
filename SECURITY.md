# Security Policy & Threat Model

## Cryptographic Primitives

| Layer | Algorithm | Details |
| :--- | :--- | :--- |
| Root CA & Leaf Identity | `ML-DSA-65` (FIPS 204) | 10-year CA default, 1-year leaf default, SPIFFE URI SAN identity binding |
| Control-Plane Transport | QUIC / TLS 1.3 mTLS (`SecP384r1MLKEM1024`) | `quiver-ctrl-v1` ALPN, mutual verification required |
| Data-Plane Handshake | `P-384 ECDH` + `ML-KEM-1024` (FIPS 203) | Transcript-bound `HKDF-SHA384` deriving independent `i2r` / `r2i` keys |
| Data-Plane Encryption | `AES-256-GCM` | 12B header (`4B SessionID + 8B Counter`) doubles as nonce & AAD |
| Anti-Replay | 2048-bit sliding bitmap | Committed strictly after AEAD authentication succeeds |
| Forward Secrecy & Rekey | Proactive rotation | Every `50 min` or $2^{31}$ packets (`30s` overlap grace period) |
| Secret Hygiene | Explicit zeroization | `clear()` on `ikm`, `prk`, `keyI2R`, `keyR2I`, `ssP384`, and `ssMLKEM` after key derivation |

## Trust Boundaries & Authorization

- **SPIFFE URI SAN Pinning** — Agents extract peer `NodeID` exclusively from the verified `spiffe://quiver/node/<id>` URI SAN. On the control plane (`quiver-ctrl-v1`), `LoadClientTLSConfig` enforces via `VerifyPeerCertificate` that the server leaf certificate carries `spiffe://quiver/controller` (a node certificate sharing the controller DNS name is rejected).
- **Authoritative Controller Whitelist** — When `nodes` is configured in `controller.json`, unregistered `NodeID`s are rejected even with a valid CA-signed certificate. Agents **cannot** overwrite controller-configured `name`, `role`, `prefixes`, or static `endpoint` fields during registration (preventing prefix hijacking and role escalation).
- **Self-Only Agent Drain** — `MsgNodeDrain` on the control stream enforces `nd.NodeID == reg.NodeID`; cross-node drain attempts are rejected and logged.
- **Management API Authentication** — When `http_auth_token` is set, `/api/topology`, `/api/events`, and `POST /api/nodes/{id}/drain` require `Authorization: Bearer <token>` verified with `subtle.ConstantTimeCompare`. Request bodies on drain are capped at `64 KiB`, and HTTP read/write/idle timeouts are enforced. Unauthenticated `GET /healthz` returns only `{"ok": true}` without leaking node counts or epoch. Prefer `unix://` (`0600`) or `127.0.0.1` binding for the management endpoint.

## DoS Protections & Defaults

| Mechanism | Default Limit | Behavior on Limit |
| :--- | :--- | :--- |
| Handshake chunk reassembly (global) | `256` pending (`5s` TTL) | Evicts single-chunk / oldest entry so floods cannot block valid handshakes |
| Handshake chunk reassembly (per IP) | `4` pending | Evicts oldest entry belonging to the same source IP |
| Inbound `Init` rate limiter | `20 / 10s` per IP (`1024` IPs) | Drops excess `Init` before X.509 / `ML-DSA-65` verification |
| Handshake worker pool | `8` concurrent workers | Drops excess handshakes under extreme burst |
| `recentRespCache` | `64` entries (`5s` TTL) | Source-address bound to prevent third-party UDP reflection amplification |
| `UDPRelay` (`control_relay`) | `128` sessions (`max_sessions`) | LRU eviction of least-recently-active session; `256 KB` socket buf, `32 KB` RX ring |
| `UDPRelay` (`port_forwards` UDP) | `512` sessions (`max_udp_sessions`) | LRU eviction of least-recently-active session; `512 KB` socket buf, `32 KB` RX ring |
| TCP `port_forwards` | `2048` conns/rule (`max_tcp_conns`) | Closes excess incoming TCP connections immediately |
| Control stream message size | `4 MiB` max envelope | Drops connection on oversized or zero-length frame |

## Certificate Revocation

Keep `ca.key` strictly offline. To revoke a compromised node certificate:

1. Obtain the canonical lowercase hex serial:
   ```bash
   quiverctl pki serial --cert /path/to/node.pem
   ```
   (`quiverctl pki issue-node` and `issue-controller` also print the serial at issuance. Colon-separated, uppercase, and `0x`-prefixed formats are accepted.)
2. Add the serial to `revoked_serials` in `controller.json` and restart `quiver-ctrl`.
3. `quiver-ctrl` rejects revoked certificates on mTLS connect and distributes `revoked_serials` via `register_resp` and `peer_sync` to all agents, which immediately tear down any live data-plane sessions using that certificate.

For standalone deployments without a controller, `revoked_serials` can also be set directly in `agent.json`.

## Process Isolation

Recommended systemd sandboxing is provided in [deploy/example/](./deploy/example/) and documented in [docs/DEPLOYMENT.md](./docs/DEPLOYMENT.md):

- `quiver-ctrl`: dedicated `quiver-ctrl` user, empty `CapabilityBoundingSet=`, `PrivateDevices=yes`, `ProtectSystem=strict`, `NoNewPrivileges=yes`, `MemoryMax=128M`.
- `quiverd` (relay): dedicated `quiver` user, empty `CapabilityBoundingSet=`, `PrivateDevices=yes`, `ProtectSystem=strict`, `NoNewPrivileges=yes`, `MemoryMax=128M`.
- `quiverd` (edge): dedicated `quiver` user, `CAP_NET_ADMIN` only, `ProtectSystem=strict`, `ReadWritePaths=/var/lib/quiver`, `NoNewPrivileges=yes`, `MemoryMax=128M`.

## Known Limitations & Non-Goals

- **Hop-by-hop relay encryption** — Intermediate relay nodes decrypt the outer `AES-256-GCM` layer to read and advance the 8-byte source-routing header before re-encrypting for the next hop. Relays can observe or modify unencrypted inner overlay traffic; always rely on end-to-end application encryption (e.g., TLS, SSH) when traversing untrusted relays.
- **Not a DPI/censorship obfuscation protocol** — Handshake packets carry cleartext X.509 leaf certificates and a fixed magic prefix (`0x51 0x02`).
- **No inner source-IP validation (uRPF)** — The 8-byte `DATA` header omits the ingress `NodeID`, so edge egress delivery does not validate whether an inner packet's source IP belongs to the originating overlay node.
- **Single-controller control plane** — While Fail-Static keeps existing data-plane forwarding and local Fast Reroute operational during controller outages, multi-controller HA (e.g., Raft leader election) is not yet implemented.

## Reporting a Vulnerability

Please report security issues privately via the repository owner's GitHub Security Advisories or private contact channel rather than opening a public issue.
