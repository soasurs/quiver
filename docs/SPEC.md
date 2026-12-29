# Quiver Protocol & Control-Plane Specification (`quiver-v2`)

Quiver is a lightweight, source-routed SDN overlay powered by a **post-quantum AEAD-over-UDP data plane** (`ML-DSA-65` + `P-384 ECDH + ML-KEM-1024` + `HKDF-SHA384` + `AES-256-GCM`), **standard upstream QUIC** (`TLS 1.3 mTLS` with `SecP384r1MLKEM1024`) for the control plane, dual-stack IPv4/IPv6 parallel underlays, and a centralized Path Computation Engine (PCE).

## 1. Data-Plane Wire Format

All data-plane frames traverse **unreliable, encrypted UDP datagrams** (`28 B` AEAD overhead: `[4B SessionID][8B Counter][Ciphertext][16B GCM Tag]`, no ACK, no outer congestion control, zero fork). Each packet carries a Quiver frame inside the AEAD plaintext.

### 1.1 Frame Types

| Type | Name | Description |
| :--- | :--- | :--- |
| `0x01` | `DATA` | Source-routed inner IPv4/IPv6 packet |
| `0x02` | `PROBE_REQ` | Direct peer liveness & RTT probe request |
| `0x03` | `PROBE_RESP` | Direct peer liveness & RTT probe reply |

### 1.2 `DATA` Source-Routing Header (Fixed 8 Bytes)

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|  Ver  | Type  |     Flags     |      TTL      |HopIdx |HopCnt |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|    Path[0]    |    Path[1]    |    Path[2]    |    Path[3]    |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                    Inner IPv4 / IPv6 Packet                   |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

- `Ver` (4 bits): Protocol version, fixed to `1`.
- `Type` (4 bits): `0x01` (`DATA`).
- `Flags` (8 bits): Reserved for QoS/ECN marking (zero in `v1`).
- `TTL` (8 bits): Default `8`. Decremented by 1 at every hop; packets with `TTL <= 1` before forwarding are dropped to guarantee loop safety.
- `HopIdx` (4 bits): Zero-based index into `Path[]` identifying the **current receiver** expected to process this frame.
- `HopCnt` (4 bits): Number of valid entries in `Path[]` (`1..4`).
- `Path[0..3]` (4 bytes): Ordered sequence of destination `NodeID`s excluding the ingress node.

**Forwarding Rules:**
- **Ingress (Edge):** Looks up destination prefix in the local FIB, writes `Path[0..HopCnt-1]`, sets `HopIdx = 0`, `TTL = 8`, and sends the datagram to `Path[0]`.
- **Transit (Relay or intermediate Edge):** Verifies `HopIdx < HopCnt - 1`, decrements `TTL`, increments `HopIdx`, and re-encrypts/forwards in-place to `Path[HopIdx]` without touching the kernel routing table or conntrack.
- **Egress (Edge):** When `HopIdx == HopCnt - 1` and `Path[HopIdx] == localNodeID`, strips the 8-byte header and writes the inner IP packet to the local TUN device.

### 1.3 `PROBE_REQ` / `PROBE_RESP` Frame (13 Bytes)

```text
+---------------+-------------------+---------------------------+
| Ver(4)|Typ(4) |    Seq (uint32)   |  SendMonoNS (int64 BE)    |
+---------------+-------------------+---------------------------+
```

Probes share the exact same **AEAD-over-UDP** path as `DATA` frames so measured RTT, jitter, and loss reflect real forwarding queues. `SendMonoNS` is generated from a local monotonic base (`time.Since(monoBase)`) and echoed verbatim by the peer, making RTT measurements immune to NTP clock steps.

### 1.4 MTU, Encapsulation Overhead, Replay Protection & Packet Too Big

Total outer encapsulation overhead per `DATA` packet:

| Underlay Family | IP + UDP | AEAD Header + Tag | Quiver `DATA` Header | Total Overhead |
| :--- | ---: | ---: | ---: | ---: |
| IPv4 | `20 + 8 = 28 B` | `12 + 16 = 28 B` | `8 B` | **`64 B`** |
| IPv6 | `40 + 8 = 48 B` | `12 + 16 = 28 B` | `8 B` | **`84 B`** |

- `MaxPlaintextSize` is `1380 B` (allowing up to `1372 B` inner IP packets).
- Recommended TUN MTU:
  - `1300 B` conservative default (safe on `1400 B+` tunnels and PPPoE).
  - `1360 B` when real dual-stack underlay PMTU is verified `>= 1464 B` (common on cloud VPC gateways: outer IPv4 = `1424 B`, outer IPv6 = `1444 B`).
- **Anti-Replay:** Each direction maintains a 2048-bit sliding replay window committed strictly after `AES-256-GCM` authentication succeeds.
- **Packet Too Big:** If a frame exceeds `MaxPlaintextSize`, the ingress Edge computes `effectiveMTU = max(maxPayload - 8, 576/1280)` and injects an ICMPv4 Type 3 Code 4 or ICMPv6 Type 2 `Packet Too Big` back into the local TUN interface.

### 1.5 Post-Quantum Session Handshake & Rekeying

- **Hybrid Key Exchange:** `P-384 ECDH` + `ML-KEM-1024` (FIPS 203), mutually authenticated with `ML-DSA-65` (FIPS 204) X.509 certificates.
- **Chunked MTU-Safe Framing:** Handshake packets (`SessionID == 0`, magic `0x51 0x02`) are split into `<= 1100 B` UDP chunks (`<= 32` chunks) to avoid IP fragmentation.
- **Bounded DoS-Resistant Reassembly & Rate Limiting:**
  - Global reassembly table capped at `256` pending handshakes (`5s` TTL), capped at `4` per source IP, evicting single-chunk / oldest entries when full.
  - Per-IP inbound `Init` rate limiter allows `20` verifications per `10s` window (`1024` tracked IPs) and bounds concurrent handshake crypto work to `8` workers.
  - `recentRespCache` (`64` entries, `5s` TTL) caches recent responses bound strictly to the exact source `AddrPort` to prevent UDP reflection amplification.
- **Key Derivation & Zeroization:** `HKDF-SHA384(ikm = ssP384 || ssMLKEM, salt = SHA-384(transcript))` derives independent directional `AES-256-GCM` keys (`quiver-v2-i2r`, `quiver-v2-r2i`). Ephemeral secrets (`ikm`, `prk`, `keyI2R`, `keyR2I`, `ssP384`, `ssMLKEM`) are explicitly cleared with `clear()` after AEAD setup.
- **Seamless Rekey, Key Confirmation & Roaming:**
  - Initiators re-handshake proactively every `50 min` (or after `2^31` packets), keeping previous keys valid for a `30s` grace period (`defaultRekeyGrace`).
  - Inbound replacement sessions are staged as `pendingIn` (`15s` TTL) and promoted only upon receiving the first authenticated packet (WireGuard-style key confirmation), eliminating dropped-`Resp` zombie deadlocks.
  - Sessions expire after `45s` idle on non-dialing sides. `Init` enforces a `±120s` clock-skew window, nonce replay cache (`1024` entries, `5 min` TTL), and `revoked_serials` check.
  - Authenticated RX packets update peer endpoints dynamically for NAT roaming, constrained to the session's address family (`v4` or `v6`).

### 1.6 Linux Data-Plane Offloads & Forwarding

- **Outer UDP Offload (`batch_linux.go`):**
  - TX batches consecutive same-destination, equal-length packets (with an optional shorter tail, up to `64` segments / `65000 B`) via zero-copy scatter-gather `iovec` + `sendmsg` with `UDP_SEGMENT` cmsg; falls back automatically to `sendmmsg` on `EIO`/`EINVAL`/`ENOPROTOOPT`/`EMSGSIZE`.
  - RX enables `UDP_GRO` on the dual-stack socket and parses ancillary `cmsghdr` data without heap allocation, passing zero-copy 3-index sub-slices directly into `PeerPool.recvLoop`.
- **TUN Offload (`tun_linux.go`, `gso_gro.go`):**
  - Negotiates `IFF_VNET_HDR` with `TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6 | TUN_F_USO4 | TUN_F_USO6` (falling back to TSO-only if USO is unavailable).
  - TX splits GSO super-packets in pure Go using a 32B-unrolled, native-endian 64-bit `bits.Add64` checksum routine.
  - RX performs software TCP GRO and `UDP_L4` GRO (when USO is enabled; 64-segment cap, skipping checksum-0 IPv4 UDP packets, pre-filling the un-inverted pseudo-header sum with full coalesced `udpLen` to match Linux `__udp_gso_segment`).
- **Scalable FIB Lookup (`internal/fib`):**
  - Tables with `<= 8` entries per address family use an L1-friendly linear scan; larger tables build per-prefix-length hash maps sorted from longest to shortest prefix (`10.65 ns/op, 0 B/op, 0 allocs/op` at `1,024` overlapping `/24` routes).

---

## 2. Identity, Addressing & mTLS

- **NodeID:** `uint8` in `1..254`.
- **PKI:** `ML-DSA-65` (FIPS 204) Root CA managed by `quiverctl pki`.
  - Node certificate: `DNSNames: ["node-<id>.quiver.internal", "<name>"]`, `URIs: ["spiffe://quiver/node/<id>"]`.
  - Controller certificate: `DNSNames: ["controller.quiver.internal", ...]`, `URIs: ["spiffe://quiver/controller"]`.
- **TLS (Control Plane & HA):** Standard upstream `quic-go` running TLS 1.3 mutual authentication on `:9443/udp` with ALPN multiplexing (`quiver-ctrl-v1` for agents, `quiver-ha-v1` for controller peers) and `CurvePreferences: [SecP384r1MLKEM1024]`. Clients pin the server leaf certificate to `spiffe://quiver/controller` via `VerifyPeerCertificate`. Both control and data planes enforce `revoked_serials`.

---

## 3. Dual-Stack Underlay, Dial Directions & Probing

- **Explicit Dial Direction (`allowed_links`):**
  - Each adjacency is declared explicitly as `{dialer, listener, endpoint?, endpoint_v6?}` so asymmetric relay nodes always initiate outbound connections toward overseas nodes while domestic edges dial the relays' domestic ingress IPs.
  - Private LAN overrides (e.g., `edge-b1 -> edge-b2` over `10.10.0.12:9444`) are specified per link via `endpoint`.
- **Parallel IPv4/IPv6 Underlay:**
  - When both endpoints of a link have IPv6 addresses (`endpoint_v6`), Quiver maintains **independent encrypted sessions** for `v4` and `v6` over the single dual-stack UDP socket.
  - The controller selects a symmetric `active_family` (`"v4"` or `"v6"`) per pair using the PCE cost function and hysteresis.
  - If the active family fails locally, `PeerPool` switches immediately to the healthy alternate family with zero waiting for the controller.
- **Dual-Port Transparent UDP Control Relay:**
  - Relay nodes optionally run a batched, lock-free UDP forwarder (`control_relay`, default `:9443`) forwarding encrypted QUIC control packets to the controller. TLS 1.3 mTLS remains strictly end-to-end.
  - Control sockets set `SO_PRIORITY=6` and `DSCP CS6` (`IP_TOS`/`IPV6_TCLASS = 0xc0`) to prioritize control traffic in Linux `fq` Band 0.
  - Domestic agents configure `controller_addrs` (ordered failover list: primary relay → backup relay → direct fallback).
- **Probing & Failure Correlation:**
  - Every `250 ms` per peer link (both `v4` and `v6` independently; configurable `probe_interval_ms`), transmit `PROBE_REQ` with `ProbeTimeout = 3 × interval` (`750 ms` default).
  - `5` consecutive missed probes (`~1.75–2.0s` default, configurable `MissLimit`) flip the link `DOWN` locally, trigger immediate `backup_path` Fast Reroute (or alternate address-family failover), and send an urgent `link_report` to the controller.
  - **Suspected-Down Node Correlation:** When a node's links are reported down by `≥ 2` distinct neighbors within `10s`, or by `≥ 1` neighbor while its control-plane session is offline (after having been online), the PCE temporarily treats the node as *suspected down* (`15s` TTL, cleared immediately by a live report or re-registration) and shifts traffic off it in one pass, avoiding intermediate "half-dead node" detours while preserving Fail-Static (control-plane disconnect alone with zero down reports never evicts a node).
  - **Graceful Shutdown Auto-Drain:** On `SIGTERM`/`SIGINT`, `quiverd` sends `node_drain` (`drain=true`) to the controller and waits `shutdown_drain_ms` (`500 ms` default; `< 0` disables) before closing sockets so planned restarts shift traffic cleanly with near-zero packet loss. Auto-drain is cleared automatically upon re-registration and never overrides a manual operator drain.
  - `30s` sliding window computes `rtt_p50_ms`, `rtt_p95_ms`, `jitter_ms`, `loss_pct`, `tx_bps`, and `rx_bps`.

---

## 4. Control-Plane Protocol (`quiver-ctrl-v1`)

Runs over a single persistent bidirectional QUIC stream between each Agent and the Controller, framed as:

```text
[ uint32 big-endian length (<= 4 MiB) ][ UTF-8 JSON (encoding/json/v2) Envelope ]
```

```json
{"type":"<msg_type>","payload":{...}}
```

| `type` | Direction | Trigger | Purpose |
| :--- | :---: | :--- | :--- |
| `register` | Agent → Ctrl | Connect/reconnect | Report `node_id`, `name`, `role`, `endpoint`, `prefixes[]`, `version` |
| `register_resp` | Ctrl → Agent | Response | Acceptance, initial `peers[]` (omitted on standby), current `epoch`, `revoked_serials[]`, `ha_role`, `is_leader`, `leader_id`, `term` |
| `peer_sync` | Ctrl → Agent | Topology/family/CRL change | Debounced diff `peers[]` (`endpoint_v6`, `active_family`, `dial`) + `revoked_serials[]` |
| `link_report` | Agent → Ctrl | Every `5s` + link flip | Per-peer per-family metrics (`family`, `up`, `rtt_p50_ms`, `rtt_p95_ms`, `jitter_ms`, `loss_pct`, `tx_bps`, `rx_bps`) |
| `fib_push` | Ctrl → Agent | PCE route change | Monotonic `epoch` + complete prefix entries (`primary_path`, `backup_path`) |
| `fib_ack` | Agent → Ctrl | After FIB apply | Confirms converged `epoch` |
| `node_drain` | Agent → Ctrl / API | Maintenance | Drain or undrain a node (`MsgNodeDrain` on QUIC stream restricted to self: `nd.NodeID == reg.NodeID`) |
| `ha_vote_req` / `ha_vote_resp` | Ctrl ↔ Ctrl | Election (`quiver-ha-v1`) | Priority-weighted quorum election with leader-lease disruption guard |
| `ha_heartbeat` / `ha_heartbeat_resp` | Leader ↔ Peer | Every `heartbeat_ms` (`1500ms`) | Quorum lease renewal, epoch sync, manual drain state replication, and canonical `config_hash` / `peer_config_hashes` drift check |
| `ha_step_down` | Leader → Peers | Shutdown / API | Voluntary leadership handoff without waiting for lease expiry |

- **Authoritative Registration:** When `controller.json` defines `nodes`, unknown `NodeID`s are rejected and static `name`, `role`, `prefixes`, and `endpoint` fields cannot be overwritten by agents.
- **Ordering Guarantee:** `register_resp` is sent on the control stream *before* publishing the session into the controller's active session map, ensuring `peer_sync`/`fib_push` can never overtake `register_resp`.
- **Management API (`http_addr`):** Supports TCP (e.g., `127.0.0.1:9090`) or `unix:///path/to/sock` (`0600`). When `http_auth_token` is set, `/api/topology`, `/api/events`, `/api/history`, `POST /api/nodes/{id}/drain`, `POST /api/ha/stepdown`, and `POST /api/reload` require `Authorization: Bearer <token>` (constant-time check); unauthenticated `GET /healthz` returns only `{"ok": true}`. Standby controllers return `409 Conflict` for drain mutations.

### 4.1 Multi-Controller Quorum HA (`quiver-ha-v1`)

- Shares the existing `:9443/udp` QUIC listener via ALPN multiplexing (`quiver-ha-v1`). Controller peers authenticate with certificates carrying `spiffe://quiver/controller` (regular node certificates are rejected).
- **Quorum:** `(1 + len(peers)) / 2 + 1`. Leaders step down automatically if quorum heartbeats lapse beyond `lease_ms` (`6000ms` default), preventing split-brain.
- **Priority Election & Disruption Guard:** Higher `priority` values wait a shorter election offset after lease expiry so preferred controllers win healthy elections. Voters refuse vote requests while an active leader lease is valid.
- **Hot Standbys:** Standbys accept agent connections, maintain warm link/PCE state for dashboard visibility, and receive replicated `manual_drains` and monotonic `epoch` values via heartbeats, but never advance the global epoch or emit `peer_sync`/`fib_push` until promoted.
- **Advisory Config Hash Drift Detection:** Each controller computes a canonical SHA-256 `config_hash` over cluster-wide static config (`policy`, `nodes`, `allowed_links`, `path_policies`, `revoked_serials` — excluding per-controller listen/HA/auth settings and runtime drain state). Leaders and standbys exchange `config_hash` on every heartbeat (with leaders relaying fresh `peer_config_hashes` so standbys also detect sibling drift). Mismatches trigger edge-triggered warnings and set `config_drift: true` in `/api/topology` and the dashboard without blocking heartbeats or quorum during rolling reloads.
- **Multi-Controller Agents:** Agents accept `controllers` (one entry per **controller instance**, where `addrs` lists redundant paths such as primary relay, backup relay, or direct access to reach that same controller) and `control_relays` (multiple transparent UDP relay listeners), connecting concurrently to all controllers simultaneously while fanning out urgent link notifications and graceful-shutdown drains.

---

## 5. Path Computation Engine (PCE)

### 5.1 Hard Constraints

- Directed link `(u, v)` is usable only if neither reported direction is `DOWN` (OR-logic for unidirectional failures) and `max(loss_uv, loss_vu) <= max_loss_pct` (default `10%`).
- Intermediate transit node `m` must satisfy:
  - `m.drain == false` and `m.no_transit == false`.
  - If `src.role == "oversea"` and `dst.role == "oversea"`, `m.role` must be `"oversea"` (prevents overseas traffic from hair-pinning through domestic/relay nodes).
  - If `src.role == "domestic"` and `dst.role == "domestic"`, `m.role` must be `"domestic"` (or `"relay"` only if no domestic path exists).
- **Strict Standby Precedence (`standby: true`):** Transit nodes marked `standby` are selected strictly via a 4-tier cascade:
  1. Non-standby nodes, enforcing `max_loss_pct`
  2. Non-standby nodes, relaxing `max_loss_pct`
  3. Allowing standby nodes, enforcing `max_loss_pct`
  4. Allowing standby nodes, relaxing `max_loss_pct`
- **SR-TE Waypoint & Avoidance (`path_policies`):** Symmetric per-pair constraints `{src_node, dst_node, via[], avoid[], mode: "prefer" | "strict"}`:
  - `via` pins ordered intermediate waypoints (total path length strictly bounded to `MaxHops = 4`).
  - `avoid` excludes specified intermediate nodes for that pair.
  - `mode: "prefer"` (default) tries `via + avoid` → relaxes `via` while keeping `avoid` → relaxes both, staying within non-standby tiers before touching `standby` relays.
  - `mode: "strict"` requires every installed primary and backup path to satisfy both `via` and `avoid`.

### 5.2 Cost Function & Flat-Array Hop-DP

For each directed link `(u, v)` on address family `f`:

```text
cost(u, v) = max(p50_uv, p50_vu)
           + tail_weight   * max(0, max(p95_uv - p50_uv, p95_vu - p50_vu))
           + jitter_weight * max(jitter_uv, jitter_vu)
           + loss_weight   * max(loss_uv, loss_vu)
           + quota_penalty(v)                // applied when v is a transit node
           + load_weight   * maxUtil(u, v)   // utilization ratio vs max_transit_bps
```

Default weights: `tail_weight = 0.5`, `jitter_weight = 1.0`, `loss_weight = 50.0`, `max_loss_pct = 10.0`, `load_weight = 20.0`.

- `ComputeAll` precomputes flat `[256]` node arrays and sorted adjacency/lookup matrices once per tick and executes zero-allocation single-source bounded hop-DP (`MaxHops=4`) memoized per source across destinations and backup exclusion keys.
- Canonical pair `(a, b)` with `a < b` installs the primary path on `a -> b` and its exact reverse on `b -> a` for guaranteed bidirectional symmetry.
- `backup_path` excludes all intermediate nodes of `primary_path` (other than mandatory `strict` waypoints), falling back to excluding only the first hop if strictly disjoint transit does not exist.

### 5.3 Anti-Flapping State Machine

- **Broken path** (link down, node drained, or `loss > max_loss_pct`): switch **immediately**.
- **Hold-down** (`60s` default): suppress non-failure switches immediately after a prior switch.
- **Hysteresis + confirmation**: non-failure switch requires `newCost <= currentCost * (1 - hysteresis_ratio)` (`0.30` default; `0.15` recommended for dual-stack tuning) continuously for `degrade_confirm` (`30s` default).
- Every switch emits a structured `RouteEvent` with a human-readable `reason`.

---

## 6. Failure Modes & Deployment Model

- **Controller Offline (Fail-Static):** Agents persist every `fib_push` atomically to `fib_cache.json`. During controller outages, agents continue forwarding from cache and execute local Fast Reroute onto `backup_path` or alternate address family when a direct peer drops.
- **Controller Warmup & Monotonic Epochs:** `warmup_sec` (`15s` default) defers initial `fib_push` until active agents have registered and reported initial link state. Initial controller `epoch` is seeded from `time.Now().UnixMilli()` so FIB pushes remain strictly monotonic across restarts.
- **Underlay Isolation:** Default deployment runs in the `default` VRF on isolated overlay subnets (`10.200.0.0/16` & `fd20:200::/32`). Relay nodes create no TUN device and touch no kernel routes. Agents support optional `fwmark` (`SO_MARK`) for policy-routing takeover without adding a second VRF.
