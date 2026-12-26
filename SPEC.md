# Quiver Protocol & Control-Plane Specification (`quiver-v2`)

Quiver is a lightweight, source-routed SDN overlay powered by a **post-quantum AEAD-over-UDP data plane** (`ML-DSA-65` + `P-384 ECDH + ML-KEM-1024` + `HKDF-SHA384` + `AES-256-GCM`), **standard upstream QUIC** (`TLS 1.3 mTLS` with `SecP384r1MLKEM1024`) for the control plane, and a centralized Path Computation Engine (PCE).

## 1. Data-Plane Wire Format

All data-plane frames traverse **unreliable, encrypted UDP datagrams** (`28B` overhead: `[4B SessionID][8B Counter][Ciphertext][16B GCM Tag]`, no ACK, no outer congestion control, zero fork). Each packet carries a Quiver frame inside the AEAD plaintext:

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
- **Transit (Relay or intermediate Edge):** Verifies `HopIdx < HopCnt - 1`, decrements `TTL`, increments `HopIdx`, and forwards in-place to `Path[HopIdx]` without touching the kernel routing table or conntrack.
- **Egress (Edge):** When `HopIdx == HopCnt - 1` and `Path[HopIdx] == localNodeID`, strips the 8-byte header and writes the inner IP packet to the local TUN device.

### 1.3 `PROBE_REQ` / `PROBE_RESP` Frame (13 Bytes)

```text
+---------------+-------------------+---------------------------+
| Ver(4)|Typ(4) |    Seq (uint32)   |  SendMonoNS (int64 BE)    |
+---------------+-------------------+---------------------------+
```

Probes share the exact same QUIC Datagram path as `DATA` frames so measured RTT/loss reflects real forwarding queues.

### 1.4 MTU, Replay Protection & Packet Too Big

- Recommended TUN MTU: `1300` bytes. `MaxPlaintextSize` is `1380` bytes (`1380B + 28B AEAD + 28B IP/UDP = 1436B <= 1452B` WAN/PPPoE MTU).
- **Anti-Replay:** Each direction maintains a 2048-bit sliding replay window committed strictly after `AES-256-GCM` authentication succeeds.
- If `SendData` returns `*transport.DatagramTooLargeError`, the ingress Edge computes `effectiveMTU = max(maxPayload - 8, 576/1280)` and injects a valid ICMPv4 Type 3 Code 4 or ICMPv6 Type 2 `Packet Too Big` back into the local TUN interface.

### 1.5 Post-Quantum Session Handshake & Rekeying

- **Hybrid Key Exchange:** `P-384 ECDH` + `ML-KEM-1024` (FIPS 203), mutually authenticated with `ML-DSA-65` (FIPS 204) X.509 certificates.
- **Chunked MTU-Safe Framing:** Handshake packets (`SessionID == 0`, magic `0x51 0x02`) are split into `<= 1100B` UDP chunks with bounded reassembly (`64` pending handshakes, `5s` TTL) to avoid IP fragmentation.
- **Key Derivation:** `HKDF-SHA384(ikm = ssP384 || ssMLKEM, salt = SHA-384(transcript))` derives independent directional `AES-256-GCM` keys (`quiver-v2-i2r`, `quiver-v2-r2i`).
- **Seamless Rekey & Roaming:** Initiators re-handshake proactively every `50 min` (or after `2^31` packets) keeping previous keys active for a `60s` grace period; `Init` checks a `±120s` clock-skew window and nonce replay cache. Authenticated RX packets update peer endpoint addresses dynamically for NAT roaming.

---

## 2. Identity, Addressing & mTLS

- **NodeID:** `uint8` in `1..254` (e.g., `edge-a1=1`, `edge-a2=2`, `edge-a3=3`, `edge-b1=11`, `edge-b2=12`, `relay-1=101`, `relay-2=102`).
- **PKI:** `ML-DSA-65` (FIPS 204) Root CA managed by `quiverctl pki`.
  - Node certificate: `DNSNames: ["node-<id>.quiver.internal", "<name>"]`, `URIs: ["spiffe://quiver/node/<id>"]`.
  - Controller certificate: `DNSNames: ["controller.quiver.internal", ...]`, `URIs: ["spiffe://quiver/controller"]`.
- **TLS (Control Plane):** Standard upstream `quic-go` running TLS 1.3 mutual authentication (`quiver-ctrl-v1`) with `CurvePreferences: [SecP384r1MLKEM1024]`. Peers extract `NodeID` strictly from the verified certificate URI SAN.

---

## 3. Peer Session & Liveness Probing

- **Explicit Dial Direction (`allowed_links`):**
  - Each adjacency is declared explicitly as `{dialer, listener, endpoint?}` so asymmetric ingress/egress relay nodes (such as `relay-1`/`relay-2`) always initiate outbound connections toward overseas nodes while domestic edges dial the relays' domestic ingress IPs.
  - Private LAN overrides (e.g., `edge-b1 -> edge-b2` over `10.10.0.12:9444`) are specified per link via `endpoint`.
- **Dual-Port Transparent UDP Control Relay:**
  - Relay nodes optionally run a stateless/session-tracked UDP forwarder (`control_relay`, default `:9443`) forwarding encrypted QUIC control packets to the overseas controller (e.g., `edge-a2:9443`). TLS 1.3 mTLS remains strictly end-to-end.
  - Domestic agents configure `controller_addrs` (ordered failover list: primary relay → backup relay → direct fallback).
- **Probing:** Every `500ms` per connected peer, transmit `PROBE_REQ`.
  - `3` consecutive missed probes (`~1.5s`) flip the link to `DOWN` locally and trigger immediate `backup_path` Fast Reroute plus an urgent `link_report` to the Controller.
  - `30s` sliding window calculates `rtt_p50_ms`, `rtt_p95_ms`, `jitter_ms`, `loss_pct`, `tx_bps`, and `rx_bps`.

---

## 4. Control-Plane Protocol (`quiver-ctrl-v1`)

Runs over a single persistent bidirectional QUIC stream between each Agent and the Controller. Every message is framed as:

```text
[ uint32 big-endian length (<= 4 MiB) ][ UTF-8 JSON (encoding/json/v2) Envelope ]
```

```json
{"type":"<msg_type>","payload":{...}}
```

| `type` | Direction | Trigger | Purpose |
| :--- | :---: | :--- | :--- |
| `register` | Agent → Ctrl | Connect/reconnect | Report `node_id`, `name`, `role`, `endpoint`, `prefixes[]`, `version` |
| `register_resp` | Ctrl → Agent | Response | Acceptance, initial `peers[]`, current `epoch` |
| `peer_sync` | Ctrl → Agent | Topology change | Full peer list with deterministic `dial` flag |
| `link_report` | Agent → Ctrl | Every `5s` + link flip | Per-peer metrics (`up`, `rtt_p50_ms`, `rtt_p95_ms`, `jitter_ms`, `loss_pct`, `tx_bps`, `rx_bps`) |
| `fib_push` | Ctrl → Agent | PCE route change | Monotonic `epoch` + complete prefix entries (`primary_path`, `backup_path`) |
| `fib_ack` | Agent → Ctrl | After FIB apply | Confirms converged `epoch` |
| `node_drain` | Ctrl / API | Maintenance | Drain or undrain a node smoothly |

---

## 5. Path Computation Engine (PCE)

### 5.1 Hard Constraints

- Link `(u, v)` is usable only if neither reported direction is `DOWN` (OR-logic for unidirectional failures) and `max(loss_uv, loss_vu) <= max_loss_pct` (default `10%`).
- Intermediate transit node `m` must satisfy:
  - `m.drain == false` and `m.no_transit == false` (e.g., `edge-b2` sets `no_transit: true`).
  - If `src.role == "oversea"` and `dst.role == "oversea"`, `m.role` must be `"oversea"` (prevents overseas traffic from hair-pinning through domestic/relay nodes).
  - If `src.role == "domestic"` and `dst.role == "domestic"`, `m.role` must be `"domestic"` (or `"relay"` only if no domestic path exists).
- Domestic nodes do not peer directly with overseas nodes; traffic is therefore guaranteed to traverse relay nodes (`relay-1` / `relay-2`).
- **Strict Standby Precedence (`standby: true`):** Transit nodes marked `standby` are selected strictly via a 4-tier cascade so transient packet loss on primary relays never spills onto standby nodes:
  1. Non-standby nodes, enforcing `max_loss_pct`
  2. Non-standby nodes, relaxing `max_loss_pct`
  3. Allowing standby nodes, enforcing `max_loss_pct` (only when all non-standby paths are down/drained/unreachable)
  4. Allowing standby nodes, relaxing `max_loss_pct` (last resort)
- **SR-TE Waypoint & Avoidance (`path_policies`):** Optional per-pair constraints `{src_node, dst_node, via[], avoid[], mode: "prefer" | "strict"}` normalized symmetrically to canonical pair `(a < b)` (reversing `via` when `src_node > dst_node`).
  - `via` pins ordered intermediate transit waypoints (at most `MaxHops - 1 = 3` waypoints; total path length is strictly bounded to `MaxHops = 4`).
  - `avoid` excludes specified intermediate nodes for that pair.
  - `mode: "prefer"` (default) tries `via + avoid` → relaxes `via` while keeping `avoid` → relaxes both, staying within non-standby tiers before touching `standby` relays.
  - `mode: "strict"` requires every installed primary and backup path to satisfy both `via` and `avoid` (dropping the route if no compliant path exists). Backup calculation excludes primary intermediates other than mandatory `strict` waypoints.

### 5.2 Cost Function & Node-Disjoint Backup

For each directed edge `u -> v`:

```text
cost(u, v) = max(rtt_uv, rtt_vu)
           + loss_weight * max(loss_uv, loss_vu)
           + quota_penalty(v)            // applied when v is a transit node
           + load_weight * maxUtil(u, v) // utilization ratio against max_transit_bps
```

- Canonical pair `(a, b)` with `a < b` runs Dijkstra once to obtain `primary_path`. The exact reverse path is installed on `b -> a` for guaranteed bidirectional symmetry.
- `backup_path` runs Dijkstra again with all intermediate nodes of `primary_path` removed (falling back to removing only the first hop if strictly disjoint transit does not exist).

### 5.3 Anti-Flapping State Machine

- **Broken path** (link down, node drained, or `loss > max_loss_pct`): switch **immediately**.
- **Hold-down** (`60s` default): suppress non-failure switches immediately after a prior switch.
- **Hysteresis + confirmation**: non-failure switch requires `newCost <= currentCost * (1 - 0.30)` continuously for `degrade_confirm` (`30s` default).
- Every switch emits a structured `RouteEvent` with a human-readable `reason`.

---

## 6. Failure Modes & Deployment Model

- **Controller Offline (Fail-Static):** Agents persist every `fib_push` atomically to `fib_cache.json`. During controller outages, agents continue forwarding from cache and execute local `<1.5s` Fast Reroute onto `backup_path` when a direct peer drops.
- **Controller Warmup & Monotonic Epochs:** After controller startup, `warmup_sec` (`15s` default) defers initial `fib_push` until active agents have registered and reported initial link state. Initial controller `epoch` is seeded from `time.Now().UnixMilli()` so FIB pushes remain strictly monotonic across controller restarts without resetting agents.
- **Underlay Isolation:** Default deployment runs in the `default` VRF on isolated overlay subnets (`10.200.0.0/16` & `fd20:200::/32`). Relay nodes create no TUN device and touch no kernel routes. Agents support optional `fwmark` (`SO_MARK`) for future policy-routing takeover without adding a second VRF.
