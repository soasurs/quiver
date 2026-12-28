# Quiver

A lightweight, source-routed SDN overlay built in Go (`1.27+`) with a **post-quantum AEAD-over-UDP data plane**, **upstream QUIC mTLS control plane**, **dual-stack IPv4/IPv6 parallel underlays**, and a centralized **SR-TE Path Computation Engine (PCE)**.

Quiver is designed for multi-region networks that need explicit hop-by-hop routing, asymmetric relay topologies, fast failover, and multi-gigabit Linux performance in a single dependency-light binary.

## Key Features

- **Post-Quantum Security** — `ML-DSA-65` (FIPS 204) root CA and node identity certificates bound via SPIFFE URI SANs; `P-384 ECDH + ML-KEM-1024` (FIPS 203) hybrid key exchange on the data plane; `SecP384r1MLKEM1024` TLS 1.3 mTLS on the control plane; directional `AES-256-GCM` with 2048-bit anti-replay windows, seamless `50 min` / $2^{31}$-packet rekeying, ephemeral secret zeroization, and real-time `revoked_serials` push.
- **High-Throughput Linux Data Plane** — Outer UDP `UDP_SEGMENT` scatter-gather GSO and `UDP_GRO` zero-copy RX, `IFF_VNET_HDR` TUN offload (`TSO4`/`TSO6`/`USO4`/`USO6` plus pure-Go software TCP & `UDP_L4` GRO), 64-bit native-endian checksums, zero-allocation batch hot path, and zero-TUN in-place relay forwarding.
- **Intelligent SR-TE & Dual-Stack Routing** — Centralized flat-array hop-DP PCE (`MaxHops=4`) computing symmetric primary paths and node-disjoint backups using latency, tail latency (P95−P50), jitter, loss, quota, and link load. Supports strict 4-tier `standby` precedence, per-pair `via`/`avoid` policies (`prefer`/`strict`), parallel IPv4/IPv6 sessions with hysteresis-based `active_family` selection, graceful shutdown auto-drain (`<100ms` planned cutover), multi-neighbor suspected-down node correlation, and Fail-Static local Fast Reroute (`~1.75–2.0s` default at `250ms` probes).
- **Practical Operations & Defense-in-Depth** — Explicit asymmetric dial directions (`allowed_links`), transparent end-to-end encrypted UDP `control_relay` / `control_relays`, **3-controller quorum HA** over multiplexed `:9443/udp` (`quiver-ha-v1` ALPN), **zero-downtime hot reload** (`SIGHUP` / `POST /api/reload`), built-in TCP (`splice`) / UDP (`recvmmsg`/`sendmmsg`, LRU-capped) port forwarding, per-IP handshake rate limiting and bounded reassembly, strict controller authorization, Bearer-token / `unix://` API auth, and least-privilege systemd units.

## Architecture

```mermaid
flowchart LR
  subgraph CtrlPlane["Control Plane (:9443/udp QUIC mTLS, :9090 or unix://)"]
    CTRL["quiver-ctrl (PCE + API)"]
    CLI["quiverctl"]
    CLI -->|"Bearer / Unix 0600"| CTRL
  end

  subgraph DataPlane["Data Plane (:9444/udp PQ AEAD)"]
    EA["edge-b1 (domestic, TUN qv0)"]
    RL["relay-1 (zero-TUN, UDP ctrl relay)"]
    EB["edge-a1 (oversea, TUN qv0, v4/v6)"]
    EC["edge-a2 (oversea, TUN qv0, v4/v6)"]

    EA <-->|"AEAD (v4)"| RL
    RL <-->|"AEAD (v4)"| EB
    EB <-->|"AEAD (v4 + v6 parallel)"| EC
  end

  EA -.->|"QUIC mTLS via UDP relay"| RL
  RL -.->|"transparent UDP :9443"| CTRL
  EB -.->|"QUIC mTLS :9443"| CTRL
  EC -.->|"QUIC mTLS :9443"| CTRL
```

## Components

| Binary | Role |
| :--- | :--- |
| `cmd/quiver-ctrl` | Controller daemon: QUIC mTLS (`ML-DSA-65` + `SecP384r1MLKEM1024`), flat-array hop-DP PCE, debounced diff `PeerSync`, revocation push, embedded zero-framework Web Dashboard, and authenticated HTTP/Unix inspection & drain API. |
| `cmd/quiverd` | Agent daemon: runs in **Edge** mode (TUN `qv0`, source routing, ICMP/ICMPv6 PTB, optional TCP/UDP `port_forwards`) or **Relay** mode (zero-TUN in-place forwarding, optional transparent UDP `control_relay`). |
| `cmd/quiverctl` | Operator CLI: `ML-DSA-65` PKI init/issuance/serial lookup, topology/event inspection, and node drain/undrain. |

## Performance Snapshot

Measured on a 12 vCPU OrbStack Linux VM (`linux/arm64`, Kernel `7.3.7`, MTU `1300`, commit `0f990d4`). Full methodology, revision history, and control-plane scaling data are in [docs/BENCHMARK.md](./docs/BENCHMARK.md).

| Workload | Result | Notes |
| :--- | ---: | :--- |
| 1-hop Direct TCP (1-stream / 4-stream) | **`7,932 / 8,152 Mbps`** | **`3.33× / 3.36×`** Linux kernel WireGuard (`2,382 / 2,425 Mbps`) |
| 1-hop Direct UDP `-b 0 -w 4M` (1s / 2s) | **`7,939 / 9,560 Mbps`** | Receiver TUN writes cut `12.5×` via `UDP_L4` GRO (`31.5k pps`) |
| 2-hop Zero-TUN Relay TCP (1s / 4s) | **`5,810 / 7,492 Mbps`** | Relay CPU `39.1%` (`sys 8.2%`) on 1-stream |
| Port-Forward + 2-hop Relay TCP (4-stream) | **`8,424 Mbps`** | `0` IP/TCP/UDP checksum errors |
| PCE `ComputeAll` @ `N = 254` (max `uint8`) | **`20.60 ms`** | `13.28 MB` alloc (`2.06%` of 1s tick) |
| Controller failover P99 @ `N = 254` | **`28.3 ms`** | Concurrent mTLS QUIC with `0` races |

## Requirements

- **Build**: Go `1.27+` (`CGO_ENABLED=0` static binaries supported).
- **Runtime**: Linux recommended. Advanced offloads negotiate automatically with graceful fallback on older kernels:
  - Kernel `4.18+`: `UDP_SEGMENT` (TX GSO)
  - Kernel `5.0+`: `UDP_GRO` (RX GRO)
  - Kernel `6.2+`: TUN `IFF_VNET_HDR` `UDP_L4` GRO/USO (`TSO4`/`TSO6` supported on older kernels)
- Non-Linux platforms build and pass unit tests using the in-memory TUN and standard UDP fallback paths.

## Build & Test

```bash
go vet ./...
go test -race -count=1 ./...

# Cross-compile static Linux amd64 binaries
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/ ./cmd/...
```

## Quickstart

### 1. Initialize PKI (run offline)

```bash
./bin/quiverctl pki init --out ./pki
./bin/quiverctl pki issue-controller --ca-dir ./pki --out ./pki \
  --dns controller.quiver.internal --ip 127.0.0.1,203.0.113.12

./bin/quiverctl pki issue-node --ca-dir ./pki --out ./pki --id 1   --name edge-a1
./bin/quiverctl pki issue-node --ca-dir ./pki --out ./pki --id 2   --name edge-a2
./bin/quiverctl pki issue-node --ca-dir ./pki --out ./pki --id 3   --name edge-a3
./bin/quiverctl pki issue-node --ca-dir ./pki --out ./pki --id 11  --name edge-b1
./bin/quiverctl pki issue-node --ca-dir ./pki --out ./pki --id 12  --name edge-b2
./bin/quiverctl pki issue-node --ca-dir ./pki --out ./pki --id 101 --name relay-1
./bin/quiverctl pki issue-node --ca-dir ./pki --out ./pki --id 102 --name relay-2
```

Copy only `ca.pem` plus each host's own leaf `.pem` and `.key` (`0600`) to production servers. Keep `ca.key` offline.

### 2. Start the Controller

Copy [deploy/example/controller.json](./deploy/example/controller.json) to `/etc/quiver/controller.json`, set a strong random `http_auth_token` (e.g., `openssl rand -hex 32`), and run:

```bash
quiver-ctrl -config /etc/quiver/controller.json
```

### 3. Start Relay & Edge Agents

Use [deploy/example/agent-relay.json](./deploy/example/agent-relay.json) on relay nodes and [deploy/example/agent-edge.json](./deploy/example/agent-edge.json) on edge nodes:

```bash
quiverd -config /etc/quiver/agent.json
```

Hardened systemd unit files are provided in [deploy/example/](./deploy/example/) (`quiver-ctrl.service`, `quiverd.service`, `quiverd-relay.service`). See [docs/DEPLOYMENT.md](./docs/DEPLOYMENT.md) for user isolation, file permissions, MTU sizing, and Linux kernel tuning.

### 4. Inspect & Operate

```bash
# Auto-loads http_auth_token from /etc/quiver/controller.json when run locally as a privileged user;
# otherwise pass --token or set QUIVER_API_TOKEN.
quiverctl topology --api http://127.0.0.1:9090
quiverctl events   --api http://127.0.0.1:9090
quiverctl drain    --api http://127.0.0.1:9090 --id 101 --reason "maintenance"
quiverctl undrain  --api http://127.0.0.1:9090 --id 101
quiverctl reload   --api http://127.0.0.1:9090

# Print canonical hex serial of a certificate for revocation
quiverctl pki serial --cert ./pki/relay-1.pem

# Unix domain socket API is also supported
quiverctl topology --api unix:///run/quiver/ctrl.sock
```

## Documentation

| Document | Description |
| :--- | :--- |
| [docs/SPEC.md](./docs/SPEC.md) | Wire format, dual-stack underlay, control-plane protocol, PCE algorithm, and failure model |
| [docs/DEPLOYMENT.md](./docs/DEPLOYMENT.md) | Production deployment, least-privilege sandboxing, PMTU/MTU sizing, kernel tuning, and revocation |
| [docs/BENCHMARK.md](./docs/BENCHMARK.md) | Data-plane throughput, CPU/PPS breakdowns, kernel WireGuard comparison, and control-plane scaling |
| [SECURITY.md](./SECURITY.md) | Cryptographic design, trust boundaries, DoS limits, revocation, and known limitations |
| [deploy/example/](./deploy/example/) | Example configs and hardened systemd units for controller, edge, and relay nodes |

## License

Licensed under the [Apache License, Version 2.0](./LICENSE).
