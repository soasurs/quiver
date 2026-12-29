# Production Deployment Guide

## 1. PKI Provisioning (Offline CA)

Generate the `ML-DSA-65` Root CA on a trusted offline machine and issue leaf certificates for the controller and every node:

```bash
quiverctl pki init --out ./pki
quiverctl pki issue-controller --ca-dir ./pki --out ./pki \
  --dns controller.quiver.internal --ip 127.0.0.1,203.0.113.12

quiverctl pki issue-node --ca-dir ./pki --out ./pki --id 1   --name edge-a1
quiverctl pki issue-node --ca-dir ./pki --out ./pki --id 101 --name relay-1
quiverctl pki issue-node --ca-dir ./pki --out ./pki --id 11  --name edge-b1
```

Record each printed `serial=` (or inspect later with `quiverctl pki serial --cert <path>`). **Never deploy `ca.key` to any server.**

## 2. Firewall Ports

| Component | Port | Protocol | Direction | Purpose |
| :--- | :--- | :--- | :--- | :--- |
| `quiver-ctrl` | `9443` | UDP (v4/v6) | Inbound | QUIC mTLS control plane |
| `quiver-ctrl` | `9090` | TCP (`127.0.0.1`) or `unix://` | Local only | Inspection & drain API (protect with `http_auth_token`) |
| `quiverd` (listener) | `9444` | UDP (v4/v6) | Inbound | Encrypted AEAD data plane |
| `quiverd` (`control_relay`) | `9443` | UDP | Inbound | Optional transparent UDP control relay to controller |
| `quiverd` (`port_forwards`) | custom | TCP/UDP | Inbound | Optional user-configured listeners |

## 3. Least-Privilege Users & Permissions

Create dedicated non-login system users:

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin quiver
# On the controller host only:
sudo useradd --system --no-create-home --shell /usr/sbin/nologin quiver-ctrl
```

### Dedicated Agent Host (Edge or Relay)

```bash
sudo install -d -o root -g quiver -m 0750 /etc/quiver
sudo chown root:quiver /etc/quiver/agent.json && sudo chmod 0640 /etc/quiver/agent.json
sudo chown root:quiver /etc/quiver/ca.pem /etc/quiver/<host>.pem && sudo chmod 0644 /etc/quiver/ca.pem /etc/quiver/<host>.pem
sudo chown quiver:quiver /etc/quiver/<host>.key && sudo chmod 0600 /etc/quiver/<host>.key
# Edge hosts only (FIB persistence):
sudo install -d -o quiver -g quiver -m 0750 /var/lib/quiver
```

### Co-located Controller + Edge Agent Host

Isolate `quiver-ctrl` and `quiverd` so the agent cannot read `controller.json` (which contains `http_auth_token`) or `controller.key`:

```bash
sudo chown root:root /etc/quiver && sudo chmod 0751 /etc/quiver
sudo chown root:root /etc/quiver/ca.pem /etc/quiver/controller.pem /etc/quiver/<host>.pem
sudo chmod 0644 /etc/quiver/ca.pem /etc/quiver/controller.pem /etc/quiver/<host>.pem
sudo chown root:quiver-ctrl /etc/quiver/controller.json && sudo chmod 0640 /etc/quiver/controller.json
sudo chown quiver-ctrl:quiver-ctrl /etc/quiver/controller.key && sudo chmod 0600 /etc/quiver/controller.key
sudo chown root:quiver /etc/quiver/agent.json && sudo chmod 0640 /etc/quiver/agent.json
sudo chown quiver:quiver /etc/quiver/<host>.key && sudo chmod 0600 /etc/quiver/<host>.key
sudo install -d -o quiver -g quiver -m 0750 /var/lib/quiver
```

Install the matching hardened systemd unit from [deploy/example/](../deploy/example/):
- Controller: `quiver-ctrl.service` (`User=quiver-ctrl`, empty `CapabilityBoundingSet=`, `PrivateDevices=yes`)
- Edge agent: `quiverd.service` (`User=quiver`, `CAP_NET_ADMIN` only, `ReadWritePaths=/var/lib/quiver`)
- Relay-only agent: `quiverd-relay.service` (`User=quiver`, empty `CapabilityBoundingSet=`, `PrivateDevices=yes`)

Generate a strong API token for `controller.json`:

```bash
openssl rand -hex 32
```

When run locally as root, `quiverctl` automatically reads `http_auth_token` from `/etc/quiver/controller.json`. For remote or unprivileged use, pass `--token` or set `QUIVER_API_TOKEN`.

### Embedded Web Dashboard

`quiver-ctrl` serves a built-in zero-framework web dashboard directly on `http_addr` (no external CDN, no npm build step). Access it safely over SSH port forwarding:

```bash
ssh -L 9090:127.0.0.1:9090 <controller-host>
# Open http://127.0.0.1:9090 and enter http_auth_token (stored only in sessionStorage)
```

The dashboard visualizes the interactive role-layered topology, active IPv4/IPv6 underlay links, SR-TE primary/backup paths with hop-by-hop cost breakdowns, 1-hour in-memory trends (`/api/history`), event timeline, and confirmed node drain/undrain controls. All `/api/*` endpoints remain protected by `http_auth_token`.

## 4. MTU Sizing & Real-PMTU Verification

Quiver adds **`64 B`** overhead over IPv4 and **`84 B`** over IPv6 (`MaxPlaintextSize = 1380 B`, max inner IP `1372 B`).

Some cloud VPC gateways advertise `eth0` MTU `1500` while silently clamping or fragmenting packets above **`1464 B`** (check `/proc/sys/net/ipv6/conf/<nic>/mtu` and verify with DF UDP probes + `tcpdump -vv` on the receiver).

- Keep `tun.mtu: 1300` if underlay PMTU is unknown or `< 1450 B`.
- Raise `tun.mtu: 1360` only after confirming every underlay link passes `1464 B` unfragmented (`1360 + 84 = 1444 B` outer IPv6, `1360 + 64 = 1424 B` outer IPv4).
- Verify end-to-end inside `qv0`:
  ```bash
  ping -4 -M do -c 3 -s 1332 <peer-overlay-v4>   # 1360 B inner IPv4
  ping -6 -M do -c 3 -s 1312 <peer-overlay-v6>   # 1360 B inner IPv6
  ```

## 5. Linux Kernel Tuning

- **Congestion control & qdisc**:
  - Enable `bbr` + `fq` on every edge node that terminates TCP (including nodes running TCP `port_forwards`):
    ```ini
    net.core.default_qdisc = fq
    net.ipv4.tcp_congestion_control = bbr
    net.core.rmem_max = 16777216
    net.core.wmem_max = 16777216
    ```
  - Because Quiver multiplexes peer traffic over a single `:9444/udp` 5-tuple with `sendmmsg(64)` / `UDP_SEGMENT`, raise `fq`'s per-flow packet limit on the physical NIC (default `100` packets can cause burst tail drops on multi-queue `mq` setups):
    ```bash
    tc qdisc replace dev eth0 root mq
    tc qdisc replace dev eth0 parent 1:1 fq flow_limit 2000
    tc qdisc replace dev eth0 parent 1:2 fq flow_limit 2000
    ```
  - Pure relay nodes (`tun.enabled=false`) do not terminate TCP and work well with `fq_codel`.

## 6. Hot Reload, Controller HA & Revocation

- **Zero-downtime hot reload**:
  - `quiver-ctrl` supports `systemctl reload quiver-ctrl` (`SIGHUP`) or `quiverctl reload` (`POST /api/reload`) to atomically reload TLS certificates, `revoked_serials`, `http_auth_token`, PCE policy, `nodes`, `allowed_links`, and `path_policies` while preserving runtime drain flags and unaffected agent sessions. Removed or revoked node sessions are torn down immediately.
  - `quiverd` supports `systemctl reload quiverd` (`SIGHUP`) to atomically rotate CA/leaf certificates, `revoked_serials`, controller addresses, `shutdown_drain_ms`, and `port_forwards` (diff-reconciled: unchanged listeners stay bound without dropping connections, target/limit changes apply in place, and bind failures roll back cleanly) without interrupting active data-plane tunnels.
- **Multi-controller HA (recommended: 3 controllers)**:
  - No additional firewall ports are required — peer traffic shares `:9443/udp` via `quiver-ha-v1` ALPN.
  - Enable `ha` in `/etc/quiver/controller.json` on all three controllers with unique `id`, descending `priority` (e.g., `100`, `80`, `60`), and mutual `peers` lists.
  - Ensure each controller host has `controller.pem` (carrying `DNS:controller.quiver.internal` and `URI:spiffe://quiver/controller`), `controller.key` (`0600` owned by `quiver-ctrl`), and the `0751` `/etc/quiver` cross-user layout above.
  - Configure `control_relays` on relay nodes (one port per controller) and `controllers` on domestic edges (one group per **controller instance**, with `addrs` listing redundant paths — primary relay, backup relay, or direct — to that same controller) so every edge maintains concurrent sessions to all controllers simultaneously.
  - Trigger a controlled leadership handoff before maintenance with `POST /api/ha/stepdown` (authenticated).
  - Controllers exchange canonical SHA-256 `config_hash` digests over `policy`, `nodes`, `allowed_links`, `path_policies`, and `revoked_serials` on HA heartbeats. Drift is advisory (safe for rolling reloads) and surfaces as `ha.config_drift` in `/api/topology`, warning logs, and the dashboard badge/inspector until all peers align.
- **Rolling upgrades**: Drain or restart in waves so backup/standby paths carry traffic:
  1. Optional: `quiverctl drain --id <node> --reason "upgrade"`
  2. Atomically replace binary: `sudo install -m 0755 quiverd.new /usr/local/bin/quiverd && sudo systemctl restart quiverd`
  3. Confirm node returns online in `quiverctl topology`, then `quiverctl undrain --id <node>`.
- **Certificate revocation**:
  1. `quiverctl pki serial --cert /path/to/compromised.pem`
  2. Add the serial to `revoked_serials` in `/etc/quiver/controller.json` and run `quiverctl reload` (or `systemctl reload quiver-ctrl`).
  3. Active control and data-plane sessions presenting that certificate are rejected and torn down immediately, and updated CRLs are pushed to remaining agents via `peer_sync`.
