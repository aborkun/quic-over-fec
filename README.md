# quic-over-fec

> **Experimental Prototype — Not for Production Use**
>
> `quic-over-fec` is an **experimental** transport-layer research prototype and benchmark harness built directly on top of **[AFK-in-RL/tsubasa](https://github.com/AFK-in-RL/tsubasa)** and **[quic-go](https://github.com/quic-go/quic-go)**. It is a point-to-point stream/datagram transport experiment over bare UDP designed solely to measure and study the performance trade-offs of layering loss-tolerant QUIC over proactive Dual-Lane Cauchy MDS FEC under heavy packet loss. It is **not** a production tunnel, VPN, or proxy, and makes no wire-stability guarantees.

---

## Relationship to `AFK-in-RL/tsubasa`

This repository is heavily derived from **[AFK-in-RL/tsubasa](https://github.com/AFK-in-RL/tsubasa)** (licensed under `PolyForm-Noncommercial-1.0.0`; see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE)). The entire outer transport foundation — X25519 + PSK + ML-KEM-768 authenticated session encryption (`crypto/`), path sizing (`sizing/`), multipath scheduling (`link/`), UDP relay machinery (`relay/`), and the GF(256) FEC/HARQ core (`internal/fec/`, `internal/cc/`, `internal/frame/`) — originates from `tsubasa`.

### Why this experiment exists alongside `tsubasa`

Upstream `AFK-in-RL/tsubasa` explores two clean transport designs for lossy UDP paths:
1. **Unreliable FEC-protected UDP/TUN relay**: masks packet loss beneath unmodified inner protocols (WireGuard, games, TCP/QUIC).
2. **Single-layer reliable streams (`internal/stream`)**: replaces inner TCP/QUIC with a single custom reliable stream layer featuring BBR congestion control and tail-only FEC (`tail.go`), eliminating double headers, double encryption, and layered congestion-control interactions.

`quic-over-fec` explores a **third, experimental point in the design space** on top of `tsubasa`'s FEC/session layer:

- **What if we run a full QUIC transport directly over `tsubasa`'s FEC-protected `net.PacketConn`, and coordinate the two layers?**
  - Inner `quic-go` uses loss-tolerant **BBR** (`UseBBR`), a raised RFC 9002 reordering threshold (`PacketThreshold = 64` + 35 ms loss-delay floor so proactive FEC recoveries do not trigger spurious retransmissions), and a 1-bit **`ClassedPacketConn`** traffic classifier.
  - Outer `tsubasa` splits traffic into **Dual-Lane Cauchy MDS FEC** using SIMD GF(256) kernels (`SSSE3`, `AVX2`, `AVX-512BW`, `GFNI`, `ARM64 NEON`) plus optional NACK-driven **HARQ**:
    - **Lane H (class 1)**: handshakes, control/ACK frames, datagrams, small packets, and the first 64 KiB of every QUIC stream use small generations (`K = 4`, 4 ms flush) for low interactive latency.
    - **Lane B (class 0)**: sustained bulk stream data uses larger Cauchy MDS generations (`K = 24..48`) with paced repair bursts.

### Honest Trade-offs vs. Upstream `tsubasa` (`internal/stream`)

This prototype is meant to **complement and inform** `tsubasa`'s transport design — not replace it:

| Dimension | `quic-over-fec` (this experiment) | Upstream `tsubasa` (`internal/stream`) |
|---|---|---|
| **Clean & light-loss links (0%–10%)** | Higher overhead (`1.9x–2.4x` wire bytes due to baseline FEC + double framing/encryption) | Much leaner (`~1.04x–1.20x`), single-layer encryption & framing |
| **Tight rate-capped bottlenecks** | **Known weakness**: proactive FEC sits below inner BBR; if queue drops occur at a tight upstream policer, FEC can mistake queue drops for random loss and amplify load | Strictly cleaner congestion coupling — single layer controls total wire rate |
| **Heavy / burst random loss (15%–50%+)** | Strong: proactive bulk Cauchy MDS FEC recovers erasures in 1 one-way trip without multi-RTT ARQ head-of-line stalls (keeping 64 KiB object p90 near ~1.4 RTT at 20% loss and >180 Mbps at 50% uncapped loss) | Pure ARQ + tail-only FEC is much more bandwidth-efficient up to ~20–30%, but suffers longer ARQ chains at 50%+ extreme loss |
| **Complexity** | Maintains a patched `third_party/quic-go` (see [`third_party/quic-go/PATCHES.md`](third_party/quic-go/PATCHES.md)) | Pure Go, zero `quic-go` dependency |

In short: for clean or moderately lossy paths, upstream `tsubasa`'s single-layer `internal/stream` is architecturally cleaner and more bandwidth-efficient. `quic-over-fec` serves as an experimental reference point showing how much throughput and tail-latency headroom proactive Dual-Lane Cauchy MDS FEC unlocks under severe (15%–50%+) random and bursty packet loss.

---

## Architecture

```text
  Application (QUIC Streams / RFC 9221 Datagrams)
                        │
                        ▼
  Inner QUIC (patched quic-go v0.66.0 — BBR, PacketThreshold=64, ClassedPacketConn)
       ├─ class 1 (handshake / ACK / control / datagram / first 64 KiB) ──▶ Lane H (K=4, 4ms flush)
       └─ class 0 (sustained bulk stream payload)                       ──▶ Lane B (K=24..48, Cauchy MDS)
                        │
                        ▼
  Outer tsubasa Session (relay.PacketConn / ServerPacketConn)
       • Dual-Lane Cauchy MDS FEC (SIMD GF(256)) + NACK HARQ + optional multipath
       • X25519 + PSK + ML-KEM-768 + AES-256-GCM over bare UDP
```

No arbitrary remote proxying, no TUN/VPN layer, and no HTTP/3 carrier are included in this repository — `transport/` exposes strictly point-to-point `Listen` / `Dial` / `Accept` / `OpenStreamSync` / `SendDatagram` APIs.

---

## Reproducible Benchmarks

All measurements below were run in-process over loopback using [`github.com/aborkun/netem-udp`](https://github.com/aborkun/netem-udp) via `cmd/qof-bench` on:

- **Hardware**: `Intel(R) Core(TM) i3-9100T CPU @ 3.10GHz` (`linux/amd64`, Linux 6.14)
- **Baseline**: Plain `quic-go` (NewReno) running the exact same `quic-go v0.66.0` codebase, matching inner MTU (`1350 B`), matching stream/connection flow-control windows (`4/32 MiB` stream, `8/64 MiB` connection), and enjoying the same GSO and `ackhandler` optimizations.
- **Overhead metric**: `Wire Overhead = (Down.RxBytes + Up.RxBytes) / appBytes` measured across both directions at `netem-udp` ingress (including queue-dropped attempts, transit-dropped packets, FEC repairs, encryption/framing headers, and bidirectional ACKs/NACKs).
- **Rate-cap ordering**: By default (`netem-udp` without `-drop-first`), the rate cap and tail-drop queue run *before* Markov transit loss (modeling an upstream egress policer). Surviving wire traffic cannot exceed `RateMbps * (1 - Loss)` (e.g., 35 Mbps at a 50 Mbps cap with 30% loss), while ingress `Wire Overhead` still counts any overshoot attempts rejected at the shaper's tail-drop queue. Pass `-drop-first` to `qof-bench` to instead model a downstream bottleneck after a lossy hop.

### 1. Loss Sweep (Unlimited Rate, `dur=10s`, `streams=1`, `paths=1`, `seed=42`)

```sh
go run ./cmd/qof-bench -mode sweep -dur 10s -streams 1
```

| Profile | Plain `quic-go` (Mbps / Wire Overhead) | `quic-over-fec` (Mbps / Wire Overhead) | Speedup |
| --- | ---: | ---: | ---: |
| 0% loss, 100ms RTT | 321.98 Mbps / 1.03x | 276.10 Mbps / 1.92x | 0.86x |
| 5% loss, 100ms RTT | 0.70 Mbps / 1.09x | 206.56 Mbps / 1.97x | 296.64x |
| 15% loss, 100ms RTT | 0.33 Mbps / 1.27x | 219.11 Mbps / 2.37x | 669.99x |
| 15% burst (corr=0.50), 100ms RTT | 0.48 Mbps / 1.23x | 252.31 Mbps / 2.30x | 531.15x |
| 30% loss, 100ms RTT | 0.10 Mbps / 1.91x | 194.63 Mbps / 2.93x | 1893.87x |
| 50% loss, 100ms RTT | 0.02 Mbps / 4.12x | 183.18 Mbps / 3.63x | 10833.78x |

### 2. 64 KiB Object Completion Latency (20 Sequential Requests, Warm Conn, `paths=1`, `seed=42`)

```sh
go run ./cmd/qof-bench -mode ttfb
```

| Profile | Plain `quic-go` (p50 / p90) | `quic-over-fec` (p50 / p90) | p90 Speedup |
| --- | ---: | ---: | ---: |
| 0% loss, 80ms RTT | 98.4ms / 99.4ms | 111.7ms / 114.5ms | 0.87x |
| 10% loss, 80ms RTT | 929.6ms / 1199.4ms | 105.4ms / 113.7ms | 10.55x |
| 20% loss, 80ms RTT | 1736.9ms / 2508.6ms | 112.8ms / 114.6ms | 21.89x |

### 3. Rate-Capped Bottleneck (`dur=10s`, `streams=1`, `paths=1`, `seed=42`, limit-first egress cap)

```sh
go run ./cmd/qof-bench -mode capped -dur 10s
```

| Profile | Plain `quic-go` (Mbps / Wire Overhead) | `quic-over-fec` (Mbps / Wire Overhead) | Speedup |
| --- | ---: | ---: | ---: |
| 100 Mbps cap, 0% loss, 80ms RTT | 95.83 Mbps / 1.03x | 74.99 Mbps / 2.24x | 0.78x |
| 100 Mbps cap, 10% loss, 80ms RTT | 0.62 Mbps / 1.15x | 60.86 Mbps / 2.42x | 98.39x |
| 100 Mbps cap, 20% loss, 80ms RTT | 0.33 Mbps / 1.33x | 55.55 Mbps / 2.46x | 167.58x |
| 50 Mbps cap, 30% loss, 80ms RTT | 0.15 Mbps / 1.73x | 23.18 Mbps / 2.98x | 157.54x |

---

## Running Tests & Custom Benchmarks

```sh
# Build all packages and the benchmark binary
go build ./...

# Run tests with the race detector
go test -race ./transport/... ./internal/fec/... ./link/... ./relay/...

# Run a custom single-profile experiment (e.g. 25% loss, 120ms RTT, 4 concurrent streams)
go run ./cmd/qof-bench -loss 0.25 -rtt 120ms -streams 4 -dur 10s

# Run the entire built-in benchmark suite
go run ./cmd/qof-bench -mode all -dur 10s
```

---

## License & Attribution

- The `tsubasa`-derived packages (`crypto/`, `internal/`, `link/`, `relay/`, `sizing/`), `transport/`, and `cmd/qof-bench/` are licensed under the **PolyForm Noncommercial License 1.0.0** ([`LICENSE`](LICENSE)). See [`NOTICE`](NOTICE):
  > `Required Notice: Copyright 2026 AFK-in-RL (https://github.com/AFK-in-RL)`
- `third_party/quic-go/` is a patched copy of [quic-go v0.66.0](https://github.com/quic-go/quic-go) under the **MIT License** (see [`third_party/quic-go/LICENSE`](third_party/quic-go/LICENSE) and [`third_party/quic-go/PATCHES.md`](third_party/quic-go/PATCHES.md)).
- Network emulation uses [`github.com/aborkun/netem-udp`](https://github.com/aborkun/netem-udp) (MIT License).
