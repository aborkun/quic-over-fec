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
- **Three-way ablation**: All three variants run the exact same `third_party/quic-go` (`v0.66.0`) codebase with matching inner MTU (`1350 B`), flow-control windows (`4/32 MiB` stream, `8/64 MiB` connection), GSO, and `ackhandler` optimizations:
  1. **Plain `quic-go` (NewReno)**: stock loss-based congestion control (`UseBBR: false`, RFC 9002 `PacketThreshold = 3`).
  2. **`quic-go` (BBR, no FEC)**: identical BBR congestion controller (`UseBBR: true`, RFC 9002 `PacketThreshold = 3`) directly over UDP without FEC — separates the congestion-control gain (`NewReno -> BBR`) from the actual FEC/HARQ effect.
  3. **`quic-over-fec` (BBR + FEC)**: `UseBBR: true`, `PacketThreshold = 64` over `tsubasa`'s Dual-Lane Cauchy MDS FEC + HARQ outer layer.
- **Overhead metric**: `Wire Overhead = (Down.RxBytes + Up.RxBytes) / appBytes` measured across both directions at `netem-udp` ingress (including queue-dropped attempts, transit-dropped packets, FEC repairs, encryption/framing headers, and bidirectional ACKs/NACKs).
- **Rate-cap ordering**: By default (`netem-udp` without `-drop-first`), the rate cap and tail-drop queue run *before* Markov transit loss (modeling an upstream egress policer). Surviving wire traffic cannot exceed `RateMbps * (1 - Loss)` (e.g., 35 Mbps at a 50 Mbps cap with 30% loss), while ingress `Wire Overhead` still counts any overshoot attempts rejected at the shaper's tail-drop queue. Pass `-drop-first` to `qof-bench` to instead model a downstream bottleneck after a lossy hop.

> **Reading the ablation**: Switching from NewReno to BBR alone accounts for most of the gain over stock `quic-go` at light loss (0%–10%), where `quic-go (BBR, no FEC)` is faster and uses roughly half the wire bytes. Adding proactive Cauchy MDS FEC starts paying off for **short-object tail latency** at 10%–20% loss (`3.3x–5.9x` faster p90 vs BBR-only), **uncapped bulk throughput** at 15%–50% loss (`3.8x–52.7x` vs BBR-only), and **rate-capped bulk throughput** once random loss reaches ~20%–30% (`1.02x–1.62x` vs BBR-only).

### 1. Loss Sweep (Unlimited Rate, `dur=10s`, `streams=1`, `paths=1`, `seed=42`)

```sh
go run ./cmd/qof-bench -mode sweep -dur 10s -streams 1
```

| Profile | Plain `quic-go` (NewReno) | `quic-go` (BBR, no FEC) | `quic-over-fec` (BBR + FEC) | vs BBR |
| --- | ---: | ---: | ---: | ---: |
| 0% loss, 100ms RTT | 294.27 Mbps / 1.03x | 522.55 Mbps / 1.16x | 241.99 Mbps / 2.06x | 0.46x |
| 5% loss, 100ms RTT | 0.75 Mbps / 1.09x | 273.11 Mbps / 1.26x | 207.29 Mbps / 2.19x | 0.76x |
| 15% loss, 100ms RTT | 0.37 Mbps / 1.24x | 61.02 Mbps / 1.42x | 228.76 Mbps / 2.34x | 3.75x |
| 15% burst (c=0.50), 100ms RTT | 0.50 Mbps / 1.22x | 61.49 Mbps / 1.34x | 236.18 Mbps / 2.20x | 3.84x |
| 30% loss, 100ms RTT | 0.16 Mbps / 1.70x | 42.42 Mbps / 1.51x | 159.13 Mbps / 2.97x | 3.75x |
| 50% loss, 100ms RTT | 0.01 Mbps / 0.87x | 3.60 Mbps / 1.60x | 189.30 Mbps / 3.52x | 52.65x |

### 2. 64 KiB Object Completion Latency (20 Sequential Requests, Warm Conn, `paths=1`, `seed=42`)

```sh
go run ./cmd/qof-bench -mode ttfb
```

| Profile | Plain `quic-go` (NewReno) | `quic-go` (BBR, no FEC) | `quic-over-fec` (BBR + FEC) | p90 vs BBR |
| --- | ---: | ---: | ---: | ---: |
| 0% loss, 80ms RTT | 98.3ms / 100.3ms | 110.8ms / 113.0ms | 105.0ms / 108.0ms | 1.05x |
| 10% loss, 80ms RTT | 975.5ms / 1116.1ms | 212.7ms / 371.4ms | 105.6ms / 113.6ms | 3.27x |
| 20% loss, 80ms RTT | 1762.7ms / 2228.4ms | 414.2ms / 695.2ms | 114.4ms / 118.9ms | 5.85x |

### 3. Rate-Capped Bottleneck (`dur=10s`, `streams=1`, `paths=1`, `seed=42`, limit-first egress cap)

```sh
go run ./cmd/qof-bench -mode capped -dur 10s
```

| Profile | Plain `quic-go` (NewReno) | `quic-go` (BBR, no FEC) | `quic-over-fec` (BBR + FEC) | vs BBR |
| --- | ---: | ---: | ---: | ---: |
| 100 Mbps cap, 0% loss, 80ms RTT | 95.82 Mbps / 1.02x | 94.29 Mbps / 1.11x | 75.61 Mbps / 2.27x | 0.80x |
| 100 Mbps cap, 10% loss, 80ms RTT | 0.58 Mbps / 1.14x | 84.73 Mbps / 1.14x | 63.79 Mbps / 2.53x | 0.75x |
| 100 Mbps cap, 20% loss, 80ms RTT | 0.32 Mbps / 1.35x | 52.02 Mbps / 1.27x | 53.16 Mbps / 2.54x | 1.02x |
| 50 Mbps cap, 30% loss, 80ms RTT | 0.15 Mbps / 1.78x | 15.20 Mbps / 1.43x | 24.59 Mbps / 3.05x | 1.62x |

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
