# quic-over-fec patches to quic-go v0.66.0

This is quic-go v0.66.0 (MIT, see LICENSE) with the following transport patches,
used via a `replace` directive in `go.mod`. Test-only directories
(`integrationtests`, `interop`, `example`, `assets`) were dropped.

1. QUIC-over-FEC congestion control, reordering tolerance, and traffic classification:
   - `Config.UseBBR` (`interface.go`, `config.go`, `connection.go`,
     `internal/congestion/bbr_sender.go`, `internal/ackhandler/sent_packet_handler.go`):
     loss-tolerant BBRv1-style congestion controller with a pointer-free 16384-slot
     sent-packet ring, windowed max delivery rate, `cwndGain = 2.5` for FEC burst
     headroom, `[1.25, 0.9, 1.0, 1.0]` ProbeBW cycle, and 256-MSS startup cwnd that
     never halves cwnd on random erasures.
   - `Config.PacketThreshold` (`interface.go`, `config.go`, `connection.go`,
     `internal/ackhandler/sent_packet_handler.go`): overrides RFC 9002's packet
     reordering threshold (default 3) and applies a 35 ms minimum loss delay so
     proactive FEC recoveries (2-25 ms) do not trigger spurious retransmissions.
   - `ClassedPacketConn` (`interface.go`, `internal/udp/buffer_pool.go`,
     `internal/udp/conn.go`, `send_conn.go`, `send_queue.go`, `connection.go`):
     forwards a 1-bit traffic class (`1` = handshake/control/ACK/datagram/small/
     first-64KiB stream offset, `0` = bulk) to the underlying Dual-Lane FEC
     `net.PacketConn`, with `sendQueueCapacity` 8 -> 32 and non-blocking
     same-(ecn, class) batch drain into `WriteBatchWithClass` /
     `WritePacketBatchWithClass`.
2. Datagram queue sizing & zero-copy buffer lifecycle:
   - Raise `maxDatagramSendQueueLen` 32 -> 512 and `maxDatagramRcvQueueLen`
     128 -> 2048 (`datagram_queue.go`), and back `rcvQueue` with
     `ringbuffer.RingBuffer`, so multi-generation bursts do not stall senders or
     shed received datagrams under brief scheduler pauses.
   - Zero-double-copy datagram helpers and pooled buffer release callbacks
     (`connection.go`, `connection_logging.go`, `datagram_queue.go`,
     `packet_packer.go`, `internal/wire/datagram_frame.go`): inline 8-byte
     `wire.DatagramFrame.Prefix` and `OnRelease` (`DatagramReleaser`) invoked
     immediately after `Append`, oversize drop, or queue close; take ownership
     of freshly-parsed `wire.DatagramFrame.Data` directly in
     `HandleDatagramFrame`.
3. Hot-path allocation, GSO, and high-loss `ackhandler` optimizations:
   - `packetPacker` & `ackhandler` allocation reduction (`packet_packer.go`,
     `internal/ackhandler/packet.go`, `sent_packet_handler.go`): return
     declared-lost packets to `packetPool` (eliminating pool misses on high-loss
     links), embed inline 2-slot frame arrays on `ackhandler.packet`, and reuse
     `framesScratch` / `streamFramesScratch` in `packetPacker.composeNextPacket`.
   - `sendPacketsWithGSO` & Linux UDP I/O tuning (`connection.go`,
     `internal/udp/conn_linux.go`, `conn_oob.go`): allow Linux `UDP_SEGMENT`
     (GSO) coalescing for consecutive equal-size packets (`>= 512 B`, up to 16
     segments, with optional smaller trailing segment and `pendingGSOBuf`
     deferral on send-queue saturation); raise `recvmmsg` `batchSize` 8 -> 32,
     skip `UDP_SEGMENT` cmsg for single-segment writes, assemble OOB control
     messages in a pooled `[128]byte` buffer, and send via zero-alloc
     `WriteMsgUDPAddrPort`.
   - `ackhandler` `O(BDP) -> O(1)` hot-path & high-loss jitter fixes
     (`internal/ackhandler/sent_packet_handler.go`, `sent_packet_history.go`,
     `received_packet_history.go`): break out of `detectLostPackets` once the
     first non-lost packet in the space sets `lossTime` (guarded by no remaining
     path probe placeholders), iterate ACK ranges directly with `PacketAt` in
     `detectAndRemoveAckedPackets`, avoid backward `nil` scan in
     `sentPacketHistory.Remove` when `idx > 0`, and back `receivedPacketHistory`
     duplicate detection with an 8128-packet RFC 6479 sliding bitmap decoupled
     from `MaxNumAckRanges = 64` range eviction so jitter-delayed packets on
     lossy paths are accepted instead of dropped as false duplicates.
   - Path migration & GSO fallback hardening (`internal/ackhandler/sent_packet_handler.go`,
     `sent_packet_history.go`, `send_conn.go`): preserve `UseBBR` across
     `MigratedPath` instead of resetting to NewReno, clear `appDataPackets.lossTime`
     and clear all path probes via `ClearPathProbes()`, guard `sconn.Write` GSO
     fallback on `gsoSize > 0`, make `gotGSOError` atomic, and retain 64 B OOB
     spare capacity in `ChangeRemoteAddr`.
