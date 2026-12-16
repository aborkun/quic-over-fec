package quic

import (
	"net"

	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/udp"
)

type sender interface {
	Send(p *udp.PacketBuffer, gsoSize uint16, ecn protocol.ECN)
	SendProbe(*udp.PacketBuffer, net.Addr, udp.PacketInfo)
	Run() error
	WouldBlock() bool
	Available() <-chan struct{}
	Close()
}

type queueEntry struct {
	buf     *udp.PacketBuffer
	gsoSize uint16
	ecn     protocol.ECN
}

type sendQueue struct {
	queue       chan queueEntry
	closeCalled chan struct{} // runStopped when Close() is called
	runStopped  chan struct{} // runStopped when the run loop returns
	available   chan struct{}
	conn        sendConn
}

var _ sender = &sendQueue{}

const sendQueueCapacity = 32 // tsubasa patch: was 8 (enables inner->outer batching)

func newSendQueue(conn sendConn) sender {
	return &sendQueue{
		conn:        conn,
		runStopped:  make(chan struct{}),
		closeCalled: make(chan struct{}),
		available:   make(chan struct{}, 1),
		queue:       make(chan queueEntry, sendQueueCapacity),
	}
}

// Send sends out a packet. It's guaranteed to not block.
// Callers need to make sure that there's actually space in the send queue by calling WouldBlock.
// Otherwise Send will panic.
func (h *sendQueue) Send(p *udp.PacketBuffer, gsoSize uint16, ecn protocol.ECN) {
	select {
	case h.queue <- queueEntry{buf: p, gsoSize: gsoSize, ecn: ecn}:
		// clear available channel if we've reached capacity
		if len(h.queue) == sendQueueCapacity {
			select {
			case <-h.available:
			default:
			}
		}
	case <-h.runStopped:
	default:
		panic("sendQueue.Send would have blocked")
	}
}

func (h *sendQueue) SendProbe(p *udp.PacketBuffer, addr net.Addr, info udp.PacketInfo) {
	h.conn.WriteTo(p.Data, addr, info)
}

func (h *sendQueue) WouldBlock() bool {
	return len(h.queue) == sendQueueCapacity
}

func (h *sendQueue) Available() <-chan struct{} {
	return h.available
}

func (h *sendQueue) Run() error {
	defer close(h.runStopped)
	type classBatchWriter interface {
		WriteBatchWithClass([][]byte, protocol.ECN, uint8) error
	}
	type classWriter interface {
		WriteWithClass([]byte, uint16, protocol.ECN, uint8) error
	}
	cbw, _ := h.conn.(classBatchWriter)
	cw, _ := h.conn.(classWriter)

	const maxDrainBatch = 16
	var (
		batchBufs [maxDrainBatch]*udp.PacketBuffer
		batchData [maxDrainBatch][]byte
		carry     queueEntry
		hasCarry  bool
	)

	var shouldClose bool
	for {
		var e queueEntry
		if hasCarry {
			e = carry
			carry = queueEntry{}
			hasCarry = false
		} else {
			if shouldClose && len(h.queue) == 0 {
				return nil
			}
			select {
			case <-h.closeCalled:
				h.closeCalled = nil // prevent this case from being selected again
				// make sure that all queued packets are actually sent out
				shouldClose = true
				continue
			case e = <-h.queue:
			}
		}

		// Coalesce immediately available non-GSO same-(ecn, class) packets into a
		// single batched WriteBatchWithClass call so inner QUIC bursts encode under
		// one FEC lock and emit as a single batch over the outer UDP link.
		if cbw != nil && e.gsoSize == 0 {
			batchBufs[0] = e.buf
			batchData[0] = e.buf.Data
			n := 1
			for n < maxDrainBatch {
				select {
				case next := <-h.queue:
					if next.gsoSize == 0 && next.ecn == e.ecn && next.buf.Class == e.buf.Class {
						batchBufs[n] = next.buf
						batchData[n] = next.buf.Data
						n++
					} else {
						carry = next
						hasCarry = true
						goto dispatch
					}
				default:
					goto dispatch
				}
			}
		dispatch:
			var err error
			if n == 1 && cw != nil {
				err = cw.WriteWithClass(batchData[0], 0, e.ecn, e.buf.Class)
			} else {
				err = cbw.WriteBatchWithClass(batchData[:n], e.ecn, e.buf.Class)
			}
			for i := 0; i < n; i++ {
				batchBufs[i].Release()
				batchBufs[i] = nil
				batchData[i] = nil
			}
			if err != nil && !udp.IsSendMsgSizeErr(err) {
				if hasCarry {
					carry.buf.Release()
				}
				return err
			}
			select {
			case h.available <- struct{}{}:
			default:
			}
			continue
		}

		var err error
		if cw != nil && e.gsoSize == 0 {
			err = cw.WriteWithClass(e.buf.Data, e.gsoSize, e.ecn, e.buf.Class)
		} else {
			err = h.conn.Write(e.buf.Data, e.gsoSize, e.ecn)
		}
		if err != nil {
			// This additional check enables:
			// 1. Checking for "datagram too large" message from the kernel, as such,
			// 2. Path MTU discovery,and
			// 3. Eventual detection of loss PingFrame.
			if !udp.IsSendMsgSizeErr(err) {
				return err
			}
		}
		e.buf.Release()
		select {
		case h.available <- struct{}{}:
		default:
		}
	}
}

func (h *sendQueue) Close() {
	close(h.closeCalled)
	// wait until the run loop returned
	<-h.runStopped
}
