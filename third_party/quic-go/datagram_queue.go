package quic

import (
	"context"
	"sync"

	"github.com/quic-go/quic-go/internal/utils"
	"github.com/quic-go/quic-go/internal/utils/ringbuffer"
	"github.com/quic-go/quic-go/internal/wire"
	"github.com/quic-go/quic-go/qlog"
	"github.com/quic-go/quic-go/qlogwriter"
)

const (
	maxDatagramSendQueueLen = 512  // tsubasa patch: was 32
	maxDatagramRcvQueueLen  = 2048 // tsubasa patch: was 128
)

type datagramQueue struct {
	sendMx    sync.Mutex
	sendQueue ringbuffer.RingBuffer[*wire.DatagramFrame]
	sent      chan struct{} // used to notify Add that a datagram was dequeued

	rcvMx    sync.Mutex
	rcvQueue ringbuffer.RingBuffer[[]byte]
	rcvd     chan struct{} // used to notify Receive that a new datagram was received

	closeErr error
	closed   chan struct{}

	hasData func()

	logger  utils.Logger
	qlogger qlogwriter.Recorder
}

func newDatagramQueue(hasData func(), logger utils.Logger, qlogger qlogwriter.Recorder) *datagramQueue {
	return &datagramQueue{
		hasData: hasData,
		rcvd:    make(chan struct{}, 1),
		sent:    make(chan struct{}, 1),
		closed:  make(chan struct{}),
		logger:  logger,
		qlogger: qlogger,
	}
}

// Add queues a new DATAGRAM frame for sending.
// Once the queue is full, Add blocks until space opens or the connection closes.
func (h *datagramQueue) Add(f *wire.DatagramFrame) error {
	return h.AddContext(nil, f)
}

// AddContext is Add that also aborts waiting if ctx is canceled (tsubasa patch).
func (h *datagramQueue) AddContext(ctx context.Context, f *wire.DatagramFrame) error {
	var ctxDone <-chan struct{}
	if ctx != nil {
		ctxDone = ctx.Done()
	}
	h.sendMx.Lock()

	for {
		// don't queue frames after the connection is closed or stream ctx canceled
		select {
		case <-h.closed:
			h.sendMx.Unlock()
			f.Release()
			return h.closeErr
		case <-ctxDone:
			h.sendMx.Unlock()
			f.Release()
			return context.Cause(ctx)
		default:
		}

		if h.sendQueue.Len() < maxDatagramSendQueueLen {
			h.sendQueue.PushBack(f)
			h.sendMx.Unlock()
			h.hasData()
			return nil
		}
		select {
		case <-h.sent: // drain any stale notification, so we don't wake up immediately below
		default:
		}
		h.sendMx.Unlock()
		// The queue is full. Wait until a frame is dequeued.
		select {
		case <-h.closed:
			f.Release()
			return h.closeErr
		case <-ctxDone:
			f.Release()
			return context.Cause(ctx)
		case <-h.sent:
		}
		h.sendMx.Lock()
	}
}

// AddBatch queues multiple DATAGRAM frames and notifies the send loop once per
// contiguous batch so GSO can coalesce identical-size datagrams (tsubasa patch).
// If ctx is canceled (e.g. HTTP/3 stream closed while the QUIC connection stays
// alive), AddBatch stops promptly without enqueueing remaining frames.
func (h *datagramQueue) AddBatch(ctx context.Context, fs []*wire.DatagramFrame) error {
	if len(fs) == 0 {
		return nil
	}
	var ctxDone <-chan struct{}
	if ctx != nil {
		ctxDone = ctx.Done()
	}
	h.sendMx.Lock()
	queued := 0
	for i := 0; i < len(fs); {
		select {
		case <-h.closed:
			h.sendMx.Unlock()
			if queued > 0 {
				h.hasData()
			}
			for j := i; j < len(fs); j++ {
				fs[j].Release()
			}
			return h.closeErr
		case <-ctxDone:
			h.sendMx.Unlock()
			if queued > 0 {
				h.hasData()
			}
			for j := i; j < len(fs); j++ {
				fs[j].Release()
			}
			return context.Cause(ctx)
		default:
		}
		if h.sendQueue.Len() < maxDatagramSendQueueLen {
			h.sendQueue.PushBack(fs[i])
			i++
			queued++
			continue
		}
		select {
		case <-h.sent:
		default:
		}
		h.sendMx.Unlock()
		if queued > 0 {
			h.hasData()
			queued = 0
		}
		select {
		case <-h.closed:
			for j := i; j < len(fs); j++ {
				fs[j].Release()
			}
			return h.closeErr
		case <-ctxDone:
			for j := i; j < len(fs); j++ {
				fs[j].Release()
			}
			return context.Cause(ctx)
		case <-h.sent:
		}
		h.sendMx.Lock()
	}
	h.sendMx.Unlock()
	if queued > 0 {
		h.hasData()
	}
	return nil
}

// Peek gets the next DATAGRAM frame for sending.
// If actually sent out, Pop needs to be called before the next call to Peek.
func (h *datagramQueue) Peek() *wire.DatagramFrame {
	h.sendMx.Lock()
	defer h.sendMx.Unlock()
	if h.sendQueue.Empty() {
		return nil
	}
	return h.sendQueue.PeekFront()
}

func (h *datagramQueue) Pop() {
	h.sendMx.Lock()
	defer h.sendMx.Unlock()
	_ = h.sendQueue.PopFront()
	select {
	case h.sent <- struct{}{}:
	default:
	}
}

// HandleDatagramFrame handles a received DATAGRAM frame.
// parseDatagramFrame already allocates a fresh slice for f.Data, so taking
// ownership directly avoids a redundant per-packet allocation and copy.
func (h *datagramQueue) HandleDatagramFrame(f *wire.DatagramFrame) {
	data := f.Data
	var queued bool
	h.rcvMx.Lock()
	if h.rcvQueue.Len() < maxDatagramRcvQueueLen {
		h.rcvQueue.PushBack(data)
		queued = true
		select {
		case h.rcvd <- struct{}{}:
		default:
		}
	}
	h.rcvMx.Unlock()

	if !queued {
		if h.logger.Debug() {
			h.logger.Debugf("Discarding received DATAGRAM frame (%d bytes payload)", len(f.Data))
		}
		if h.qlogger != nil {
			h.qlogger.RecordEvent(qlog.DatagramDropped{
				Direction: qlog.DirectionReceiving,
				Raw:       qlog.RawInfo{Length: len(f.Data), PayloadLength: qlog.OmitLength},
				Trigger:   "buffer_full",
			})
		}
	}
}

// Receive gets a received DATAGRAM frame.
func (h *datagramQueue) Receive(ctx context.Context) ([]byte, error) {
	if err := context.Cause(ctx); err != nil {
		return nil, err
	}
	for {
		h.rcvMx.Lock()
		if !h.rcvQueue.Empty() {
			data := h.rcvQueue.PopFront()
			h.rcvMx.Unlock()
			return data, nil
		}
		h.rcvMx.Unlock()
		select {
		case <-h.rcvd:
			continue
		case <-h.closed:
			return nil, h.closeErr
		case <-ctx.Done():
			return nil, context.Cause(ctx)
		}
	}
}

func (h *datagramQueue) CloseWithError(e error) {
	h.closeErr = e
	close(h.closed)
	h.sendMx.Lock()
	for !h.sendQueue.Empty() {
		h.sendQueue.PopFront().Release()
	}
	h.sendMx.Unlock()
}
