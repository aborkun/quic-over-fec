// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"errors"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// multiWire is several wires used as one session: each is a path of the session
// (link.OpenPaths), on a socket/connection of its own (possibly targeting
// different endpoints in heterogeneous multipath). A datagram is written to the
// wire its sealed header names; reads come from all of them.
//
// No path (including path 0) is a single point of failure: when a redialer is
// provided, a failed path reconnects in the background with exponential backoff
// while surviving paths continue carrying traffic. Without a redialer, the
// multiWire fails only when every path has died.
type wireDialRes struct {
	wire wireConn
	err  error
}

type multiWire struct {
	muWires     sync.RWMutex
	wires       []wireConn // by path; entries may be temporarily nil during background dial/redial
	closedFlag  bool
	redial      func(ctx context.Context, path int) (wireConn, error)
	onPathReady func(path int)

	ctx    context.Context
	cancel context.CancelFunc
	alive  atomic.Int32
	in     chan []byte   // datagrams read, each in a buffer from multiReadPool
	failed chan error    // all paths permanently failed
	closed chan struct{} // closed by Close
	once   sync.Once

	mu       sync.Mutex
	deadline time.Time
}

var multiReadPool = sync.Pool{New: func() any { b := make([]byte, maxDatagram); return &b }}

// newMultiWire takes over the wires. first has made the handshake; the others
// have carried nothing yet.
func newMultiWire(first wireConn, more []wireConn) *multiWire {
	return newMultiWireWithRedial(first, more, nil)
}

func newMultiWireWithRedial(first wireConn, more []wireConn, redial func(ctx context.Context, path int) (wireConn, error)) *multiWire {
	ctx, cancel := context.WithCancel(context.Background())
	return newMultiWireWithOptions(ctx, cancel, first, more, nil, redial, nil)
}

func newMultiWireWithOptions(
	ctx context.Context,
	cancel context.CancelFunc,
	first wireConn,
	more []wireConn,
	pending []<-chan wireDialRes,
	redial func(ctx context.Context, path int) (wireConn, error),
	onPathReady func(path int),
) *multiWire {
	if ctx == nil || cancel == nil {
		ctx, cancel = context.WithCancel(context.Background())
	}
	all := append([]wireConn{first}, more...)
	m := &multiWire{
		wires:       all,
		redial:      redial,
		onPathReady: onPathReady,
		ctx:         ctx,
		cancel:      cancel,
		in:          make(chan []byte, 4096),
		failed:      make(chan error, 1),
		closed:      make(chan struct{}),
	}
	var alive int32
	for _, w := range all {
		if w != nil {
			alive++
		}
	}
	m.alive.Store(alive)
	for i, w := range m.wires {
		var initCh <-chan wireDialRes
		if i > 0 && i-1 < len(pending) {
			initCh = pending[i-1]
		}
		go m.read(i, w, initCh)
	}
	return m
}

func (m *multiWire) setWire(path int, w wireConn) wireConn {
	m.muWires.Lock()
	old := m.wires[path]
	m.wires[path] = w
	m.muWires.Unlock()
	return old
}

func (m *multiWire) installWire(path int, w wireConn) bool {
	m.muWires.Lock()
	if m.closedFlag {
		m.muWires.Unlock()
		return false
	}
	m.wires[path] = w
	m.muWires.Unlock()
	return true
}

func (m *multiWire) read(path int, w wireConn, initCh <-chan wireDialRes) {
	backoff := 500 * time.Millisecond
	for {
		if w == nil {
			if initCh != nil {
				res := <-initCh
				initCh = nil
				if res.err == nil && res.wire != nil {
					if !m.installWire(path, res.wire) {
						_ = res.wire.Close()
						return
					}
					m.alive.Add(1)
					if m.onPathReady != nil {
						m.onPathReady(path)
					}
					w = res.wire
				} else {
					continue
				}
			} else {
				if m.redial == nil {
					return
				}
				select {
				case <-m.closed:
					return
				default:
				}
				select {
				case <-m.closed:
					return
				case <-time.After(backoff):
				}
				nw, err := m.redial(m.ctx, path)
				if err != nil {
					if backoff < 5*time.Second {
						backoff *= 2
					}
					continue
				}
				if !m.installWire(path, nw) {
					_ = nw.Close()
					return
				}
				backoff = 500 * time.Millisecond
				m.alive.Add(1)
				if m.onPathReady != nil {
					m.onPathReady(path)
				}
				w = nw
			}
		}

		bp := multiReadPool.Get().(*[]byte)
		n, err := w.Read(*bp)
		if err != nil {
			multiReadPool.Put(bp)
			select {
			case <-m.closed:
				return
			default:
			}
			if m.redial != nil {
				// Tear down the dead path and redial in the background while
				// other paths continue carrying the session.
				if old := m.setWire(path, nil); old != nil {
					_ = old.Close()
				}
				m.alive.Add(-1)
				w = nil
				continue
			}
			if m.alive.Add(-1) <= 0 {
				select {
				case m.failed <- err:
				default:
				}
				return
			}
			// Keep polling gently if no redialer was given and other paths are alive.
			select {
			case <-m.closed:
				return
			case <-time.After(200 * time.Millisecond):
			}
			m.alive.Add(1)
			continue
		}
		select {
		case m.in <- (*bp)[:n]:
		case <-m.closed:
			multiReadPool.Put(bp)
			return
		}
	}
}

func (m *multiWire) Read(p []byte) (int, error) {
	m.mu.Lock()
	deadline := m.deadline
	m.mu.Unlock()
	var timeout <-chan time.Time
	if !deadline.IsZero() {
		d := time.Until(deadline)
		if d <= 0 {
			// Still take a datagram that is already waiting, as a socket would.
			select {
			case b := <-m.in:
				return m.take(p, b), nil
			default:
				return 0, os.ErrDeadlineExceeded
			}
		}
		t := time.NewTimer(d)
		defer t.Stop()
		timeout = t.C
	}
	select {
	case b := <-m.in:
		return m.take(p, b), nil
	case err := <-m.failed:
		return 0, err
	case <-timeout:
		return 0, os.ErrDeadlineExceeded
	case <-m.closed:
		return 0, net.ErrClosed
	}
}

func (m *multiWire) take(p, b []byte) int {
	n := copy(p, b)
	b = b[:cap(b)]
	multiReadPool.Put(&b)
	return n
}

// Write sends a sealed packet on the wire of the path in its header. Anything
// that is not one -- a handshake -- goes on the first live wire. If the named
// path is mid-redial, Write falls back to another live path instead of failing.
func (m *multiWire) Write(p []byte) (int, error) {
	path := 0
	m.muWires.RLock()
	if len(p) >= 12 && p[0]|p[1]|p[2]|p[3] != 0 {
		if q := int(p[4] & 0x7f); q < len(m.wires) {
			path = q
		}
	}
	w := m.wires[path]
	if w == nil {
		for _, cand := range m.wires {
			if cand != nil {
				w = cand
				break
			}
		}
	}
	m.muWires.RUnlock()
	if w == nil {
		return 0, errors.New("relay: all multipath wires unavailable")
	}
	return w.Write(p)
}

type batchWireWriter interface {
	WriteBatch(pkts [][]byte) error
}

// liveWire returns the current live wire for path (or another live wire if path
// is mid-redial), without holding muWires across blocking writes.
func (m *multiWire) liveWire(path int) wireConn {
	m.muWires.RLock()
	var w wireConn
	if path >= 0 && path < len(m.wires) {
		w = m.wires[path]
	}
	if w == nil {
		for _, cand := range m.wires {
			if cand != nil {
				w = cand
				break
			}
		}
	}
	m.muWires.RUnlock()
	return w
}

// WriteBatch groups packets by their sealed path header and writes each path's
// burst via WriteBatch when the underlying wire supports batching.
// Each bucket resolves its live wire immediately before writing (never reusing
// a stale connection closed during an earlier bucket's write). If any path is
// currently mid-redial, WriteBatch falls back to ordered per-packet Write so
// packets collapsing onto a surviving wire preserve their exact original order.
func (m *multiWire) WriteBatch(pkts [][]byte) error {
	if len(pkts) == 0 {
		return nil
	}
	if len(pkts) == 1 {
		_, err := m.Write(pkts[0])
		return err
	}
	m.muWires.RLock()
	nw := len(m.wires)
	var liveMask uint8
	if nw > 0 && nw <= 8 {
		for i := 0; i < nw; i++ {
			if m.wires[i] != nil {
				liveMask |= 1 << uint(i)
			}
		}
	}
	m.muWires.RUnlock()

	if nw == 0 || nw > 8 {
		for _, p := range pkts {
			if _, err := m.Write(p); err != nil {
				return err
			}
		}
		return nil
	}

	var buckets [8][][]byte
	for _, p := range pkts {
		path := 0
		if len(p) >= 12 && p[0]|p[1]|p[2]|p[3] != 0 {
			if q := int(p[4] & 0x7f); q < nw {
				path = q
			}
		}
		if liveMask&(1<<uint(path)) == 0 {
			for _, pkt := range pkts {
				if _, err := m.Write(pkt); err != nil {
					return err
				}
			}
			return nil
		}
		buckets[path] = append(buckets[path], p)
	}
	for i := 0; i < nw; i++ {
		if len(buckets[i]) == 0 {
			continue
		}
		w := m.liveWire(i)
		if w == nil {
			return errors.New("relay: all multipath wires unavailable")
		}
		if bw, ok := w.(batchWireWriter); ok && len(buckets[i]) > 1 {
			if err := bw.WriteBatch(buckets[i]); err != nil {
				return err
			}
			continue
		}
		for _, p := range buckets[i] {
			if _, err := w.Write(p); err != nil {
				return err
			}
		}
	}
	return nil
}

func (m *multiWire) SetReadDeadline(t time.Time) error {
	m.mu.Lock()
	m.deadline = t
	m.mu.Unlock()
	return nil
}

func (m *multiWire) Close() error {
	var err error
	m.once.Do(func() {
		m.cancel()
		close(m.closed)
		m.muWires.Lock()
		m.closedFlag = true
		wires := append([]wireConn(nil), m.wires...)
		for i := range m.wires {
			m.wires[i] = nil
		}
		m.muWires.Unlock()
		for _, w := range wires {
			if w == nil {
				continue
			}
			if cerr := w.Close(); cerr != nil && err == nil {
				err = cerr
			}
		}
	})
	return err
}
