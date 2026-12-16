// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"sync"
	"time"

	"github.com/aborkun/quic-over-fec/internal/obfs"
)

// wireConn is the client/segment side of the tsubasa wire (a connected UDP
// socket to the server), optionally wrapped in the outer obfuscation layer.
// Read/Write carry one inner wire datagram each.
type wireConn interface {
	Read(p []byte) (int, error)
	Write(p []byte) (int, error)
	SetReadDeadline(t time.Time) error
	Close() error
}

// plainWire is a wireConn over a connected UDP socket with no obfuscation.
type plainWire struct{ c wireConn }

func (w plainWire) Read(p []byte) (int, error)        { return w.c.Read(p) }
func (w plainWire) Write(p []byte) (int, error)       { return w.c.Write(p) }
func (w plainWire) SetReadDeadline(t time.Time) error { return w.c.SetReadDeadline(t) }
func (w plainWire) Close() error                      { return w.c.Close() }
func (w plainWire) WriteBatch(pkts [][]byte) error {
	if bw, ok := w.c.(batchWireWriter); ok {
		return bw.WriteBatch(pkts)
	}
	for _, p := range pkts {
		if _, err := w.c.Write(p); err != nil {
			return err
		}
	}
	return nil
}

// obfsWire wraps a connected UDP socket, obfuscating writes
// and de-obfuscating reads with the PSK-keyed Obfuscator. A datagram too short to
// be one of ours is skipped, not reported: the relay loops take a read error for a
// broken socket and reconnect.
type obfsWire struct {
	c wireConn
	o *obfs.Obfuscator
}

// obfsReadPool hands each Read its own scratch buffer so two goroutines reading
// the same wire (pumpWire and drainOld during a make-before-break re-handshake)
// never share one, while still reusing buffers across reads to avoid a 64 KiB
// allocation per packet.
var obfsReadPool = sync.Pool{New: func() any { b := make([]byte, maxDatagram+64); return &b }}

func (w *obfsWire) Read(p []byte) (int, error) {
	bp := obfsReadPool.Get().(*[]byte)
	defer obfsReadPool.Put(bp)
	buf := *bp
	for {
		n, err := w.c.Read(buf)
		if err != nil {
			return 0, err // propagate timeouts etc. unchanged
		}
		inner, derr := w.o.Unwrap(buf[:n])
		if derr != nil {
			continue // a stray; the read deadline still bounds the wait
		}
		return copy(p, inner), nil // copied into p before the buffer returns to the pool
	}
}

func (w *obfsWire) Write(p []byte) (int, error) {
	if _, err := w.c.Write(w.o.Wrap(p)); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (w *obfsWire) WriteBatch(pkts [][]byte) error {
	if bw, ok := w.c.(batchWireWriter); ok {
		wrapped := make([][]byte, len(pkts))
		for i, p := range pkts {
			wrapped[i] = w.o.Wrap(p)
		}
		return bw.WriteBatch(wrapped)
	}
	for _, p := range pkts {
		if _, err := w.Write(p); err != nil {
			return err
		}
	}
	return nil
}

func (w *obfsWire) SetReadDeadline(t time.Time) error { return w.c.SetReadDeadline(t) }
func (w *obfsWire) Close() error                      { return w.c.Close() }

// obfsMode maps Config.ObfsPrefix to an obfs.Mode.
func (c Config) obfsMode() obfs.Mode {
	if c.ObfsPrefix == "tls" {
		return obfs.ModeTLS
	}
	return obfs.ModePlain
}

// newObf builds the Obfuscator an initiator OWNS across re-handshakes, so an
// autotuned shaping mode survives reconnects (the obfuscator stores its mode
// atomically and is reused by every fresh wire). Returns nil when obfuscation
// is off.
func (c Config) newObf() *obfs.Obfuscator {
	if c.Obfs {
		return obfs.New(c.PSK, c.obfsMode())
	}
	return nil
}

// wrapWire turns a freshly-dialed UDP socket into a wireConn, adding the
// obfuscation layer when cfg.Obfs is set. If obf is non-nil it is reused (so
// the caller's persistent, possibly-tuned shaping mode carries across a
// reconnect); otherwise a fresh obfuscator is derived from cfg.
func wrapWire(c wireConn, cfg Config, obf *obfs.Obfuscator) wireConn {
	if !cfg.Obfs {
		return plainWire{c: c}
	}
	if obf == nil {
		obf = obfs.New(cfg.PSK, cfg.obfsMode())
	}
	return &obfsWire{c: c, o: obf}
}

// obfsOverhead reports the wire bytes the obfuscation layer adds (0 if off), so
// the link can reserve it from the size budget.
func (c Config) obfsOverhead() int {
	if c.Obfs {
		return obfs.New(c.PSK, c.obfsMode()).Overhead()
	}
	return 0
}
