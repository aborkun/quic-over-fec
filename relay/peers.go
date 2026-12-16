// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"github.com/aborkun/quic-over-fec/crypto"
	"github.com/aborkun/quic-over-fec/internal/obfs"
)

// Peer is a per-client credential for a server, beside or instead of the shared
// Config.PSK. Each client simply uses its own password.
type Peer struct {
	// Name identifies the client in logs. Peers with the same name are the same
	// client under more than one key.
	Name string
	PSK  []byte
	// AllowedIPs optionally records prefixes associated with the peer.
	AllowedIPs []netip.Prefix
	// Refuse, if set, turns the key into a tripwire: a handshake under it gets no
	// answer, and the reason is logged. For telling an operator that a client
	// still uses a credential the server no longer takes.
	Refuse string
}

// MaxClients is how many clients with keys of their own a server takes, and
// maxPeers the keys that makes with the shared one. A datagram that
// authenticates under none of them is tried under each; what that may cost the
// server in all is bounded by trialGate.
const (
	MaxClients = 64
	maxPeers   = MaxClients + 1
)

// serverKey is one key a server accepts, and what a session under it may do.
type serverKey struct {
	name    string           // "" for the shared key
	allowed []netip.Prefix   // inner addresses the key is bound to; nil: any not held by a peer
	refuse  string           // non-empty: handshakes under this key are refused, with this reason
	obf     *obfs.Obfuscator // outer obfuscation under this key (nil if Config.Obfs is off)
}

// keyring is every key a server accepts: the shared Config.PSK, if there is one,
// then the peers'. A handshake authenticates under exactly one.
type keyring struct {
	keys     []*serverKey
	resp     *crypto.Responder
	reserved []netip.Prefix // every address some peer holds

	refused eventLog // handshakes under a refused key

	gate   trialGate // bounds the time spent trying keys on what authenticates under none
	failed eventLog  // handshakes that did not complete
}

// trialGate bounds the time a server spends trying its keys on datagrams that
// turn out to authenticate under none of them. A datagram from an address the
// server has no session with says nothing about which key it was made under, so
// every key is tried, and anyone can send such datagrams: with a hundred keys
// each costs a tenth of a millisecond, and a few megabits of them a whole core,
// taken from the sessions that are up. (Answering only after the sender proved
// its address, as WireGuard's cookies do, is not open to a server that must stay
// silent to probes.)
//
// The time such trials may take is a budget: trialBudget per second, refilled
// continuously, holding at most one second's worth. While it is spent, datagrams
// that would need the trial are dropped untried. One from an address the server
// already knows the key for needs no trial of every key, and is never dropped.
type trialGate struct {
	mu     sync.Mutex
	credit time.Duration
	at     time.Time
}

// trialBudget is the share of each second that may go into failed key trials: a
// tenth of one core, which leaves a one-core server nine tenths for its sessions.
const trialBudget = 100 * time.Millisecond

// open reports whether a trial may be made at now.
func (g *trialGate) open(now time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.refill(now)
	return g.credit > 0
}

// spent records that a trial which authenticated nothing took d.
func (g *trialGate) spent(d time.Duration, now time.Time) {
	g.mu.Lock()
	g.refill(now)
	g.credit -= d
	g.mu.Unlock()
}

func (g *trialGate) refill(now time.Time) {
	if g.at.IsZero() {
		g.credit = trialBudget
	} else if dt := now.Sub(g.at); dt > 0 {
		g.credit += time.Duration(float64(dt) * float64(trialBudget) / float64(time.Second))
		if g.credit > trialBudget {
			g.credit = trialBudget
		}
	}
	g.at = now
}

// errBusy is a handshake dropped untried: see trialGate.
var errBusy = errors.New("relay: over the time allowed for unauthenticated handshakes; not tried")

func newKeyring(cfg Config) *keyring {
	k := &keyring{}
	var psks [][]byte
	add := func(name string, psk []byte, allowed []netip.Prefix, refuse string) {
		sk := &serverKey{name: name, refuse: refuse}
		if len(allowed) > 0 {
			sk.allowed = append([]netip.Prefix(nil), allowed...)
			k.reserved = append(k.reserved, allowed...)
		}
		if cfg.Obfs {
			sk.obf = obfs.New(psk, cfg.obfsMode())
		}
		k.keys = append(k.keys, sk)
		psks = append(psks, psk)
	}
	if len(cfg.PSK) > 0 || len(cfg.Peers) == 0 {
		add("", cfg.PSK, nil, "")
	}
	for _, p := range cfg.Peers {
		add(p.Name, p.PSK, p.AllowedIPs, p.Refuse)
	}
	k.resp = crypto.NewMultiResponder(psks)
	k.resp.Announce(cfg.announcedCaps())
	if maxPad := cfg.handshakePadMax(); maxPad > crypto.HSPadTo {
		k.resp.PadRange(crypto.HSPadTo, maxPad)
	}
	return k
}

// accept completes a handshake-init under one of the ring's keys (only >= 0: that
// key alone) and returns the key it was made under. A handshake under a refused
// key is reported as a failure, after logging why.
func (k *keyring) accept(cfg Config, pkt []byte, only int, from fmt.Stringer) (resp []byte, sess *crypto.Session, key *serverKey, err error) {
	start := time.Now()
	if only < 0 && !k.gate.open(start) {
		return nil, nil, nil, errBusy
	}
	resp, sess, i, err := k.resp.AcceptKey(pkt, only)
	if only < 0 && errors.Is(err, crypto.ErrAuth) {
		k.gate.spent(time.Since(start), time.Now())
	}
	if err != nil {
		// A response beside the error is for a peer that authenticated and cannot
		// be served (no protocol version in common): it is sent, so that the peer
		// learns why -- unless its key is one this server refuses in silence.
		if resp != nil && k.keys[i].refuse == "" {
			return resp, nil, k.keys[i], err
		}
		return nil, nil, nil, err
	}
	key = k.keys[i]
	if key.refuse != "" {
		if n, due := k.refused.count(time.Now()); due {
			cfg.logf("refused %d handshake(s), the latest from %v as %s: %s", n, from, key.who(), key.refuse)
		}
		return nil, nil, nil, fmt.Errorf("relay: handshake under a refused key (%s)", key.who())
	}
	return resp, sess, key, nil
}

func (sk *serverKey) who() string {
	if sk.name == "" {
		return "the shared key"
	}
	return fmt.Sprintf("peer %q", sk.name)
}

// validatePeers checks Config.Peers against each other and the shared key.
func (c Config) validatePeers() error {
	if len(c.Peers) > maxPeers {
		return fmt.Errorf("relay config: %d peers, at most %d", len(c.Peers), maxPeers)
	}
	for i, p := range c.Peers {
		if len(p.PSK) != crypto.PSKSize {
			return fmt.Errorf("relay config: peer %q: PSK must be %d bytes, got %d", p.Name, crypto.PSKSize, len(p.PSK))
		}
		if bytes.Equal(p.PSK, c.PSK) {
			return fmt.Errorf("relay config: peer %q has the shared key", p.Name)
		}
		for _, pfx := range p.AllowedIPs {
			if !pfx.IsValid() || pfx != pfx.Masked() {
				return fmt.Errorf("relay config: peer %q: %v is not a valid prefix", p.Name, pfx)
			}
		}
		for _, q := range c.Peers[:i] {
			if bytes.Equal(p.PSK, q.PSK) {
				return fmt.Errorf("relay config: peers %q and %q have the same key", q.Name, p.Name)
			}
			if p.Name == q.Name {
				continue // one client under two keys
			}
			for _, a := range p.AllowedIPs {
				for _, b := range q.AllowedIPs {
					if a.Overlaps(b) {
						return fmt.Errorf("relay config: peers %q and %q both hold %v", q.Name, p.Name, a)
					}
				}
			}
		}
	}
	return nil
}

// eventLog counts events and says, at most every ten seconds, that a line about
// them is due and how many it covers.
type eventLog struct {
	mu   sync.Mutex
	n    uint64
	last time.Time
}

func (e *eventLog) count(now time.Time) (n uint64, due bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.n++
	if now.Sub(e.last) < 10*time.Second {
		return 0, false
	}
	n, e.n, e.last = e.n, 0, now
	return n, true
}
