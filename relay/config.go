// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"fmt"
	"math"

	"github.com/aborkun/quic-over-fec/crypto"
	"github.com/aborkun/quic-over-fec/internal/fec"
	"github.com/aborkun/quic-over-fec/internal/frame"
	"github.com/aborkun/quic-over-fec/sizing"
)

// Validate checks the effective sizing budget and operational parameters before
// a caller binds sockets. It mirrors the setup mutations applied to Link:
// crypto overhead first, then FEC repair headroom, then outer obfuscation.
func (c Config) Validate() error {
	// A server may hold only its peers' keys; everything else needs the shared one.
	if len(c.PSK) != crypto.PSKSize && !(len(c.PSK) == 0 && len(c.Peers) > 0) {
		return fmt.Errorf("relay config: PSK must be %d bytes, got %d", crypto.PSKSize, len(c.PSK))
	}
	if err := c.validatePeers(); err != nil {
		return err
	}
	switch c.Transport {
	case "", "udp":
	default:
		return fmt.Errorf("relay config: invalid transport %q (only \"udp\" is supported)", c.Transport)
	}
	if c.Idle < 0 || c.Report < 0 || c.Failover < 0 || c.Autotune < 0 || c.ReorderHold < 0 {
		return fmt.Errorf("relay config: durations must not be negative")
	}
	if c.MaxRate < 0 {
		return fmt.Errorf("relay config: max rate %.2f must not be negative", c.MaxRate)
	}
	if c.Workers < 0 || c.Workers > 1024 {
		return fmt.Errorf("relay config: workers %d out of range 0..1024", c.Workers)
	}
	if c.ReorderDepth < 0 {
		return fmt.Errorf("relay config: reorder depth must not be negative")
	}
	if c.Paths < 0 || c.Paths > crypto.MaxPaths {
		return fmt.Errorf("relay config: paths %d out of range 1..%d", c.Paths, crypto.MaxPaths)
	}
	if c.ObfsPrefix != "" && c.ObfsPrefix != "none" && c.ObfsPrefix != "tls" {
		return fmt.Errorf("relay config: invalid obfs prefix %q", c.ObfsPrefix)
	}
	if c.CCCompete && !c.CC {
		return fmt.Errorf("relay config: competitive CC requires CC enabled")
	}
	if err := c.FEC.validate(); err != nil {
		return err
	}
	return c.validateLinkBudget()
}

func (c Config) linkConfig() Config {
	return c
}

func (c Config) announcedCaps() crypto.Caps {
	caps := crypto.Capabilities
	if c.noPQ || c.DisablePQ {
		caps &^= crypto.CapPQ
	}
	return caps
}

func (c Config) handshakePadMax() int {
	if c.HandshakePadMax <= crypto.HSPadTo {
		return 0
	}
	return c.HandshakePadMax
}

func (f FECConfig) validate() error {
	if f.MaxGen < 0 || f.MaxGen > fec.MaxGenK {
		return fmt.Errorf("relay config: FEC generation %d out of range 0..%d", f.MaxGen, fec.MaxGenK)
	}
	maxGen := f.maxGen()
	maxCap := maxGen
	if f.HighLoss {
		maxCap = highLossMaxR(maxGen)
	}
	if f.MinRedundancy < 0 || f.MinRedundancy > maxCap {
		return fmt.Errorf("relay config: FEC minimum redundancy %d out of range 0..%d", f.MinRedundancy, maxCap)
	}
	if f.MaxRedundancy < 0 || f.MaxRedundancy > maxCap {
		return fmt.Errorf("relay config: FEC maximum redundancy %d out of range 0..%d", f.MaxRedundancy, maxCap)
	}
	if f.MinRedundancy > 0 && f.MaxRedundancy > 0 && f.MinRedundancy > f.MaxRedundancy {
		return fmt.Errorf("relay config: FEC minimum redundancy exceeds maximum")
	}
	if f.FlushInterval < 0 || f.AdaptInterval < 0 || f.HiFlushInterval < 0 {
		return fmt.Errorf("relay config: FEC intervals must not be negative")
	}
	if math.IsNaN(f.ResidualTarget) || f.ResidualTarget < 0 || f.ResidualTarget >= 1 {
		return fmt.Errorf("relay config: FEC residual target %v out of range [0, 1)", f.ResidualTarget)
	}
	return nil
}

func (c Config) validateLinkBudget() error {
	cfg := c.linkConfig()
	maxWire := cfg.MaxWire
	overhead := crypto.Overhead
	if cfg.FEC.Enabled {
		overhead += frame.FecDataHdr
		maxWire -= (frame.FecRepairHdr - frame.FecDataHdr) + fec.SymOverhead
	}
	overhead += cfg.obfsOverhead()
	p := sizing.Params{
		Overhead: overhead,
		DataHdr:  frame.DataHdr,
		FragHdr:  frame.FragHdr,
		MaxWire:  maxWire,
		Win:      cfg.Win,
		Policy:   cfg.Policy,
	}
	if err := p.Validate(); err != nil {
		return fmt.Errorf("relay config: %w", err)
	}
	return nil
}
