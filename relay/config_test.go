// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"testing"
	"time"

	"github.com/aborkun/quic-over-fec/crypto"
	"github.com/aborkun/quic-over-fec/internal/fec"
	"github.com/aborkun/quic-over-fec/sizing"
)

func TestConfigValidateIncludesEffectiveWireOverheads(t *testing.T) {
	cfg := Config{
		PSK:       crypto.DerivePSK("config validation test psk, long enough"),
		MaxWire:   90,
		Transport: "udp",
		FEC:       FECConfig{Enabled: true},
		Obfs:      true,
		Policy:    sizing.Auto,
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid effective budget rejected: %v", err)
	}
	cfg.MaxWire = 70
	if err := cfg.Validate(); err == nil {
		t.Fatal("too-small effective budget should be rejected")
	}
}

func TestConfigValidateRejectsOversizedWireMTU(t *testing.T) {
	cfg := Config{PSK: crypto.DerivePSK("test"), MaxWire: sizing.MaxUDPPayload + 1, Policy: sizing.Auto}
	if err := cfg.Validate(); err == nil {
		t.Fatal("oversized MaxWire should be rejected")
	}
}

func TestConfigValidateRejectsUnknownTransport(t *testing.T) {
	cfg := Config{PSK: crypto.DerivePSK("test"), MaxWire: 1452, Transport: "tcp", Policy: sizing.Auto}
	if err := cfg.Validate(); err == nil {
		t.Fatal("unknown datagram transport should be rejected")
	}
}

func TestConfigValidateRejectsInvalidOperationalSettings(t *testing.T) {
	base := Config{PSK: crypto.DerivePSK("test"), MaxWire: 1452, Policy: sizing.Auto}
	cases := map[string]func(*Config){
		"empty psk":        func(c *Config) { c.PSK = nil },
		"negative idle":    func(c *Config) { c.Idle = -1 },
		"too many workers": func(c *Config) { c.Workers = 1025 },
		"bad obfs":         func(c *Config) { c.ObfsPrefix = "bogus" },
		"compete no cc":    func(c *Config) { c.CCCompete = true },
		"large fec gen":    func(c *Config) { c.FEC.MaxGen = fec.MaxGenK + 1 },
		"large fec min":    func(c *Config) { c.FEC = FECConfig{MaxGen: 4, MinRedundancy: 5} },
		"negative fec wait": func(c *Config) {
			c.FEC.FlushInterval = -time.Millisecond
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := base
			mutate(&cfg)
			if err := cfg.Validate(); err == nil {
				t.Fatal("expected validation error")
			}
		})
	}
}
