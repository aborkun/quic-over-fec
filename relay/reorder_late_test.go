// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"testing"
	"time"

	"github.com/aborkun/quic-over-fec/crypto"
	"github.com/aborkun/quic-over-fec/sizing"
)

// lateConfig is a tunnel whose reorder buffer gives up on a gap after 5 ms, far
// sooner than the tests below fill one, with FEC (when on) held at one repair per
// generation of eight.
func lateConfig(reorder, fecOn bool) Config {
	return Config{
		PSK:         crypto.DerivePSK("reorder late-delivery test pre-shared key, long enough"),
		MaxWire:     1452,
		Policy:      sizing.Auto,
		Idle:        30 * time.Second,
		Reorder:     reorder,
		ReorderHold: 5 * time.Millisecond,
		FEC: FECConfig{
			Enabled:       fecOn,
			MaxGen:        8,
			MinRedundancy: 1,
			MaxRedundancy: 1,
			FlushInterval: 20 * time.Millisecond,
			AdaptInterval: time.Hour,
		},
	}
}

// FEC rebuilds a lost datagram only when its generation's repair arrives, up to a
// generation after the loss, by which time the reorder buffer may have skipped the
// gap. The rebuilt datagram must still reach the application, late, rather than be
// dropped as old.
func TestFECRebuildsReachTheAppBehindTheReorderBuffer(t *testing.T) {
	// One loss in every 15 of the server's datagrams: never two in a generation of
	// eight sources and its repair, so the repair always rebuilds it.
	dropOne := func(toClient bool, n int) (bool, time.Duration) { return toClient && n%15 == 3, 0 }
	plain, _ := echoThroughTap(t, lateConfig(false, true), 400, dropOne)
	behind, late := echoThroughTap(t, lateConfig(true, true), 400, dropOne)
	t.Logf("FEC, one loss per generation: %.1f%% came back without the reorder buffer, %.1f%% behind it (%d behind a later datagram)",
		100*plain, 100*behind, late)
	if plain < 0.99 {
		t.Fatalf("FEC alone brought back only %.1f%%: the losses are not all rebuildable, so this test shows nothing", 100*plain)
	}
	if behind < 0.99 {
		t.Fatalf("behind the reorder buffer only %.1f%% came back: rebuilt datagrams were dropped as late", 100*behind)
	}
	if late == 0 {
		t.Fatalf("no datagram came back behind a later one: nothing was rebuilt after its gap was skipped, so this test shows nothing")
	}
}

// Without FEC, a datagram the path holds back past a reorder buffer's hold is
// late, not lost: both the client's and the server's reorder buffer must
// deliver it when it turns up.
func TestDelayedDatagramReachesTheAppBehindTheReorderBuffer(t *testing.T) {
	for _, tc := range []struct {
		name     string
		toClient bool // which way the tap holds datagrams back
	}{
		{"client", true},
		{"server", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			holdOne := func(toClient bool, n int) (bool, time.Duration) {
				if toClient == tc.toClient && n%25 == 3 {
					return false, 60 * time.Millisecond
				}
				return false, 0
			}
			behind, late := echoThroughTap(t, lateConfig(true, false), 200, holdOne)
			t.Logf("no FEC, one datagram in 25 held back 60 ms before the %s: %.1f%% came back (%d behind a later datagram)",
				tc.name, 100*behind, late)
			if behind < 0.99 {
				t.Fatalf("only %.1f%% came back: the %s's reorder buffer dropped delayed datagrams as late", 100*behind, tc.name)
			}
			if late == 0 {
				t.Fatalf("no datagram came back behind a later one: none reached the %s's reorder buffer after its gap was skipped, so this test shows nothing", tc.name)
			}
		})
	}
}
