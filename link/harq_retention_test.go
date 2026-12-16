// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package link

import (
	"testing"
	"time"
)

// A sender keeps a generation's sources only while a request for them could still
// be answered in time -- twice the receiver's deadline -- and lets go of them on its
// flush tick even when no traffic seals anything new.
func TestHARQRetentionEndsWithTheDeadline(t *testing.T) {
	cli, srv := pair(t)
	cli.EnableFEC(8, 1)
	srv.EnableFEC(8, 1)
	cfg := HARQConfig{Deadline: 20 * time.Millisecond}
	cli.EnableHARQ(cfg)
	srv.EnableHARQ(cfg)
	mustDecode(t, srv, cli.EncodeFecCfg(1, 0))
	mustDecode(t, cli, srv.EncodeFecCfg(1, 0))

	generation(t, cli, 8, 'a')
	if _, kept := cli.enc.Kept(0); !kept || cli.enc.KeptBytes() == 0 {
		t.Fatal("a generation just sealed is not kept")
	}
	time.Sleep(60 * time.Millisecond) // past twice the 20 ms deadline
	if _, kept := cli.enc.Kept(0); kept {
		t.Fatal("a generation sealed 60 ms ago is still answerable under a 20 ms deadline")
	}
	cli.Flush()
	if b := cli.enc.KeptBytes(); b != 0 {
		t.Fatalf("after a flush with no traffic, %d bytes of sources nobody can ask for are still held", b)
	}
}
