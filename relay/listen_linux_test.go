// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build linux

package relay

import "testing"

// A UDP wire opened through ListenUDP must carry SO_REUSEPORT when asked, or
// the Server's -workers fan-out silently degrades to one socket (the sibling
// binds fail with EADDRINUSE and reusePortConns swallows that).
func TestListenUDPReusePortFanOut(t *testing.T) {
	base, err := ListenUDP("127.0.0.1:0", true)
	if err != nil {
		t.Fatal(err)
	}
	conns := reusePortConns(base, 3)
	for _, c := range conns {
		defer c.Close()
	}
	if len(conns) != 3 {
		t.Fatalf("reusePort=true: got %d sockets, want 3", len(conns))
	}
	for i, c := range conns {
		if c.LocalAddr().String() != base.LocalAddr().String() {
			t.Fatalf("socket %d bound to %s, want %s", i, c.LocalAddr(), base.LocalAddr())
		}
	}

	plain, err := ListenUDP("127.0.0.1:0", false)
	if err != nil {
		t.Fatal(err)
	}
	defer plain.Close()
	if got := reusePortConns(plain, 3); len(got) != 1 {
		for _, c := range got[1:] {
			c.Close()
		}
		t.Fatalf("reusePort=false: got %d sockets, want 1 (no SO_REUSEPORT on the base)", len(got))
	}
}
