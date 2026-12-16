// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package crypto

import "testing"

// FuzzAccept throws arbitrary bytes at the handshake responder, which parses
// fully attacker-controlled datagrams before authentication. It must never
// panic and must never return a session for an unauthenticated input.
func FuzzAccept(f *testing.F) {
	r := NewResponder(DerivePSK("fuzz pre-shared key, of a reasonable length"))
	f.Add([]byte{})
	f.Add(make([]byte, 4))  // IsInit boundary (sid prefix)
	f.Add(make([]byte, 72)) // hsInitLen, all-zero
	f.Fuzz(func(t *testing.T, data []byte) {
		_ = IsInit(data)
		resp, sess, err := r.Accept(data)
		if err == nil && sess == nil {
			t.Fatal("Accept returned nil session with nil error")
		}
		if err != nil && (resp != nil || sess != nil) {
			t.Fatal("Accept returned non-nil resp/session on error")
		}
	})
}
