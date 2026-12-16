// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package crypto

import (
	"encoding/hex"
	"testing"
)

// The key a password gives is part of the wire protocol: two ends agree on it or
// do not talk. These values were computed by another implementation (OpenSSL's
// Argon2id, through Python's cryptography package) with the parameters DerivePSK
// documents, so a change to any of them, or to the salt, fails here.
func TestDerivePSKMatchesAnotherArgon2id(t *testing.T) {
	for pw, want := range map[string]string{
		"correct horse battery staple": "8399691072253d01966fddf6e7a364238da74e0d49f9415531ba12dea590ef75",
		"":                             "907a115508b7acec14018bb840ec9cde066b1182a99971c0a05e1c9f3f6e713b",
	} {
		if got := hex.EncodeToString(DerivePSK(pw)); got != want {
			t.Errorf("DerivePSK(%q) = %s, want %s", pw, got, want)
		}
	}
	if len(DerivePSK("x")) != PSKSize {
		t.Fatalf("key is %d bytes, want %d", len(DerivePSK("x")), PSKSize)
	}
}

// What the slow derivation costs a guess at the password. Run with -bench.
func BenchmarkDerivePSK(b *testing.B) {
	for i := 0; i < b.N; i++ {
		DerivePSK("correct horse battery staple")
	}
}
