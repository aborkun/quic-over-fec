// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package frame

import (
	"bytes"
	"errors"
	"testing"
)

func TestKEMRoundTrip(t *testing.T) {
	data := bytes.Repeat([]byte{0xA5}, 91)
	b, err := BuildKEM(KEMCipherRepair, 13, 0, 0xDEADBEEF, data, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) != 100 {
		t.Fatalf("frame is %d bytes, want it padded to 100", len(b))
	}
	f, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if f.Type != TypeKEM || f.KEMKind != KEMCipherRepair || f.KEMN != 13 || f.KEMIdx != 0 || f.KEMSeed != 0xDEADBEEF || !bytes.Equal(f.Data, data) {
		t.Fatalf("parsed as %+v", f)
	}

	b, err = BuildKEM(KEMHave, 7, 3, 0, nil, 100)
	if err != nil {
		t.Fatal(err)
	}
	if f, err = Parse(b); err != nil || f.KEMKind != KEMHave || f.KEMN != 7 || f.KEMIdx != 3 || len(f.Data) != 0 {
		t.Fatalf("a count parsed as %+v, %v", f, err)
	}
}

func TestKEMBounds(t *testing.T) {
	if _, err := BuildKEM(KEMKeySource, 1, 0, 0, make([]byte, 256), 0); !errors.Is(err, ErrBounds) {
		t.Fatalf("a symbol longer than the length field holds: %v", err)
	}
	b, _ := BuildKEM(KEMKeySource, 14, 2, 0, make([]byte, 50), 0)
	if _, err := Parse(b[:len(b)-1]); !errors.Is(err, ErrBounds) {
		t.Fatalf("a frame cut inside its symbol: %v", err)
	}
	if _, err := Parse(b[:KEMHdr-1]); !errors.Is(err, ErrShort) {
		t.Fatalf("a frame cut inside its header: %v", err)
	}
	// Longer than asked for: the frame grows, it does not truncate the symbol.
	if b, _ := BuildKEM(KEMKeySource, 14, 2, 0, make([]byte, 95), 100); len(b) != KEMHdr+95 {
		t.Fatalf("frame is %d bytes", len(b))
	}
}
