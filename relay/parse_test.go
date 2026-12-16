// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import "testing"

func TestParseWindowIPTotal(t *testing.T) {
	w, err := ParseWindowIPTotal("340-560")
	if err != nil {
		t.Fatal(err)
	}
	if w.Lo != 312 || w.Hi != 532 {
		t.Fatalf("got wire [%d,%d], want [312,532]", w.Lo, w.Hi)
	}
	for _, s := range []string{"", "none", "0"} {
		if w, err := ParseWindowIPTotal(s); err != nil || (w.Lo != 0 || w.Hi != 0) {
			t.Fatalf("%q should be inactive window, got %+v err %v", s, w, err)
		}
	}
	if _, err := ParseWindowIPTotal("560-340"); err == nil {
		t.Fatal("reversed range should error")
	}
}

func TestParsePolicy(t *testing.T) {
	for in, want := range map[string]string{"auto": "auto", "padup": "pad-up", "split": "split", "": "auto"} {
		p, err := ParsePolicy(in)
		if err != nil || p.String() != want {
			t.Fatalf("ParsePolicy(%q) = %v, %v; want %s", in, p, err, want)
		}
	}
	if _, err := ParsePolicy("bogus"); err == nil {
		t.Fatal("bogus policy should error")
	}
}
