// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package reorder

import (
	"testing"
	"time"
)

// skipOne feeds 0 and 2 at t0 and flushes after the hold, so the buffer skips 1.
func skipOne(t *testing.T, b *Buffer, t0 time.Time) {
	t.Helper()
	if got := b.Push(0, []byte{0}, t0); len(got) != 1 {
		t.Fatalf("in-order 0 not delivered: %v", got)
	}
	if got := b.Push(2, []byte{2}, t0); len(got) != 0 {
		t.Fatalf("2 should wait behind the gap, got %v", got)
	}
	if got := b.Flush(t0.Add(50 * time.Millisecond)); len(got) != 1 || got[0][0] != 2 {
		t.Fatalf("flush past the hold should skip 1 and deliver 2, got %v", got)
	}
}

func TestSkippedSequenceArrivingLateIsDeliveredOnce(t *testing.T) {
	t0 := time.Unix(100, 0)
	b := New(0, 64, 40*time.Millisecond)
	b.AcceptLate(time.Second)
	skipOne(t, b, t0)
	if got := b.Push(1, []byte{1}, t0.Add(300*time.Millisecond)); len(got) != 1 || got[0][0] != 1 {
		t.Fatalf("skipped 1 arriving late was not delivered: %v", got)
	}
	if got := b.Push(1, []byte{1}, t0.Add(310*time.Millisecond)); len(got) != 0 {
		t.Fatal("a late sequence was delivered twice")
	}
	if got := b.Push(0, []byte{0}, t0.Add(320*time.Millisecond)); len(got) != 0 {
		t.Fatal("a sequence already delivered in order came back as late")
	}
}

func TestLateDeliveryWindowExpires(t *testing.T) {
	t0 := time.Unix(100, 0)
	b := New(0, 64, 40*time.Millisecond)
	b.AcceptLate(200 * time.Millisecond)
	skipOne(t, b, t0) // 1 is skipped at t0+50ms
	if got := b.Push(1, []byte{1}, t0.Add(260*time.Millisecond)); len(got) != 0 {
		t.Fatal("a sequence skipped 210ms ago was delivered despite a 200ms window")
	}
}

func TestLateDeliveryIsOffByDefault(t *testing.T) {
	t0 := time.Unix(100, 0)
	b := New(0, 64, 40*time.Millisecond)
	skipOne(t, b, t0)
	if got := b.Push(1, []byte{1}, t0.Add(60*time.Millisecond)); len(got) != 0 {
		t.Fatal("late delivery happened without AcceptLate")
	}
}

func TestSkippedMemoryIsBoundedToTheMostRecent(t *testing.T) {
	t0 := time.Unix(100, 0)
	b := New(0, 8, 40*time.Millisecond) // remembers at most 4*8 = 32 skipped sequences
	b.AcceptLate(time.Second)
	b.Push(0, []byte{0}, t0)
	b.Push(1001, []byte{1}, t0)
	if got := b.Flush(t0.Add(50 * time.Millisecond)); len(got) != 1 {
		t.Fatalf("flush should skip 1..1000 and deliver 1001, got %d datagrams", len(got))
	}
	if len(b.skipped) > 32 || len(b.skipOrder) > 32 {
		t.Fatalf("remembers %d skipped sequences (%d in order), want at most 32", len(b.skipped), len(b.skipOrder))
	}
	if got := b.Push(1000, []byte{9}, t0.Add(60*time.Millisecond)); len(got) != 1 {
		t.Fatal("the most recently skipped sequence was forgotten")
	}
	if got := b.Push(1, []byte{9}, t0.Add(60*time.Millisecond)); len(got) != 0 {
		t.Fatal("the oldest of a thousand skipped sequences was still remembered")
	}
}

func TestResetForgetsSkippedSequences(t *testing.T) {
	t0 := time.Unix(100, 0)
	b := New(0, 64, 40*time.Millisecond)
	b.AcceptLate(time.Second)
	skipOne(t, b, t0)
	b.Reset()
	if len(b.skipped) != 0 || len(b.skipOrder) != 0 {
		t.Fatal("Reset kept skipped sequences from the old session")
	}
}
