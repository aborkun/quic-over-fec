// SPDX-License-Identifier: MIT

package quic

import (
	"testing"

	"github.com/quic-go/quic-go/internal/ackhandler"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/wire"
)

func TestClassifyShortHeaderPacket64KiBThreshold(t *testing.T) {
	makePkt := func(offset protocol.ByteCount) shortHeaderPacket {
		return shortHeaderPacket{
			StreamFrames: []ackhandler.StreamFrame{
				{Frame: &wire.StreamFrame{Offset: offset}},
			},
		}
	}

	cases := []struct {
		name string
		pkt  shortHeaderPacket
		size protocol.ByteCount
		want uint8
	}{
		{"control_no_stream", shortHeaderPacket{}, 1200, 1},
		{"small_packet", makePkt(100000), 599, 1},
		{"stream_offset_0", makePkt(0), 1200, 1},
		{"stream_offset_32KiB", makePkt(32768), 1200, 1},
		{"stream_offset_64KiB_minus_1", makePkt(65535), 1200, 1},
		{"stream_offset_64KiB_bulk", makePkt(65536), 1200, 0},
		{"stream_offset_64KiB_small_tail", makePkt(65536), 400, 1},
	}

	for _, tc := range cases {
		if got := classifyShortHeaderPacket(tc.pkt, tc.size); got != tc.want {
			t.Errorf("%s: classifyShortHeaderPacket = %d, want %d", tc.name, got, tc.want)
		}
	}
}
