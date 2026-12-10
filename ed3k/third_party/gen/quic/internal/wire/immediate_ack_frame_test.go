package wire

import (
	"testing"

	"github.com/stretchr/testify/require"
	protocol "mymule/ed3k/third_party/gen/quic/internal/protocol"
	quicvarint "mymule/ed3k/third_party/gen/quic/quicvarint"
)

func TestImmediateAckFrame(t *testing.T) {
	frame := ImmediateAckFrame{}
	b, err := frame.Append(nil, protocol.Version1)
	require.NoError(t, err)

	val, l, err := quicvarint.Parse(b)
	require.NoError(t, err)
	require.Equal(t, uint64(FrameTypeImmediateAck), val)
	require.Equal(t, len(b), l)

	require.Len(t, b, int(frame.Length(protocol.Version1)))
}
