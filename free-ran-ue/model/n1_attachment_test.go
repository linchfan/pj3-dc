package model

import (
	"bytes"
	"io"
	"testing"
	"testing/iotest"

	"github.com/stretchr/testify/require"
)

func TestN1AttachmentWire(t *testing.T) {
	id := AttachID{0xa5, 0x38}
	nas := []byte{0x7e, 0x02, 0x10, 0, 0xff}
	frame, err := FrameN1Attachment(5, id, nas)
	require.NoError(t, err)
	header := append([]byte{0, 'P', 'J', 'N', 1, 5}, id[:]...)
	require.Equal(t, append(append(header, 0, byte(len(nas))), nas...), frame)

	// Fragment every read and leave the following transaction intact.
	r := iotest.OneByteReader(bytes.NewReader(append(bytes.Clone(frame), frame...)))
	for range 2 {
		gotID, gotNAS, err := ReadN1Attachment(r, 5)
		require.NoError(t, err)
		require.Equal(t, id, gotID)
		require.Equal(t, nas, gotNAS)
	}
}

func TestN1AttachmentRejectsMalformedMetadata(t *testing.T) {
	nas := []byte{0x7e}
	id := AttachID{1}
	frame, err := FrameN1Attachment(5, id, nas)
	require.NoError(t, err)
	_, _, err = ReadN1Attachment(bytes.NewReader(frame), 4)
	require.ErrorContains(t, err, "expected 4")
	_, _, err = ReadN1Attachment(bytes.NewReader(frame[:len(frame)-1]), 5)
	require.ErrorIs(t, err, io.EOF)
	for _, tc := range []struct {
		index int
		value byte
		want  string
	}{
		{0, 1, "marker or version"}, {4, 2, "marker or version"},
		{n1AttachOffset, 0, "empty attach ID"}, {n1NASLengthOffset, 0xff, "NAS length"},
	} {
		bad := bytes.Clone(frame)
		bad[tc.index] = tc.value
		_, _, err := ReadN1Attachment(bytes.NewReader(bad), 5)
		require.ErrorContains(t, err, tc.want)
	}
}
