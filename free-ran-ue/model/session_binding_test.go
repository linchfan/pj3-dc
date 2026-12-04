package model

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestUDPBindingWireFormat(t *testing.T) {
	a := SessionAttachment{
		IMSI: "imsi-208930000000001", SessionID: 5,
		AttachID: AttachID{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
	}
	req := UDPBindRequest{SessionAttachment: a}
	packet, err := req.MarshalBinary()
	require.NoError(t, err)
	header := append([]byte{0, 'P', 'J', 'B', 1, 1, 5}, a.AttachID[:]...)
	require.Equal(t, append(bytes.Clone(header), a.IMSI...), packet)
	decodedReq, err := ParseUDPBindRequest(packet)
	require.NoError(t, err)
	require.Equal(t, req, decodedReq)
	ack := UDPBindACK{SessionID: a.SessionID, AttachID: a.AttachID}
	raw, err := ack.MarshalBinary()
	require.NoError(t, err)
	header[5] = 2
	require.Equal(t, header, raw)
	decodedACK, err := ParseUDPBindACK(raw)
	require.NoError(t, err)
	require.Equal(t, ack, decodedACK)
	require.True(t, IsUDPBindControl(raw))
	require.False(t, IsUDPBindControl([]byte{0x45, 0, 0, 0}))
	_, err = ParseUDPBindACK(packet)
	require.Error(t, err)
	_, err = ParseUDPBindRequest(raw)
	require.Error(t, err)
	_, err = ParseUDPBindRequest(append(packet, '9'))
	require.Error(t, err)
	packet[4]++
	_, err = ParseUDPBindRequest(packet)
	require.Error(t, err)
}

func TestAttachIDRequiresFullHexEncoding(t *testing.T) {
	var id AttachID
	for _, input := range []string{`"deadbeef"`, `"zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"`,
		`"0123456789abcdef0123456789abcdef00"`} {
		require.Error(t, json.Unmarshal([]byte(input), &id))
	}
	require.NoError(t, json.Unmarshal([]byte(`"0123456789abcdef0123456789abcdef"`), &id))
	require.NotEqual(t, AttachID{}, id)
}
