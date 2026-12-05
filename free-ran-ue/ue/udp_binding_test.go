package ue

import (
	"context"
	"net"
	"os"
	"testing"
	"time"

	"github.com/free-ran-ue/free-ran-ue/v2/logger"
	"github.com/free-ran-ue/free-ran-ue/v2/model"
	"github.com/stretchr/testify/require"
)

func TestSecondaryUDPBindRetriesAndChecksACK(t *testing.T) {
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	defer func() { _ = server.Close() }()
	require.NoError(t, server.SetDeadline(time.Now().Add(2*time.Second)))
	attachment := model.SessionAttachment{IMSI: "imsi-208930000000001", SessionID: 5, AttachID: model.NewAttachID()}
	var buffer [256]byte
	log := logger.NewUeLogger("error", "", true)
	ue := Ue{sessionMode: model.DualRAN, authentication: authentication{supi: "208930000000001"}, UeLogger: &log}
	session := &pduSessionContext{id: 5, attachID: attachment.AttachID, endpoint: udpEndpoint{
		ip: "127.0.0.1", port: server.LocalAddr().(*net.UDPAddr).Port, localIP: "127.0.0.1",
	}}
	result := make(chan error, 1)
	go func() {
		result <- ue.connectToRanDataPlane(t.Context(), session)
	}()

	n, first, err := server.ReadFromUDP(buffer[:])
	require.NoError(t, err)
	req, err := model.ParseUDPBindRequest(buffer[:n])
	require.NoError(t, err)
	require.Equal(t, attachment, req.SessionAttachment)
	for _, wrong := range []model.UDPBindACK{
		{SessionID: 4, AttachID: req.AttachID},
		{SessionID: req.SessionID, AttachID: model.NewAttachID()},
	} {
		packet, err := wrong.MarshalBinary()
		require.NoError(t, err)
		_, err = server.WriteToUDP(packet, first)
		require.NoError(t, err)
	}
	n, retry, err := server.ReadFromUDP(buffer[:])
	require.NoError(t, err)
	require.Equal(t, first.AddrPort(), retry.AddrPort())
	repeated, err := model.ParseUDPBindRequest(buffer[:n])
	require.NoError(t, err)
	require.Equal(t, req, repeated)
	ack, err := (model.UDPBindACK{SessionID: req.SessionID, AttachID: req.AttachID}).MarshalBinary()
	require.NoError(t, err)
	_, err = server.WriteToUDP(ack, retry)
	require.NoError(t, err)
	select {
	case err := <-result:
		require.NoError(t, err)
		defer func() { require.NoError(t, session.closeDataPlane()) }()
		require.Equal(t, first.AddrPort(), session.ranDataPlaneConn.LocalAddr().(*net.UDPAddr).AddrPort())
		require.Nil(t, session.dcDataPlaneConn)
		payload := []byte{0x45, 0, 0, 20}
		_, err = session.uplinkConn(payload).Write(payload)
		require.NoError(t, err)
		n, from, err := server.ReadFromUDP(buffer[:])
		require.NoError(t, err)
		require.Equal(t, first.AddrPort(), from.AddrPort())
		require.Equal(t, payload, buffer[:n])
	case <-time.After(time.Second):
		t.Fatal("UE did not accept the matching ACK")
	}
}

func TestSecondaryUDPBindTimeoutAndCancellation(t *testing.T) {
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	defer func() { _ = server.Close() }()
	endpoint := udpEndpoint{ip: "127.0.0.1", port: server.LocalAddr().(*net.UDPAddr).Port}
	req := model.SessionAttachment{IMSI: "imsi-208930000000001", SessionID: 5, AttachID: model.NewAttachID()}
	conn, err := bindSecondaryDataPlane(t.Context(), endpoint, req)
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	require.Nil(t, conn)

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	conn, err = bindSecondaryDataPlane(ctx, endpoint, req)
	require.ErrorIs(t, err, context.Canceled)
	require.Nil(t, conn)
}
