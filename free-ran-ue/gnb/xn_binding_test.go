package gnb

import (
	"encoding/hex"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/free-ran-ue/free-ran-ue/v2/model"
	"github.com/stretchr/testify/require"
)

func TestXnUDPBindAndForwardLoopback(t *testing.T) {
	g, req := newXnTestSecondary(t)
	session, _, err := g.prepareXnSession(t.Context(), testXnIP, req, time.Second)
	require.NoError(t, err)
	t.Cleanup(func() { g.releaseXnSession(session) })
	listener := session.listener
	var workers sync.WaitGroup
	workers.Go(func() { g.startDataPlaneProcessor(t.Context(), listener) })
	t.Cleanup(func() {
		_ = listener.Close()
		workers.Wait()
	})

	client := listenXnTestUDP(t)
	target := listener.LocalAddr().(*net.UDPAddr)
	require.NoError(t, client.SetDeadline(time.Now().Add(2*time.Second)))
	bind := model.UDPBindRequest{SessionAttachment: req.SessionAttachment}
	packet, err := bind.MarshalBinary()
	require.NoError(t, err)

	var buffer [256]byte
	for range 2 {
		// The second write simulates an ACK that the UE did not retain.
		_, err = client.WriteToUDP(packet, target)
		require.NoError(t, err)
		n, src, err := client.ReadFromUDP(buffer[:])
		require.NoError(t, err)
		require.Equal(t, target.AddrPort(), src.AddrPort())
		ack, err := model.ParseUDPBindACK(buffer[:n])
		require.NoError(t, err)
		require.Equal(t, model.UDPBindACK{SessionID: req.SessionID, AttachID: req.AttachID}, ack)
	}

	peer := udpPeer{listener, client.LocalAddr().(*net.UDPAddr).AddrPort()}
	found, ok := g.dataPlaneByPeer.Load(peer)
	require.True(t, ok)
	require.Same(t, session, found)
	found, ok = g.dataPlaneByTEID.Load(hex.EncodeToString(session.dlTeid))
	require.True(t, ok)
	require.Same(t, session, found)
	_, ok = g.xnPendingBindings.Load(xnPendingBinding{listener, req.SessionAttachment})
	require.False(t, ok)

	// A recognized control prefix with a malformed body must also be consumed.
	_, err = client.WriteToUDP(packet[:5], target)
	require.NoError(t, err)
	ip := []byte{0x45, 0, 0, 20}
	_, err = client.WriteToUDP(ip, target)
	require.NoError(t, err)
	select {
	case uplink := <-g.gtpChannel:
		require.Equal(t, session.ulTeid, uplink[4:8])
		require.Equal(t, ip, uplink[12:])
	case <-time.After(time.Second):
		t.Fatal("missing uplink payload")
	}

	dl := append([]byte{0x30, 0xff, 0, byte(len(ip))}, session.dlTeid...)
	forwardPacketToUe(append(dl, ip...), &g.dataPlaneByTEID, g.GnbLogger)
	n, src, err := client.ReadFromUDP(buffer[:])
	require.NoError(t, err)
	require.Equal(t, target.AddrPort(), src.AddrPort())
	require.Equal(t, ip, buffer[:n])
}

func TestXnUDPBindRejectsOtherAttachmentsAndPeerOverwrite(t *testing.T) {
	g, req := newXnTestSecondary(t)
	first, _, err := g.prepareXnSession(t.Context(), testXnIP, req, time.Second)
	require.NoError(t, err)
	t.Cleanup(func() { g.releaseXnSession(first) })
	listener := first.listener
	peer := net.UDPAddrFromAddrPort(netipTestPeer(50001))
	for _, invalid := range []model.SessionAttachment{
		{IMSI: "imsi-208930000000002", SessionID: req.SessionID, AttachID: req.AttachID},
		{IMSI: req.IMSI, SessionID: 6, AttachID: req.AttachID},
		{IMSI: req.IMSI, SessionID: req.SessionID, AttachID: model.NewAttachID()},
	} {
		require.False(t, g.bindXnPeer(listener, peer, model.UDPBindRequest{SessionAttachment: invalid}))
	}
	require.False(t, g.bindXnPeer(listenXnTestUDP(t), peer, model.UDPBindRequest{SessionAttachment: req.SessionAttachment}))
	require.Nil(t, first.dataPlaneAddress)
	require.True(t, g.bindXnPeer(listener, peer, model.UDPBindRequest{SessionAttachment: req.SessionAttachment}))
	require.False(t, g.bindXnPeer(listener, net.UDPAddrFromAddrPort(netipTestPeer(50002)), model.UDPBindRequest{SessionAttachment: req.SessionAttachment}))

	req.SessionID = 6
	second, _, err := g.prepareXnSession(t.Context(), testXnIP, req, time.Second)
	require.NoError(t, err)
	t.Cleanup(func() { g.releaseXnSession(second) })
	require.False(t, g.bindXnPeer(listener, peer, model.UDPBindRequest{SessionAttachment: req.SessionAttachment}))
	require.Nil(t, second.dataPlaneAddress)

	legacy := NewXnUe(req.IMSI, g.teidGenerator.AllocateTeid(), listener)
	g.publishDataPlane(req.IMSI, legacy)
	t.Cleanup(func() { g.releaseDataPlane(req.IMSI, legacy) })
	require.False(t, g.bindDataPlane(req.IMSI, peer, legacy))
	owner, ok := g.dataPlaneByPeer.Load(udpPeer{listener, peer.AddrPort()})
	require.True(t, ok)
	require.Same(t, first, owner)
	legacyPeer := net.UDPAddrFromAddrPort(netipTestPeer(50003))
	require.True(t, g.bindDataPlane(req.IMSI, legacyPeer, legacy))
	require.False(t, g.bindXnPeer(listener, legacyPeer, model.UDPBindRequest{SessionAttachment: req.SessionAttachment}))
}

func TestXnUDPBindDuringRelease(t *testing.T) {
	g, req := newXnTestSecondary(t)
	peer := net.UDPAddrFromAddrPort(netipTestPeer(50001))
	for range 40 {
		req.AttachID = model.NewAttachID()
		session, _, err := g.prepareXnSession(t.Context(), testXnIP, req, time.Second)
		require.NoError(t, err)
		bind := model.UDPBindRequest{SessionAttachment: req.SessionAttachment}
		var group sync.WaitGroup
		group.Go(func() { g.bindXnPeer(session.listener, peer, bind) })
		group.Go(func() { g.releaseXnSession(session) })
		group.Wait()
		g.releaseXnSession(session)
		require.False(t, g.bindXnPeer(session.listener, peer, bind))
		require.Nil(t, lookupXnTestSession(g, req))
		_, ok := g.xnPendingBindings.Load(xnPendingBinding{session.listener, req.SessionAttachment})
		require.False(t, ok)
		_, ok = g.dataPlaneByPeer.Load(udpPeer{session.listener, peer.AddrPort()})
		require.False(t, ok)
		_, ok = g.dataPlaneByTEID.Load(hex.EncodeToString(session.dlTeid))
		require.False(t, ok)
	}
	require.Equal(t, []byte{0, 0, 0, 1}, g.teidGenerator.AllocateTeid())
}

func netipTestPeer(port uint16) netip.AddrPort {
	return netip.AddrPortFrom(testXnIP, port)
}
