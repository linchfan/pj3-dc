package gnb

import (
	"encoding/hex"
	"net"
	"testing"
	"time"

	"github.com/free-ran-ue/free-ran-ue/v2/logger"
	"github.com/free5gc/ngap/aper"
	"github.com/free5gc/ngap/ie"
	"github.com/free5gc/ngap/message"
	"github.com/stretchr/testify/require"
)

func TestRanSessionLookupAndRelease(t *testing.T) {
	g := Gnb{teidGenerator: NewTeidGenerator(), ranUeNgapIdGenerator: NewRanUeNgapIdGenerator()}
	ue := NewRanUe(nil, g.ranUeNgapIdGenerator)
	g.ranUeConns.Store(ue.GetRanUeId(), ue)
	imsi := ue.GetMobileIdentityIMSI()
	first, err := ue.addSession(4, g.teidGenerator, nil)
	require.NoError(t, err)
	second, err := ue.addSession(5, g.teidGenerator, nil)
	require.NoError(t, err)
	_, err = ue.addSession(4, g.teidGenerator, nil)
	require.Error(t, err)
	require.NotEqual(t, first.GetDlTeid(), second.GetDlTeid())

	require.Same(t, first, ue.sessionForSetupItem(ie.PDUSessionResourceSetupItemSUReq{PDUSessionID: &ie.PDUSessionID{Value: 4}}))
	require.Same(t, second, ue.sessionForSetupItem(ie.PDUSessionResourceSetupItemSUReq{PDUSessionID: &ie.PDUSessionID{Value: 5}}))
	require.Nil(t, ue.sessionForSetupItem(ie.PDUSessionResourceSetupItemSUReq{PDUSessionID: &ie.PDUSessionID{Value: 260}}))
	require.Nil(t, ue.session(6))
	require.True(t, first.startSetup())
	require.False(t, first.startSetup())
	first.established = true
	require.Equal(t, []int64{4}, ue.establishedSessionIDs())

	peer := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 31000}
	g.publishDataPlane(imsi, first)
	require.True(t, g.bindDataPlane(imsi, peer, first))
	g.publishDataPlane(imsi, second)
	g.releaseDataPlane(imsi, first)
	g.releaseDataPlane(imsi, first)
	_, found := g.dataPlaneByTEID.Load(hex.EncodeToString(first.GetDlTeid()))
	require.False(t, found)
	value, found := g.pendingBindings.Load(pendingBinding{nil, imsi})
	require.True(t, found)
	require.Same(t, second, value)
	require.False(t, g.bindDataPlane(imsi, peer, first))
	require.True(t, g.bindDataPlane(imsi, peer, second))
	g.releaseDataPlane(imsi, first)
	value, found = g.dataPlaneByPeer.Load(udpPeer{nil, peer.AddrPort()})
	require.True(t, found)
	require.Same(t, second, value)

	g.releaseRanUe(ue)
	g.releaseRanUe(ue)
	_, found = g.ranUeConns.Load(ue.GetRanUeId())
	require.False(t, found)
	_, found = g.pendingBindings.Load(pendingBinding{nil, imsi})
	require.False(t, found)
	_, found = g.dataPlaneByPeer.Load(udpPeer{nil, peer.AddrPort()})
	require.False(t, found)
	_, found = g.dataPlaneByTEID.Load(hex.EncodeToString(second.GetDlTeid()))
	require.False(t, found)
	require.Nil(t, ue.session(5))
	require.Equal(t, first.GetDlTeid(), g.teidGenerator.AllocateTeid())
	require.Equal(t, second.GetDlTeid(), g.teidGenerator.AllocateTeid())
	require.Equal(t, ue.GetRanUeId(), g.ranUeNgapIdGenerator.AllocateRanUeId())
}

func TestDataPlaneRoutesRANSessionsAndLegacyXn(t *testing.T) {
	log := logger.NewGnbLogger("error", "", true)
	g := Gnb{
		GnbLogger: &log, teidGenerator: NewTeidGenerator(),
		ranUeNgapIdGenerator: NewRanUeNgapIdGenerator(), gtpChannel: make(chan []byte, 1),
	}
	bindUDP := func(t *testing.T) *net.UDPConn {
		t.Helper()
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		require.NoError(t, err)
		t.Cleanup(func() { _ = conn.Close() })
		return conn
	}
	listener, listener2 := bindUDP(t), bindUDP(t)
	ue := NewRanUe(nil, g.ranUeNgapIdGenerator)
	first, err := ue.addSession(4, g.teidGenerator, listener)
	require.NoError(t, err)
	second, err := ue.addSession(5, g.teidGenerator, listener2)
	require.NoError(t, err)
	xn := NewXnUe("imsi-secondary-test", g.teidGenerator.AllocateTeid(), listener)
	sharedPeer, xnPeer := bindUDP(t), bindUDP(t)
	targets := []struct {
		ctx  dataPlaneContext
		peer *net.UDPConn
		imsi string
		ul   []byte
	}{
		{first, sharedPeer, ue.GetMobileIdentityIMSI(), []byte{0, 0, 0, 11}},
		{second, sharedPeer, ue.GetMobileIdentityIMSI(), []byte{0, 0, 0, 22}},
		{xn, xnPeer, xn.GetIMSI(), []byte{0, 0, 0, 33}},
	}
	for _, target := range targets {
		target.ctx.dataPlane().SetUlTeid(target.ul)
		g.publishDataPlane(target.imsi, target.ctx)
	}
	for _, target := range targets {
		require.True(t, g.bindDataPlane(target.imsi, target.peer.LocalAddr().(*net.UDPAddr), target.ctx))
	}
	for i, target := range targets {
		payload := []byte{0x45, byte(i)}
		plane := target.ctx.dataPlane()
		dlKey := hex.EncodeToString(plane.GetDlTeid())
		got, found := g.dataPlaneByTEID.Load(dlKey)
		require.True(t, found)
		require.Same(t, target.ctx, got)

		g.handleUeDataPlanePacket(t.Context(), plane.listener, target.peer.LocalAddr().(*net.UDPAddr), payload)
		select {
		case uplink := <-g.gtpChannel:
			require.Equal(t, target.ul, uplink[4:8])
			require.Equal(t, payload, uplink[12:])
		default:
			t.Fatal("missing uplink GTP-U packet")
		}

		downlink := append([]byte{0x30, 0xff, 0, byte(len(payload))}, plane.GetDlTeid()...)
		forwardPacketToUe(append(downlink, payload...), &g.dataPlaneByTEID, &log)
		require.NoError(t, target.peer.SetReadDeadline(time.Now().Add(time.Second)))
		buffer := make([]byte, 32)
		n, source, err := target.peer.ReadFromUDP(buffer)
		require.NoError(t, err)
		require.Equal(t, plane.listener.LocalAddr().String(), source.String())
		require.Equal(t, payload, buffer[:n])
	}
	g.releaseDataPlane(ue.GetMobileIdentityIMSI(), first)
	_, found := g.dataPlaneByPeer.Load(udpPeer{listener, sharedPeer.LocalAddr().(*net.UDPAddr).AddrPort()})
	require.False(t, found)
	active, found := g.dataPlaneByPeer.Load(udpPeer{listener2, sharedPeer.LocalAddr().(*net.UDPAddr).AddrPort()})
	require.True(t, found)
	require.Same(t, second, active)
	g.releaseRanUe(ue)
	g.releaseDataPlane(xn.GetIMSI(), xn)
}

func TestDataPlaneReleaseDuringBind(t *testing.T) {
	g := Gnb{teidGenerator: NewTeidGenerator()}
	imsi := "imsi-reconnect-test"
	peer := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 32000}
	old := NewXnUe(imsi, g.teidGenerator.AllocateTeid(), nil)
	replacement := NewXnUe(imsi, g.teidGenerator.AllocateTeid(), nil)
	g.publishDataPlane(imsi, old)
	require.True(t, g.bindDataPlane(imsi, peer, old))
	g.publishDataPlane(imsi, replacement)
	require.True(t, g.bindDataPlane(imsi, peer, replacement))
	g.releaseDataPlane(imsi, old)
	value, found := g.dataPlaneByPeer.Load(udpPeer{nil, peer.AddrPort()})
	require.True(t, found)
	require.Same(t, replacement, value)

	pending := NewXnUe(imsi, g.teidGenerator.AllocateTeid(), nil)
	g.publishDataPlane(imsi, pending)
	newPeer := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 32001}
	done := make(chan struct{})
	go func() {
		defer close(done)
		g.bindDataPlane(imsi, newPeer, pending)
	}()
	g.releaseDataPlane(imsi, pending)
	<-done
	_, found = g.dataPlaneByPeer.Load(udpPeer{nil, newPeer.AddrPort()})
	require.False(t, found)
	_, found = g.pendingBindings.Load(pendingBinding{nil, imsi})
	require.False(t, found)
	g.releaseDataPlane(imsi, replacement)
}

func TestN1RemainsOpenForDeregistrationAccept(t *testing.T) {
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	defer func() { _ = listener.Close() }()
	ue, err := net.DialTCP("tcp4", nil, listener.Addr().(*net.TCPAddr))
	require.NoError(t, err)
	ran, err := listener.AcceptTCP()
	require.NoError(t, err)
	defer func() { _ = ran.Close() }()
	defer func() { _ = ue.Close() }()

	result := make(chan error, 1)
	go func() { result <- waitForUeClose(ran) }()
	go func() { _, _ = ran.Write([]byte{0x46}) }()

	require.NoError(t, ue.SetReadDeadline(time.Now().Add(time.Second)))
	var reply [1]byte
	_, err = ue.Read(reply[:])
	require.NoError(t, err)
	require.Equal(t, byte(0x46), reply[0])
	require.NoError(t, ue.Close())
	require.NoError(t, <-result)
}

func TestRepublishingBoundDataPlaneKeepsPeer(t *testing.T) {
	g := Gnb{teidGenerator: NewTeidGenerator()}
	imsi := "imsi-test"
	target := NewXnUe(imsi, g.teidGenerator.AllocateTeid(), nil)
	peer := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 32000}
	g.publishDataPlane(imsi, target)
	require.True(t, g.bindDataPlane(imsi, peer, target))
	g.publishDataPlane(imsi, target)
	_, found := g.pendingBindings.Load(pendingBinding{nil, imsi})
	require.False(t, found)
	g.releaseDataPlane(imsi, target)
	_, found = g.dataPlaneByPeer.Load(udpPeer{nil, peer.AddrPort()})
	require.False(t, found)
}

func TestInitialSetupRequiresNASBeforePublishingTunnel(t *testing.T) {
	session := &ranPduSession{id: 4}
	require.ErrorContains(t, setupPduSessionResource(nil, nil, session, ie.PDUSessionResourceSetupItemSUReq{}, nil), "missing NAS PDU")
	require.Empty(t, session.ulTeid)
}

func TestLegacyXnSetupUsesSession4Transfer(t *testing.T) {
	makeItem := func(id int64, teid []byte) ie.PDUSessionResourceSetupItemSUReq {
		t.Helper()
		tunnel := buildDCQosFlowPerTNLInformationItem(teid, "127.0.0.1")
		transfer := &ie.PDUSessionResourceSetupRequestTransfer{
			ProtocolIEs: &ie.ProtocolIEContainerPDUSessionResourceSetupRequestTransferIEs{
				List: []ie.PDUSessionResourceSetupRequestTransferIEs{{
					AdditionalULNGUUPTNLInformation: &ie.UPTransportLayerInformationList{
						List: []ie.UPTransportLayerInformationItem{{
							NGUUPTNLInformation: tunnel.QosFlowPerTNLInformation.UPTransportLayerInformation,
						}},
					},
				}},
			},
		}
		raw, err := ie.MarshalBinary(transfer)
		require.NoError(t, err)
		octets := aper.OctetString(raw)
		return ie.PDUSessionResourceSetupItemSUReq{
			PDUSessionID:                           &ie.PDUSessionID{Value: id},
			PDUSessionResourceSetupRequestTransfer: &octets,
		}
	}

	want := []byte{0, 0, 0, 44}
	list := &ie.PDUSessionResourceSetupListSUReq{
		List: []ie.PDUSessionResourceSetupItemSUReq{
			makeItem(4, want),
			makeItem(5, []byte{0, 0, 0, 55}),
		},
	}
	msg := &message.PDUSessionResourceSetupRequest{PDUSessionResourceSetupListSUReq: list}
	transfer, err := legacyXnSetupTransfer(msg)
	require.NoError(t, err)
	tunnel := transfer.ProtocolIEs.List[0].AdditionalULNGUUPTNLInformation.List[0].NGUUPTNLInformation.Choice.(*ie.GTPTunnel)
	require.Equal(t, want, []byte(tunnel.GTPTEID.Value))

	list.List[0].PDUSessionResourceSetupRequestTransfer = nil
	_, err = legacyXnSetupTransfer(msg)
	require.ErrorContains(t, err, "missing Xn setup transfer for PDU session 4")
	list.List = list.List[1:]
	_, err = legacyXnSetupTransfer(msg)
	require.ErrorContains(t, err, "PDU session 4 missing")
}
