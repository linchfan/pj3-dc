package gnb

import (
	"context"
	"encoding/hex"
	"net"
	"testing"
	"time"

	"github.com/free-ran-ue/free-ran-ue/v2/logger"
	"github.com/free-ran-ue/free-ran-ue/v2/model"
	"github.com/free5gc/ngap/aper"
	"github.com/free5gc/ngap/ie"
	"github.com/free5gc/ngap/message"
	"github.com/stretchr/testify/require"
)

func TestPrepareUeSessionsByMode(t *testing.T) {
	for _, tc := range []struct {
		name       string
		staticNrdc bool
		secondPort int
		mode       model.PduSessionMode
		count      int
	}{
		{"single RAN", false, 31416, model.SingleRAN, 2},
		{"dual RAN", true, 31416, model.DualRAN, 2},
		{"legacy NR-DC", true, 0, model.LegacyNRDC, 1},
		{"single session without NR-DC", false, 0, model.SingleRAN, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := Gnb{
				sessionMode:          model.SelectPduSessionMode(tc.staticNrdc, tc.secondPort),
				ranDataPlanePort2:    tc.secondPort,
				ranDataPlaneServer:   &net.UDPConn{},
				teidGenerator:        NewTeidGenerator(),
				ranUeNgapIdGenerator: NewRanUeNgapIdGenerator(),
				xnInterface:          xnInterface{xnDialIp: "10.0.1.4", xnDialPort: 31415},
			}
			if tc.mode == model.SingleRAN && tc.count == 2 {
				g.ranDataPlaneServer2 = &net.UDPConn{}
			}
			ue := NewRanUe(nil, g.ranUeNgapIdGenerator)
			require.Equal(t, tc.mode, g.sessionMode)
			sessions, err := g.prepareUeSessions(ue)
			require.NoError(t, err)
			require.Len(t, sessions, tc.count)
			require.Same(t, sessions[0], ue.session(4))
			require.Same(t, g.ranDataPlaneServer, sessions[0].local.listener)
			require.Empty(t, sessions[0].secondary)

			switch tc.mode {
			case model.DualRAN:
				require.Nil(t, g.ranDataPlaneServer2)
				require.Same(t, sessions[1], ue.session(5))
				require.Nil(t, sessions[1].local)
				require.Equal(t, "10.0.1.4:31415", sessions[1].secondary)
				require.Equal(t, []byte{0, 0, 0, 2}, g.teidGenerator.AllocateTeid())
			case model.SingleRAN:
				if tc.count == 2 {
					require.Same(t, g.ranDataPlaneServer2, ue.session(5).local.listener)
					require.Empty(t, ue.session(5).secondary)
				}
			case model.LegacyNRDC:
				require.Nil(t, ue.session(5))
			}
			g.releaseRanUe(ue)
		})
	}
}

func TestRemoteSessionSetupCancellationAndRelease(t *testing.T) {
	g := Gnb{teidGenerator: NewTeidGenerator(), ranUeNgapIdGenerator: NewRanUeNgapIdGenerator()}
	ue := NewRanUe(nil, g.ranUeNgapIdGenerator)
	local, err := ue.addSession(4, g.teidGenerator, nil, "")
	require.NoError(t, err)
	remote, err := ue.addSession(5, nil, nil, "10.0.1.4:31415")
	require.NoError(t, err)
	_, err = ue.addSession(5, nil, nil, remote.secondary)
	require.ErrorContains(t, err, "already exists")
	require.True(t, local.startSetup())
	require.True(t, local.markEstablished())
	require.False(t, remote.startSetup())
	require.NoError(t, remote.setAttachment(t.Context(), model.NewAttachID()))
	require.True(t, remote.startSetup())
	require.False(t, remote.startSetup())
	require.ErrorContains(t, remote.setAttachment(t.Context(), model.NewAttachID()), "duplicate")

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	require.ErrorIs(t, g.processUePduSessionEstablishment(ctx, ue, remote), context.Canceled)
	require.False(t, remote.markEstablished())
	require.False(t, remote.startSetup())
	require.Equal(t, []int64{4}, ue.n3ResourcesToDeactivate())
	require.False(t, local.local.closed)

	g.releaseRanUe(ue)
	g.releaseRanUe(ue)
	require.True(t, local.local.closed)
	require.Equal(t, sessionReleased, remote.state)
	require.False(t, remote.markEstablished())
	require.Nil(t, ue.session(5))
	require.Equal(t, local.local.GetDlTeid(), g.teidGenerator.AllocateTeid())
}

func TestWrongRemoteSessionMetadataStopsBeforeN2(t *testing.T) {
	log := logger.NewGnbLogger("error", "", true)
	g := Gnb{GnbLogger: &log, sessionMode: model.DualRAN}
	ran, peer := net.Pipe()
	t.Cleanup(func() { _ = ran.Close() })
	t.Cleanup(func() { _ = peer.Close() })
	require.NoError(t, peer.SetWriteDeadline(time.Now().Add(time.Second)))
	ue := NewRanUe(ran, NewRanUeNgapIdGenerator())
	remote, err := ue.addSession(5, nil, nil, "10.0.1.4:31415")
	require.NoError(t, err)

	result := make(chan error, 1)
	go func() { result <- g.processUePduSessionEstablishment(t.Context(), ue, remote) }()
	frame, err := model.FrameN1Attachment(4, model.NewAttachID(), []byte{0x7e})
	require.NoError(t, err)
	_, err = peer.Write(frame[:24]) // Master rejects the header without consuming the NAS body.
	require.NoError(t, err)
	err = <-result
	require.ErrorIs(t, err, errInvalidSessionAttachment)
	require.ErrorContains(t, err, "N1 attachment session ID 4, expected 5")
	require.Empty(t, ue.n3ResourcesToDeactivate())
	require.False(t, remote.startSetup())
	require.ErrorContains(t, g.processUePduSessionModifyIndication(ue), "unavailable in Dual RAN mode")
}

func TestGnbRejectsInvalidSessionEndpoints(t *testing.T) {
	g := Gnb{
		sessionMode: model.DualRAN, ranDataPlaneIp: "10.0.2.3",
		ranDataPlanePort: 31414, ranDataPlanePort2: 31416,
	}
	require.ErrorContains(t, g.Start(t.Context()), "staticNrdc requires xnInterface.enable")
	g.xnInterface = xnInterface{enable: true, xnListenIp: "10.0.1.2", xnListenPort: 31415}
	require.ErrorContains(t, g.Start(t.Context()), "invalid xnDialIp")
	g.xnDialIp = "10.0.1.4"
	require.ErrorContains(t, g.Start(t.Context()), "invalid xnDialPort")
	g.sessionMode = model.SingleRAN
	g.ranDataPlanePort2 = g.ranDataPlanePort
	require.ErrorContains(t, g.Start(t.Context()), "ranDataPlanePort2 must differ")
}

func TestRanSessionLookupAndRelease(t *testing.T) {
	g := Gnb{teidGenerator: NewTeidGenerator(), ranUeNgapIdGenerator: NewRanUeNgapIdGenerator()}
	ue := NewRanUe(nil, g.ranUeNgapIdGenerator)
	g.ranUeConns.Store(ue.GetRanUeId(), ue)
	imsi := ue.GetMobileIdentityIMSI()
	first, err := ue.addSession(4, g.teidGenerator, nil, "")
	require.NoError(t, err)
	second, err := ue.addSession(5, g.teidGenerator, nil, "")
	require.NoError(t, err)
	_, err = ue.addSession(4, g.teidGenerator, nil, "")
	require.Error(t, err)
	require.NotEqual(t, first.local.GetDlTeid(), second.local.GetDlTeid())

	require.Same(t, first, ue.sessionForSetupItem(ie.PDUSessionResourceSetupItemSUReq{PDUSessionID: &ie.PDUSessionID{Value: 4}}))
	require.Same(t, second, ue.sessionForSetupItem(ie.PDUSessionResourceSetupItemSUReq{PDUSessionID: &ie.PDUSessionID{Value: 5}}))
	require.Nil(t, ue.sessionForSetupItem(ie.PDUSessionResourceSetupItemSUReq{PDUSessionID: &ie.PDUSessionID{Value: 260}}))
	require.Nil(t, ue.session(6))
	require.True(t, first.startSetup())
	require.False(t, first.startSetup())
	require.True(t, first.markEstablished())
	require.Equal(t, []int64{4}, ue.n3ResourcesToDeactivate())

	peer := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 31000}
	g.publishDataPlane(imsi, first.local)
	require.True(t, g.bindDataPlane(imsi, peer, first.local))
	g.publishDataPlane(imsi, second.local)
	g.releaseDataPlane(imsi, first.local)
	g.releaseDataPlane(imsi, first.local)
	_, found := g.dataPlaneByTEID.Load(hex.EncodeToString(first.local.GetDlTeid()))
	require.False(t, found)
	value, found := g.pendingBindings.Load(pendingBinding{nil, imsi})
	require.True(t, found)
	require.Same(t, second.local, value)
	require.False(t, g.bindDataPlane(imsi, peer, first.local))
	require.True(t, g.bindDataPlane(imsi, peer, second.local))
	g.releaseDataPlane(imsi, first.local)
	value, found = g.dataPlaneByPeer.Load(udpPeer{nil, peer.AddrPort()})
	require.True(t, found)
	require.Same(t, second.local, value)

	g.releaseRanUe(ue)
	g.releaseRanUe(ue)
	_, found = g.ranUeConns.Load(ue.GetRanUeId())
	require.False(t, found)
	_, found = g.pendingBindings.Load(pendingBinding{nil, imsi})
	require.False(t, found)
	_, found = g.dataPlaneByPeer.Load(udpPeer{nil, peer.AddrPort()})
	require.False(t, found)
	_, found = g.dataPlaneByTEID.Load(hex.EncodeToString(second.local.GetDlTeid()))
	require.False(t, found)
	require.Nil(t, ue.session(5))
	require.Equal(t, first.local.GetDlTeid(), g.teidGenerator.AllocateTeid())
	require.Equal(t, second.local.GetDlTeid(), g.teidGenerator.AllocateTeid())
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
	first, err := ue.addSession(4, g.teidGenerator, listener, "")
	require.NoError(t, err)
	second, err := ue.addSession(5, g.teidGenerator, listener2, "")
	require.NoError(t, err)
	xn := NewXnUe("imsi-secondary-test", g.teidGenerator.AllocateTeid(), listener)
	sharedPeer, xnPeer := bindUDP(t), bindUDP(t)
	targets := []struct {
		ctx  dataPlaneContext
		peer *net.UDPConn
		imsi string
		ul   []byte
	}{
		{first.local, sharedPeer, ue.GetMobileIdentityIMSI(), []byte{0, 0, 0, 11}},
		{second.local, sharedPeer, ue.GetMobileIdentityIMSI(), []byte{0, 0, 0, 22}},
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
	g.releaseDataPlane(ue.GetMobileIdentityIMSI(), first.local)
	_, found := g.dataPlaneByPeer.Load(udpPeer{listener, sharedPeer.LocalAddr().(*net.UDPAddr).AddrPort()})
	require.False(t, found)
	active, found := g.dataPlaneByPeer.Load(udpPeer{listener2, sharedPeer.LocalAddr().(*net.UDPAddr).AddrPort()})
	require.True(t, found)
	require.Same(t, second.local, active)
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
	session := &ranPduSession{state: sessionSettingUp, id: 4, local: &ranDataPlane{}}
	require.ErrorContains(t, setupPduSessionResource(nil, nil, session, ie.PDUSessionResourceSetupItemSUReq{}, nil), "missing NAS PDU")
	require.Empty(t, session.local.ulTeid)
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
