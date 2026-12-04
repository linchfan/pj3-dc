package ue

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/free-ran-ue/free-ran-ue/v2/logger"
	"github.com/free-ran-ue/free-ran-ue/v2/model"
	"github.com/free5gc/nas/ie"
	"github.com/free5gc/nas/message"
	"github.com/stretchr/testify/require"
)

func sessionAccept(t *testing.T, id uint8, addr []byte, dnn, flow string) *message.DLNASTransport {
	t.Helper()
	accept := &message.PDUSessEstAccept{
		PDUSessId:           id,
		SelectedPDUSessType: &ie.PDUSessType{Value: ie.PDUSessType_IPv4},
		SelectedSSCMode:     &ie.SSCMode{Mode: ie.SSCMODE1},
		SessAMBR:            &ie.SessAMBR{},
		PDUAddr:             &ie.PDUAddr{IPv4: addr},
		DNN:                 &ie.DNN{Value: dnn},
		SNSSAI:              &ie.SNSSAI{SST: 1, SD: "010203"},
		AuthoQosRules: &ie.QosRules{Rules: []ie.QosRule{{
			RuleId: 1,
			OpCode: ie.OpCode_CreateNewQosRule,
			PktFilterList: []ie.PacketFilter{{
				Dir:      ie.PFD_Uplink,
				Id:       1,
				Contents: ie.PacketFilterContents{RemoteAddr: flow, LocalAddr: "assigned"},
			}},
			QFI: 1,
		}}},
	}
	raw, err := accept.MarshalBinary()
	require.NoError(t, err)
	return &message.DLNASTransport{
		PayloadCntr: &ie.PayloadCntr{Contents: raw},
		PDUSessID:   &ie.PDUSessId2{Value: id},
	}
}

func TestSessionEstablishmentAcceptIsolation(t *testing.T) {
	log := logger.NewUeLogger("error", "", true)
	cfg := &model.UeConfig{}
	cfg.Ue.PduSession.Snssai.Sst = "1"
	ue := NewUe(cfg, &log)
	require.Len(t, ue.sessions, 1)
	primary := ue.sessions[4]
	require.NotNil(t, primary)
	secondary := &pduSessionContext{id: 5}
	ue.sessions[5] = secondary

	first := sessionAccept(t, 4, []byte{10, 60, 0, 1}, "internet", "192.0.2.0/24")
	second := sessionAccept(t, 5, []byte{10, 60, 0, 2}, "test", "198.51.100.0/24")
	require.NoError(t, ue.extractUeInformationFromNasPduSessionEstablishmentAccept(4, first))
	require.Error(t, ue.extractUeInformationFromNasPduSessionEstablishmentAccept(4, second))
	require.Empty(t, secondary.accept.ueIp)

	second.PDUSessID.Value = 4
	require.Error(t, ue.extractUeInformationFromNasPduSessionEstablishmentAccept(5, second))
	second.PDUSessID = nil
	require.NoError(t, ue.extractUeInformationFromNasPduSessionEstablishmentAccept(5, second))

	require.Equal(t, "10.60.0.1", ue.GetUeIp())
	require.Equal(t, "internet", primary.accept.dnn)
	require.Equal(t, []string{"192.0.2.0/24"}, primary.specifiedFlow)
	require.Equal(t, "10.60.0.2", secondary.accept.ueIp)
	require.Equal(t, "test", secondary.accept.dnn)
	require.Equal(t, []string{"198.51.100.0/24"}, secondary.specifiedFlow)
	require.Equal(t, [3]uint8{1, 2, 3}, secondary.accept.sd)
}

func TestSessionNrdcRoutingAndCleanup(t *testing.T) {
	primary, primaryPeer := net.Pipe()
	defer func() { _ = primaryPeer.Close() }()
	secondary, secondaryPeer := net.Pipe()
	defer func() { _ = secondaryPeer.Close() }()
	tun, tunPeer := net.Pipe()
	defer func() { _ = tunPeer.Close() }()

	ctx, cancel := context.WithCancel(t.Context())
	session := &pduSessionContext{
		id:               4,
		tun:              tun,
		cancel:           cancel,
		ranDataPlaneConn: primary,
		dcDataPlaneConn:  secondary,
		nrdcEnabled:      true,
		specifiedFlow:    []string{"192.0.2.0/24"},
	}
	packet := make([]byte, 20)
	packet[0] = 0x45
	copy(packet[16:], []byte{192, 0, 2, 42})
	require.Same(t, secondary, session.uplinkConn(packet))
	copy(packet[16:], []byte{198, 51, 100, 42})
	require.Same(t, primary, session.uplinkConn(packet))
	session.nrdcEnabled = false
	copy(packet[16:], []byte{192, 0, 2, 42})
	require.Same(t, primary, session.uplinkConn(packet))

	log := logger.NewUeLogger("error", "", true)
	ue := Ue{UeLogger: &log}
	session.ioWorkers.Go(func() { ue.readDataPlane(ctx, tun, make(chan []byte), true) })
	require.NoError(t, session.closeDataPlane())
	for _, peer := range []net.Conn{primaryPeer, secondaryPeer, tunPeer} {
		_, err := peer.Write(packet)
		require.Error(t, err)
	}
	require.NoError(t, session.closeDataPlane())
}

func TestSessionModeEndpoints(t *testing.T) {
	log := logger.NewUeLogger("error", "", true)
	cfg := &model.UeConfig{}
	cfg.Ue.PduSession.Snssai.Sst = "1"
	cfg.Ue.UeTunnelDevice = "ueTun0"
	cfg.Ue.UeTunnelDevice2 = "ueTun1"
	cfg.Ue.RanDataPlaneIp = "10.0.2.3"
	cfg.Ue.LocalDataPlaneIp = "10.0.2.2"
	cfg.Ue.RanDataPlanePort = 31414
	cfg.Ue.RanDataPlanePort2 = 31416
	cfg.Ue.Nrdc.DcRanDataPlane = model.DcDataPlaneIE{Ip: "10.0.2.4", Port: 31414}
	cfg.Ue.Nrdc.DcLocalDataPlaneIp = "10.0.2.5"
	master := udpEndpoint{ip: "10.0.2.3", port: 31414, localIP: "10.0.2.2"}
	secondary := udpEndpoint{ip: "10.0.2.4", port: 31414, localIP: "10.0.2.5"}

	single := NewUe(cfg, &log)
	require.NoError(t, single.sessionConfigErr)
	require.Equal(t, model.SingleRAN, single.sessionMode)
	require.Len(t, single.sessions, 2)
	first, second := single.sessions[4], single.sessions[5]
	require.Equal(t, "ueTun0", first.tunName)
	require.Equal(t, "ueTun1", second.tunName)
	require.Equal(t, master, first.endpoint)
	require.Equal(t, udpEndpoint{ip: master.ip, port: 31416, localIP: master.localIP}, second.endpoint)
	require.False(t, first.nrdcEnabled)
	require.NotSame(t, first.request.sNssai, second.request.sNssai)

	cfg.Ue.Nrdc.Enable = true
	dual := NewUe(cfg, &log)
	require.NoError(t, dual.sessionConfigErr)
	require.Equal(t, model.DualRAN, dual.sessionMode)
	require.Len(t, dual.sessions, 2)
	require.Equal(t, master, dual.sessions[4].endpoint)
	require.Equal(t, secondary, dual.sessions[5].endpoint)
	require.Equal(t, "ueTun1", dual.sessions[5].tunName)
	require.False(t, dual.sessions[4].nrdcEnabled)
	require.False(t, dual.sessions[5].nrdcEnabled)
	require.Empty(t, dual.sessions[4].legacyEndpoint)
	dual.updateDataPlane(t.Context(), dual.sessions[4])
	require.False(t, dual.sessions[4].nrdcEnabled)

	cfg.Ue.RanDataPlanePort2 = 0
	legacy := NewUe(cfg, &log)
	require.NoError(t, legacy.sessionConfigErr)
	require.Equal(t, model.LegacyNRDC, legacy.sessionMode)
	require.Len(t, legacy.sessions, 1)
	require.True(t, legacy.sessions[4].nrdcEnabled)
	require.Equal(t, master, legacy.sessions[4].endpoint)
	require.Equal(t, secondary, legacy.sessions[4].legacyEndpoint)
}

func TestStartRejectsInvalidSessionEndpoints(t *testing.T) {
	log := logger.NewUeLogger("error", "", true)
	cfg := &model.UeConfig{Ue: model.UeIE{
		RanDataPlaneIp:    "10.0.2.3",
		RanDataPlanePort:  31414,
		RanDataPlanePort2: 31414,
		PduSession:        model.PduSessionIE{Snssai: model.SnssaiIE{Sst: "1"}},
	}}
	require.ErrorContains(t, NewUe(cfg, &log).Start(t.Context(), nil), "ranDataPlanePort2 must differ")
	cfg.Ue.Nrdc.Enable = true
	require.ErrorContains(t, NewUe(cfg, &log).Start(t.Context(), nil), "invalid nrdc dc ran data plane ip")
	cfg.Ue.Nrdc.DcRanDataPlane.Ip = "10.0.2.4"
	require.ErrorContains(t, NewUe(cfg, &log).Start(t.Context(), nil), "invalid nrdc dc ran data plane port")
	cfg.Ue.Nrdc.DcRanDataPlane.Port = 31414
	cfg.Ue.Nrdc.DcRanDataPlane.Ip = cfg.Ue.RanDataPlaneIp
	require.ErrorContains(t, NewUe(cfg, &log).Start(t.Context(), nil), "distinct from ranDataPlaneIp")
	cfg.Ue.RanDataPlanePort2 = -1
	require.ErrorContains(t, NewUe(cfg, &log).Start(t.Context(), nil), "ranDataPlanePort2")
}

func TestSequentialPduSessionsShareNASCounts(t *testing.T) {
	t.Run("single RAN", func(t *testing.T) { checkSequentialPduSessions(t, false) })
	t.Run("dual RAN", func(t *testing.T) { checkSequentialPduSessions(t, true) })
}

func checkSequentialPduSessions(t *testing.T, dual bool) {
	t.Helper()
	log := logger.NewUeLogger("error", "", true)
	cfg := &model.UeConfig{}
	cfg.Ue.AccessType = "3GPP_ACCESS"
	cfg.Ue.IntegrityAlgorithm.Nia2 = true
	cfg.Ue.PduSession.Dnn = "internet"
	cfg.Ue.PduSession.Snssai.Sst = "1"
	cfg.Ue.PduSession.Snssai.Sd = "010203"
	cfg.Ue.RanDataPlanePort2 = 31416
	cfg.Ue.Nrdc.Enable = dual
	ue := NewUe(cfg, &log)
	ue.secCtx.UplinkCount.Set(0, 2)
	ue.secCtx.DownlinkCount.Set(0, 2)

	n1, peer := net.Pipe()
	defer func() { _ = peer.Close() }()
	defer func() { _ = n1.Close() }()
	require.NoError(t, peer.SetDeadline(time.Now().Add(3*time.Second)))
	ue.ranControlPlaneConn = n1
	core := message.NewSecCtx(message.CoreNetworkSide, ue.secCtx.Bearer, ue.secCtx.CipheringAlg, ue.secCtx.IntegrityAlg, nil, nil)
	core.DownlinkCount.Set(0, 3)

	for offset, id := range []uint8{4, 5} {
		result := make(chan error, 1)
		go func() { result <- ue.processPduSessionEstablishment(id) }()
		var wire []byte
		if dual && id == 5 {
			attachID, nas, err := model.ReadN1Attachment(peer, id)
			require.NoError(t, err)
			require.NotEqual(t, model.AttachID{}, attachID)
			wire = nas
		} else {
			var buf [1024]byte
			n, err := peer.Read(buf[:])
			require.NoError(t, err)
			wire = buf[:n]
		}
		request, err := message.Parse(wire, core)
		require.NoError(t, err)
		transport, ok := request.(*message.ULNASTransport)
		require.True(t, ok)
		require.Equal(t, id, transport.PDUSessID.Value)
		inner, err := message.Parse(transport.PayloadCntr.Contents, nil)
		require.NoError(t, err)
		require.Equal(t, id, inner.(*message.PDUSessEstReq).PDUSessId)
		require.Equal(t, uint32(2+offset), core.UplinkCount.Get())

		accept := sessionAccept(t, id, []byte{10, 60, 0, id}, "internet", "192.0.2.0/24")
		accept.PayloadCntrType = &ie.PayloadCntrType{Value: ie.PayloadCntrType_N1SMInfo}
		reply, err := message.Marshal(accept, core, message.SecHdrTypeIntegrityProtectedAndCiphered)
		require.NoError(t, err)
		_, err = peer.Write(reply)
		require.NoError(t, err)
		require.NoError(t, <-result)
		require.Equal(t, uint32(3+offset), ue.secCtx.DownlinkCount.Get())
	}
	require.Equal(t, uint32(4), ue.secCtx.UplinkCount.Get())
	require.Equal(t, "10.60.0.4", ue.sessions[4].accept.ueIp)
	require.Equal(t, "10.60.0.5", ue.sessions[5].accept.ueIp)
}
