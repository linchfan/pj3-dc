package gnb

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/free-ran-ue/free-ran-ue/v2/logger"
	"github.com/free-ran-ue/free-ran-ue/v2/model"
	nasie "github.com/free5gc/nas/ie"
	"github.com/free5gc/ngap/aper"
	"github.com/free5gc/ngap/ie"
	"github.com/free5gc/ngap/message"
	"github.com/stretchr/testify/require"
)

func testRemoteSetupItem(t *testing.T, req xnSetupRequest) ie.PDUSessionResourceSetupItemSUReq {
	t.Helper()
	makeTunnel := func(ip netip.Addr, teid uint32) *ie.UPTransportLayerInformation {
		return &ie.UPTransportLayerInformation{Choice: &ie.GTPTunnel{
			GTPTEID:               &ie.GTPTEID{Value: binary.BigEndian.AppendUint32(nil, teid)},
			TransportLayerAddress: &ie.TransportLayerAddress{Value: ngapConvertIPAddressToNgap(ip.String())},
		}}
	}
	flows := &ie.QosFlowSetupRequestList{}
	for _, qfi := range req.QFIs {
		flows.List = append(flows.List, ie.QosFlowSetupRequestItem{
			QosFlowIdentifier: &ie.QosFlowIdentifier{Value: qfi},
			QosFlowLevelQosParameters: &ie.QosFlowLevelQosParameters{
				QosCharacteristics: &ie.QosCharacteristics{Choice: &ie.NonDynamic5QIDescriptor{FiveQI: &ie.FiveQI{Value: 9}}},
				AllocationAndRetentionPriority: &ie.AllocationAndRetentionPriority{
					PriorityLevelARP: &ie.PriorityLevelARP{Value: 1}, PreEmptionCapability: &ie.PreEmptionCapability{},
					PreEmptionVulnerability: &ie.PreEmptionVulnerability{},
				},
			},
		})
	}
	transfer := &ie.PDUSessionResourceSetupRequestTransfer{
		ProtocolIEs: &ie.ProtocolIEContainerPDUSessionResourceSetupRequestTransferIEs{
			List: []ie.PDUSessionResourceSetupRequestTransferIEs{
				{AdditionalULNGUUPTNLInformation: &ie.UPTransportLayerInformationList{
					List: []ie.UPTransportLayerInformationItem{{NGUUPTNLInformation: makeTunnel(netip.MustParseAddr("192.0.2.1"), 0xaabb)}},
				}},
				{ULNGUUPTNLInformation: makeTunnel(req.UPFEndpoint.Addr(), req.ULTEID)},
				{QosFlowSetupRequestList: flows},
			},
		},
	}
	raw, err := ie.MarshalBinary(transfer)
	require.NoError(t, err)
	octets := aper.OctetString(raw)
	return ie.PDUSessionResourceSetupItemSUReq{
		PDUSessionID: &ie.PDUSessionID{Value: 5}, PDUSessionNASPDU: &ie.NASPDU{Value: []byte{0x7e, 0xa5}},
		PDUSessionResourceSetupRequestTransfer: &octets,
	}
}

func testSessionPipe(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	left, right := net.Pipe()
	t.Cleanup(func() { _ = left.Close(); _ = right.Close() })
	require.NoError(t, right.SetDeadline(time.Now().Add(3*time.Second)))
	return left, right
}

func readSetupNGAP(t *testing.T, conn net.Conn) message.Message {
	t.Helper()
	var buf [4096]byte
	n, err := conn.Read(buf[:])
	require.NoError(t, err)
	pdu, err := message.Parse(buf[:n])
	require.NoError(t, err)
	return pdu
}

func TestRemoteSetupControlPlane(t *testing.T) {
	for _, scenario := range []string{"success", "Xn rejected", "N2 write failed", "NAS write failed"} {
		t.Run(scenario, func(t *testing.T) {
			secondary, req := newXnTestSecondary(t)
			address := runXnTestListener(t, secondary)
			n2, core := testSessionPipe(t)
			n1, peer := testSessionPipe(t)
			log := logger.NewGnbLogger("error", "", true)
			config := testBuildUplinkNasTransportCases[0]
			master := Gnb{
				GnbLogger: &log, n2Conn: n2, sessionMode: model.DualRAN, ranN3Ip: "127.0.0.2",
				upfN3Port: int(req.UPFEndpoint.Port()), xnInterface: xnInterface{xnListenIp: testXnIP.String()},
				ranUeNgapIdGenerator: NewRanUeNgapIdGenerator(), teidGenerator: NewTeidGenerator(),
				plmnId: config.plmnId, tai: config.tai, gnbId: []byte{0, 3, 0x14},
			}
			ue := NewRanUe(n1, master.ranUeNgapIdGenerator)
			ue.SetAmfUeId(42)
			identity := new(nasie.MobileId5GS)
			require.NoError(t, identity.UnmarshalBinary(testGetMobileIdentityIMSICases[1].buffer))
			ue.SetMobileIdentity5GS(identity)
			master.ranUeConns.Store(ue.GetRanUeId(), ue)
			t.Cleanup(func() { master.releaseRanUe(ue) })
			remote, err := ue.addSession(req.SessionID, master.teidGenerator, nil, address)
			require.NoError(t, err)
			require.Nil(t, remote.local)
			require.False(t, remote.startSetup())

			nas := []byte{0x7e, 0x02, 0x10, 0x38}
			wire, err := model.FrameN1Attachment(5, req.AttachID, nas)
			require.NoError(t, err)
			wait := make(chan error, 1)
			go func() { wait <- master.processUePduSessionEstablishment(t.Context(), ue, remote) }()
			for _, b := range wire {
				_, err := peer.Write([]byte{b})
				require.NoError(t, err)
			}
			uplink := readSetupNGAP(t, core).(*message.UplinkNASTransport)
			require.Equal(t, nas, []byte(uplink.NASPDU.Value))
			require.Equal(t, ue.GetAmfUeId(), uplink.AMFUENGAPID.Value)
			require.Equal(t, ue.GetRanUeId(), uplink.RANUENGAPID.Value)
			require.ErrorContains(t, remote.setAttachment(context.Background(), model.NewAttachID()), "duplicate")

			if scenario == "Xn rejected" {
				req.UPFEndpoint = netip.AddrPortFrom(netip.MustParseAddr("192.0.2.3"), req.UPFEndpoint.Port())
			}
			item := testRemoteSetupItem(t, req)
			msg := &message.PDUSessionResourceSetupRequest{
				AMFUENGAPID: uplink.AMFUENGAPID, RANUENGAPID: uplink.RANUENGAPID,
				PDUSessionResourceSetupListSUReq: &ie.PDUSessionResourceSetupListSUReq{List: []ie.PDUSessionResourceSetupItemSUReq{item}},
			}
			if scenario == "N2 write failed" {
				require.NoError(t, core.Close())
			}
			go (&ngapDispatcher{}).pduSessionResourceSetupProcessor(&master, msg, nil)

			if scenario == "N2 write failed" {
				require.ErrorContains(t, <-wait, "send Secondary NGAP Setup Response")
				require.Empty(t, ue.n3ResourcesToDeactivate())
				require.Eventually(t, func() bool { return lookupXnTestSession(secondary, req) == nil }, time.Second, time.Millisecond)
				return
			}
			// N1 must stay silent while the master has no completed N2 write.
			var dl [64]byte
			require.NoError(t, peer.SetReadDeadline(time.Now().Add(20*time.Millisecond)))
			_, err = peer.Read(dl[:])
			require.ErrorIs(t, err, os.ErrDeadlineExceeded)
			require.NoError(t, peer.SetReadDeadline(time.Now().Add(time.Second)))
			if scenario == "NAS write failed" {
				require.NoError(t, peer.Close())
			}

			response := readSetupNGAP(t, core).(*message.PDUSessionResourceSetupResponse)
			require.Equal(t, ue.GetAmfUeId(), response.AMFUENGAPID.Value)
			require.Equal(t, ue.GetRanUeId(), response.RANUENGAPID.Value)
			if scenario == "Xn rejected" {
				require.Nil(t, response.PDUSessionResourceSetupListSURes)
				failed := response.PDUSessionResourceFailedToSetupListSURes.List
				require.Len(t, failed, 1)
				require.Equal(t, int64(5), failed[0].PDUSessionID.Value)
				var unsuccessful ie.PDUSessionResourceSetupUnsuccessfulTransfer
				require.NoError(t, ie.UnmarshalBinary(*failed[0].PDUSessionResourceSetupUnsuccessfulTransfer, &unsuccessful))
				require.IsType(t, &ie.CauseTransport{}, unsuccessful.Cause.Choice)
				require.ErrorContains(t, <-wait, "UPF endpoint differs")
				require.Empty(t, ue.n3ResourcesToDeactivate())
				require.Nil(t, lookupXnTestSession(secondary, req))
				return
			}

			answer := response.PDUSessionResourceSetupListSURes.List[0]
			require.Equal(t, int64(5), answer.PDUSessionID.Value)
			require.Nil(t, response.PDUSessionResourceFailedToSetupListSURes)
			var transfer ie.PDUSessionResourceSetupResponseTransfer
			require.NoError(t, ie.UnmarshalBinary(*answer.PDUSessionResourceSetupResponseTransfer, &transfer))
			require.Nil(t, transfer.AdditionalDLQosFlowPerTNLInformation)
			if scenario == "NAS write failed" {
				require.ErrorContains(t, <-wait, "forward remote PDU Session Establishment Accept")
				require.Equal(t, []int64{5}, ue.n3ResourcesToDeactivate())
				require.Nil(t, lookupXnTestSession(secondary, req))
				remote.mu.RLock()
				control := remote.remote
				remote.mu.RUnlock()
				require.Nil(t, control)
				return
			}
			plane := lookupXnTestSession(secondary, req)
			require.NotNil(t, plane)
			require.Equal(t, req.ULTEID, binary.BigEndian.Uint32(plane.ulTeid))
			require.Equal(t, req.AttachID, plane.request.AttachID)
			pending, found := secondary.xnPendingBindings.Load(xnPendingBinding{plane.listener, req.SessionAttachment})
			require.True(t, found)
			require.Same(t, plane, pending)
			n3 := transfer.DLQosFlowPerTNLInformation.UPTransportLayerInformation.Choice.(*ie.GTPTunnel)
			require.Equal(t, plane.dlTeid, []byte(n3.GTPTEID.Value))
			require.Equal(t, testXnIP.AsSlice(), n3.TransportLayerAddress.Value.Bytes)
			var qfis []int64
			for _, flow := range transfer.DLQosFlowPerTNLInformation.AssociatedQosFlowList.List {
				qfis = append(qfis, flow.QosFlowIdentifier.Value)
			}
			require.Equal(t, req.QFIs, qfis)
			n, err := peer.Read(dl[:])
			require.NoError(t, err)
			require.Equal(t, []byte(item.PDUSessionNASPDU.Value), dl[:n])
			require.NoError(t, <-wait)
			require.Equal(t, []int64{5}, ue.n3ResourcesToDeactivate())
			remote.mu.RLock()
			control := remote.remote
			remote.mu.RUnlock()
			require.NotNil(t, control)
			require.Equal(t, []byte{0, 0, 0, 1}, master.teidGenerator.AllocateTeid())
			master.releaseRanUe(ue)
			require.Eventually(t, func() bool { return lookupXnTestSession(secondary, req) == nil }, time.Second, time.Millisecond)
		})
	}
}
