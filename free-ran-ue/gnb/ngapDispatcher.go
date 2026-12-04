package gnb

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"

	"github.com/free-ran-ue/free-ran-ue/v2/constant"
	"github.com/free-ran-ue/free-ran-ue/v2/model"
	"github.com/free5gc/ngap/ie"
	"github.com/free5gc/ngap/message"
)

type ngapDispatcher struct{}

func (d *ngapDispatcher) start(g *Gnb) {
	g.NgapLog.Infoln("NGAP dispatcher started")
	ngapBuffer := make([]byte, 1024)
	for {
		n, err := g.n2Conn.Read(ngapBuffer)
		if err != nil {
			if errors.Is(err, net.ErrClosed) || errors.Is(err, io.EOF) || strings.Contains(err.Error(), "bad file descriptor") {
				g.NgapLog.Debugln("NGAP connection closed")
				return
			}
			g.NgapLog.Errorf("Error reading NGAP buffer: %v", err)
			continue
		}
		g.NgapLog.Tracef("Received %d bytes of NGAP packet: %+v", n, ngapBuffer[:n])
		g.NgapLog.Debugln("Receive NGAP packet")

		d.dispatch(g, slices.Clone(ngapBuffer[:n]))
	}
}

func (d *ngapDispatcher) dispatch(g *Gnb, ngapRaw []byte) {
	ngapMsg, err := message.Parse(ngapRaw)
	if err != nil {
		g.NgapLog.Errorf("Error decoding NGAP PDU: %v", err)
		return
	}

	switch msg := ngapMsg.(type) {
	case *message.DownlinkNASTransport:
		if msg.RANUENGAPID != nil {
			if value, ok := g.ranUeConns.Load(msg.RANUENGAPID.Value); ok {
				ue := value.(*RanUe)
				ue.queueNGAPControl(func() { d.downLinkNASTransportProcessor(g, ue, msg) })
			}
		}
	case *message.InitialContextSetupRequest:
		go d.initialContextSetupProcessor(g, msg)
	case *message.PDUSessionResourceSetupRequest:
		go d.pduSessionResourceSetupProcessor(g, msg, ngapRaw)
	case *message.PDUSessionResourceReleaseCommand:
		if msg.RANUENGAPID != nil {
			if value, ok := g.ranUeConns.Load(msg.RANUENGAPID.Value); ok {
				ue := value.(*RanUe)
				ue.queueNGAPControl(func() { d.pduSessionResourceReleaseProcessor(g, ue, msg) })
			}
		}
	case *message.UEContextReleaseCommand:
		if ue := g.ueForContextRelease(msg); ue != nil {
			ue.queueNGAPControl(func() { d.ueContextReleaseProcessor(g, ue) })
		}
	case *message.PDUSessionResourceModifyConfirm:
		g.NgapLog.Debugln("Processing NGAP PDU Session Resource Modify Indication")
		go d.pduSessionResourceModifyIndicationProcessor(g, msg, ngapRaw)
	default:
		g.NgapLog.Warnf("Unknown NGAP PDU message: %T", ngapMsg)
	}
}

func (d *ngapDispatcher) downLinkNASTransportProcessor(g *Gnb, ranUe *RanUe, msg *message.DownlinkNASTransport) {
	if msg.AMFUENGAPID == nil || msg.NASPDU == nil {
		g.NgapLog.Warnln("Downlink NAS Transport missing mandatory IE")
		return
	}
	ranUe.mu.Lock()
	if ranUe.sessions == nil || ranUe.releasing ||
		(ranUe.amfUeNgapId != -1 && ranUe.amfUeNgapId != msg.AMFUENGAPID.Value) {
		ranUe.mu.Unlock()
		return
	}
	ranUe.amfUeNgapId = msg.AMFUENGAPID.Value
	ranUe.mu.Unlock()

	if err := ranUe.writeN1(msg.NASPDU.Value); err != nil {
		g.NgapLog.Errorf("Send Downlink NAS Transport to UE: %v", err)
	}
}

func (d *ngapDispatcher) initialContextSetupProcessor(g *Gnb, msg *message.InitialContextSetupRequest) {
	if msg.AMFUENGAPID == nil || msg.RANUENGAPID == nil || msg.NASPDU == nil {
		g.NgapLog.Errorf("Error initial context setup: missing mandatory IE")
		return
	}

	amfUeNgapId := msg.AMFUENGAPID.Value
	ranUeNgapId := msg.RANUENGAPID.Value

	nasPdu := make([]byte, len(msg.NASPDU.Value))
	copy(nasPdu, msg.NASPDU.Value)
	g.NgapLog.Tracef("Get initial context setup NASPDU: %+v", nasPdu)

	ueValue, exist := g.ranUeConns.Load(ranUeNgapId)
	if !exist {
		g.NgapLog.Errorf("Error initial context setup: Ran UE with ranUeNgapId %d not found", ranUeNgapId)
		return
	}
	ranUe := ueValue.(*RanUe)

	if ranUe.GetAmfUeId() != amfUeNgapId {
		g.NgapLog.Errorf("Error initial context setup: Ran UE with ranUeNgapId %d has amfUeNgapId %d, expected %d", ranUeNgapId, ranUe.GetAmfUeId(), amfUeNgapId)
		return
	}

	initialContextSetupResponse, err := getNgapInitialContextSetupResponse(amfUeNgapId, ranUeNgapId)
	if err != nil {
		g.NgapLog.Errorf("Error get initial context setup response: %v", err)
		return
	}
	g.NgapLog.Tracef("Get initial context setup response: %+v", initialContextSetupResponse)

	n, err := g.n2Conn.Write(initialContextSetupResponse)
	if err != nil {
		g.NgapLog.Errorf("Error send initial context setup response to AMF: %v", err)
		return
	}
	g.NgapLog.Tracef("Sent %d bytes of initial context setup response to AMF", n)
	g.NgapLog.Debugln("Send initial context setup response to AMF")

	err = ranUe.writeN1(nasPdu)
	if err != nil {
		g.NgapLog.Errorf("Error send initial context setup NASPDU to UE: %v", err)
		return
	}
	g.NgapLog.Tracef("Sent %d bytes of initial context setup NASPDU to UE", len(nasPdu))
	g.NgapLog.Debugln("Send initial context setup NASPDU to UE %s", ranUe.GetMobileIdentityIMSI())
}

func (d *ngapDispatcher) pduSessionResourceSetupProcessor(g *Gnb, msg *message.PDUSessionResourceSetupRequest, ngapRaw []byte) {
	if msg.AMFUENGAPID == nil || msg.RANUENGAPID == nil || msg.PDUSessionResourceSetupListSUReq == nil {
		g.NgapLog.Errorf("Error pdu session resource setup: missing mandatory IE")
		return
	}

	ueValue, exists := g.ranUeConns.Load(msg.RANUENGAPID.Value)
	if !exists {
		g.NgapLog.Errorf("RAN UE %d not found for PDU session setup", msg.RANUENGAPID.Value)
		return
	}
	ranUe := ueValue.(*RanUe)
	if ranUe.GetAmfUeId() != msg.AMFUENGAPID.Value {
		g.NgapLog.Errorf("AMF UE ID mismatch for PDU session setup on RAN UE %d", msg.RANUENGAPID.Value)
		return
	}

	for _, item := range msg.PDUSessionResourceSetupListSUReq.List {
		session := ranUe.sessionForSetupItem(item)
		if session == nil || !session.startSetup() {
			continue
		}
		err := setupPduSessionResource(g, ranUe, session, item, ngapRaw)
		if err != nil {
			g.releaseRanSession(ranUe, session)
			g.NgapLog.Errorf("Error setting up PDU session %d: %v", session.id, err)
		}
		session.setupResult <- err
	}
}

func (r *RanUe) sessionForSetupItem(item ie.PDUSessionResourceSetupItemSUReq) *ranPduSession {
	if item.PDUSessionID == nil || item.PDUSessionID.Value < 1 || item.PDUSessionID.Value > 255 {
		return nil
	}
	return r.session(uint8(item.PDUSessionID.Value))
}

func setupPduSessionResource(g *Gnb, ranUe *RanUe, session *ranPduSession, item ie.PDUSessionResourceSetupItemSUReq, ngapRaw []byte) error {
	complete, ok := session.trackSetup()
	if !ok {
		return errors.New("PDU session setup is no longer active")
	}
	defer complete()
	if session.secondary != "" {
		return g.setupRemotePduSession(ranUe, session, item)
	}
	if item.PDUSessionNASPDU == nil || len(item.PDUSessionNASPDU.Value) == 0 {
		return errors.New("missing NAS PDU for initial session establishment")
	}
	if item.PDUSessionResourceSetupRequestTransfer == nil {
		return errors.New("missing PDU Session Resource Setup Request Transfer")
	}
	plane := session.local
	if plane == nil {
		return fmt.Errorf("missing local data plane for PDU session %d", session.id)
	}

	var transfer ie.PDUSessionResourceSetupRequestTransfer
	if err := ie.UnmarshalBinary(*item.PDUSessionResourceSetupRequestTransfer, &transfer); err != nil {
		return fmt.Errorf("decode PDU Session Resource Setup Request Transfer: %w", err)
	}

	var ulTeid []byte
	if transfer.ProtocolIEs != nil {
		for _, transferIE := range transfer.ProtocolIEs.List {
			if transferIE.ULNGUUPTNLInformation == nil {
				continue
			}
			if tunnel, ok := transferIE.ULNGUUPTNLInformation.Choice.(*ie.GTPTunnel); ok && tunnel.GTPTEID != nil {
				ulTeid = tunnel.GTPTEID.Value
				break
			}
		}
	}
	if len(ulTeid) != 4 {
		return errors.New("missing or invalid UL TEID")
	}
	plane.SetUlTeid(ulTeid)

	useLegacyNrdc := g.sessionMode != model.DualRAN && session.id == constant.PDU_SESSION_ID && ranUe.IsNrdcActivated()
	var secondary ie.QosFlowPerTNLInformationItem
	if useLegacyNrdc {
		var err error
		secondary, err = g.xnPduSessionResourceSetupRequestTransfer(ranUe.GetMobileIdentityIMSI(), ngapRaw)
		if err != nil {
			return fmt.Errorf("set up legacy NR-DC tunnel: %w", err)
		}
		if secondary.QosFlowPerTNLInformation == nil || secondary.QosFlowPerTNLInformation.UPTransportLayerInformation == nil {
			return errors.New("missing legacy NR-DC downlink tunnel")
		}
	}

	responseTransfer, err := getPduSessionResourceSetupResponseTransfer(plane.GetDlTeid(), g.ranN3Ip, 1, useLegacyNrdc && g.sessionMode == model.LegacyNRDC, secondary)
	if err != nil {
		return fmt.Errorf("build PDU Session Resource Setup Response Transfer: %w", err)
	}
	response, err := getPduSessionResourceSetupResponse(ranUe.GetAmfUeId(), ranUe.GetRanUeId(), int64(session.id), responseTransfer)
	if err != nil {
		return fmt.Errorf("build PDU Session Resource Setup Response: %w", err)
	}
	if !session.beginSetupResponse(context.Background()) {
		return fmt.Errorf("PDU session %d setup is no longer active", session.id)
	}
	err = g.writeNGAP(response)
	active := session.finishSetupResponse(err == nil, nil)
	if err != nil {
		return fmt.Errorf("send PDU Session Resource Setup Response: %w", err)
	}
	if !active {
		return fmt.Errorf("PDU session %d setup is no longer active", session.id)
	}
	// The UE can immediately send its UDP initialization after reading NAS.
	imsi := ranUe.GetMobileIdentityIMSI()
	session.mu.RLock()
	if session.releaseDone != nil {
		session.mu.RUnlock()
		return errors.New("local session released before publication")
	}
	g.publishDataPlane(imsi, plane)
	session.mu.RUnlock()
	if err := ranUe.writeSessionAccept(session, context.Background(), item.PDUSessionNASPDU.Value); err != nil {
		return fmt.Errorf("forward PDU Session Establishment Accept: %w", err)
	}
	return nil
}

func (g *Gnb) ueForContextRelease(msg *message.UEContextReleaseCommand) *RanUe {
	if msg.UENGAPIDs == nil {
		return nil
	}
	switch ids := msg.UENGAPIDs.Choice.(type) {
	case *ie.UENGAPIDPair:
		if ids.AMFUENGAPID != nil && ids.RANUENGAPID != nil {
			value, ok := g.ranUeConns.Load(ids.RANUENGAPID.Value)
			if ok && value.(*RanUe).GetAmfUeId() == ids.AMFUENGAPID.Value {
				return value.(*RanUe)
			}
		}
	case *ie.AMFUENGAPID:
		// The simulator has one AMF association. An AMF UE ID suffices
		// when the command has no RAN UE ID.
		var match *RanUe
		g.ranUeConns.Range(func(_, value any) bool {
			ue := value.(*RanUe)
			if ue.GetAmfUeId() == ids.Value {
				if match != nil {
					match = nil
					return false
				}
				match = ue
			}
			return true
		})
		return match
	}
	return nil
}

func (d *ngapDispatcher) ueContextReleaseProcessor(g *Gnb, ranUe *RanUe) {
	ranUe.releaseProcedureMu.Lock()
	defer ranUe.releaseProcedureMu.Unlock()
	ranUe.mu.Lock()
	if ranUe.sessions == nil || ranUe.releaseCommand {
		ranUe.mu.Unlock()
		return
	}
	ranUe.releaseCommand = true
	releases := ranUe.beginContextRelease()
	ranUe.mu.Unlock()

	// Any earlier downlink NAS has already been passed to TCP. Retire
	// the access transport without waiting for the UE to acknowledge it.
	_ = ranUe.GetN1Conn().Close()
	g.finishRanReleases(ranUe, releases)
	ids := ranUe.n3ResourcesToDeactivate()
	reply, err := getNgapUeContextReleaseCompleteMessage(ranUe.GetAmfUeId(), ranUe.GetRanUeId(), ids, g.plmnId, g.tai, g.gnbId)
	if err == nil {
		err = g.writeNGAP(reply)
	}
	if err != nil {
		g.NgapLog.Errorf("Send UE Context Release Complete: %v", err)
	} else {
		g.NgapLog.Debugf("Sent UE Context Release Complete for RAN UE %d with PDU sessions %v", ranUe.GetRanUeId(), ids)
	}
	close(ranUe.ueContextReleaseCompleteChan)
}

func (d *ngapDispatcher) pduSessionResourceModifyIndicationProcessor(g *Gnb, msg *message.PDUSessionResourceModifyConfirm, ngapRaw []byte) {
	if g.sessionMode == model.DualRAN {
		return
	}
	if msg.AMFUENGAPID == nil || msg.RANUENGAPID == nil {
		g.NgapLog.Errorf("Error pdu session resource modify indication: missing mandatory IE")
		return
	}

	amfUeNgapId := msg.AMFUENGAPID.Value
	ranUeNgapId := msg.RANUENGAPID.Value

	if msg.PDUSessionResourceFailedToModifyListModCfm != nil {
		g.NgapLog.Errorf("ran ue with ranUeNgapId %d pdu session resource modify indication failed", ranUeNgapId)
		return
	}
	if msg.PDUSessionResourceModifyListModCfm != nil {
		g.NgapLog.Infof("ran ue with ranUeNgapId %d pdu session resource modify indication successful", ranUeNgapId)
	}

	ueValue, exist := g.ranUeConns.Load(ranUeNgapId)
	if !exist {
		g.NgapLog.Errorf("Error pdu session resource modify indication: Ran UE with ranUeNgapId %d not found", ranUeNgapId)
		return
	}
	ranUe := ueValue.(*RanUe)

	if ranUe.GetAmfUeId() != amfUeNgapId {
		g.NgapLog.Errorf("Error pdu session resource modify indication: Ran UE with ranUeNgapId %d has amfUeNgapId %d, expected %d", ranUeNgapId, ranUe.GetAmfUeId(), amfUeNgapId)
		return
	}

	// send confirm to Xm for update xnUE ULTEID
	if !ranUe.IsNrdcActivated() {
		if _, err := g.xnPduSessionResourceModifyConfirm(ranUe.GetMobileIdentityIMSI(), ngapRaw); err != nil {
			g.XnLog.Errorf("Error xn pdu session resource modify confirm: %v", err)
			return
		}
		g.XnLog.Debugln("XN PDU Session Resource Modify Confirm sent")
	}

	// send modify message to UE
	modifyMessage := []byte(constant.UE_TUNNEL_UPDATE)

	err := ranUe.writeN1(modifyMessage)
	if err != nil {
		g.NgapLog.Errorf("Error send modify message to UE: %v", err)
		return
	}
	g.NgapLog.Tracef("Sent %d bytes of modify message to UE", len(modifyMessage))
	g.NgapLog.Debugln("Send Modify Message to UE")

	// update ranUe NRDC status
	if ranUe.IsNrdcActivated() {
		ranUe.DeactivateNrdc()
		g.NgapLog.Infof("UE %s NRDC deactivated", ranUe.GetMobileIdentityIMSI())
	} else {
		ranUe.ActivateNrdc()
		g.NgapLog.Infof("UE %s NRDC activated", ranUe.GetMobileIdentityIMSI())
	}

	select {
	case ranUe.pduSessionModifyIndicationCompleteChan <- struct{}{}:
	case <-ranUe.done:
	}
}
