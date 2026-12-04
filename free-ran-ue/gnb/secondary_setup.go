package gnb

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"

	"github.com/free-ran-ue/free-ran-ue/v2/constant"
	"github.com/free-ran-ue/free-ran-ue/v2/model"
	"github.com/free5gc/ngap/aper"
	"github.com/free5gc/ngap/ie"
)

func remoteSetupRequest(attachment model.SessionAttachment, raw aper.OctetString, upfPort int) (xnSetupRequest, error) {
	var transfer ie.PDUSessionResourceSetupRequestTransfer
	if err := ie.UnmarshalBinary(raw, &transfer); err != nil {
		return xnSetupRequest{}, fmt.Errorf("decode remote Setup Request Transfer: %w", err)
	}
	if transfer.ProtocolIEs == nil || upfPort < 1 || upfPort > 65535 {
		return xnSetupRequest{}, errors.New("missing transfer IEs or invalid UPF N3 port")
	}
	req := xnSetupRequest{SessionAttachment: attachment}
	var primary *ie.UPTransportLayerInformation
	var flows *ie.QosFlowSetupRequestList
	for _, item := range transfer.ProtocolIEs.List {
		if item.ULNGUUPTNLInformation != nil {
			if primary != nil {
				return xnSetupRequest{}, errors.New("duplicate primary UL NG-U tunnel")
			}
			primary = item.ULNGUUPTNLInformation
		}
		if item.QosFlowSetupRequestList != nil {
			if flows != nil {
				return xnSetupRequest{}, errors.New("duplicate QoS Flow Setup Request List")
			}
			flows = item.QosFlowSetupRequestList
		}
	}
	if primary == nil || flows == nil {
		return xnSetupRequest{}, errors.New("missing primary UL NG-U tunnel or QoS Flow Setup Request List")
	}
	tunnel, ok := primary.Choice.(*ie.GTPTunnel)
	if !ok || tunnel.GTPTEID == nil || len(tunnel.GTPTEID.Value) != 4 || tunnel.TransportLayerAddress == nil {
		return xnSetupRequest{}, errors.New("invalid primary UL GTP tunnel")
	}
	address := tunnel.TransportLayerAddress.Value
	if address.BitLength != 32 || len(address.Bytes) != 4 {
		return xnSetupRequest{}, errors.New("primary UL GTP tunnel requires an IPv4 endpoint")
	}
	req.UPFEndpoint = netip.AddrPortFrom(netip.AddrFrom4([4]byte(address.Bytes)), uint16(upfPort))
	req.ULTEID = binary.BigEndian.Uint32(tunnel.GTPTEID.Value)
	for _, flow := range flows.List {
		if flow.QosFlowIdentifier == nil {
			return xnSetupRequest{}, errors.New("missing QFI in QoS Flow Setup Request List")
		}
		req.QFIs = append(req.QFIs, flow.QosFlowIdentifier.Value)
	}
	return req, req.validate()
}

func (g *Gnb) setupRemotePduSession(ranUe *RanUe, session *ranPduSession, item ie.PDUSessionResourceSetupItemSUReq) (err error) {
	amfID, ranID := ranUe.GetAmfUeId(), ranUe.GetRanUeId()
	cause := &ie.Cause{Choice: &ie.CauseProtocol{Value: ie.CauseProtocolPresentSemanticError}}
	attemptedResponse := false
	defer func() {
		if err == nil || attemptedResponse {
			return
		}
		failure, failureErr := getPduSessionResourceSetupFailure(amfID, ranID, int64(session.id), cause)
		if failureErr == nil {
			failureErr = g.writeNGAP(failure)
		}
		if failureErr != nil {
			err = errors.Join(err, fmt.Errorf("send NGAP Failed-to-Setup: %w", failureErr))
		}
	}()

	session.mu.RLock()
	ctx, attachID, state := session.setupCtx, session.attachID, session.state
	session.mu.RUnlock()
	if g.sessionMode != model.DualRAN || session.id != constant.PDU_SESSION_ID_2 ||
		session.local != nil || session.secondary == "" || ctx == nil || state != sessionSettingUp ||
		item.PDUSessionID == nil || item.PDUSessionID.Value != int64(session.id) {
		return errors.New("remote Setup does not match the pending Dual RAN session")
	}
	if item.PDUSessionNASPDU == nil || len(item.PDUSessionNASPDU.Value) == 0 || item.PDUSessionResourceSetupRequestTransfer == nil {
		return errors.New("missing NAS Accept or remote Setup Request Transfer")
	}

	req, err := remoteSetupRequest(model.SessionAttachment{
		IMSI: ranUe.GetMobileIdentityIMSI(), SessionID: session.id, AttachID: attachID,
	}, *item.PDUSessionResourceSetupRequestTransfer, g.upfN3Port)
	if err != nil {
		return err
	}

	cause.Choice = &ie.CauseTransport{Value: ie.CauseTransportPresentTransportResourceUnavailable}
	control, err := g.setupSecondarySession(ctx, session, req)
	if err != nil {
		return fmt.Errorf("set up Secondary session: %w", err)
	}
	ownedBySession := false
	defer func() {
		if !ownedBySession {
			if releaseErr := control.release(xnReleaseTimeout); releaseErr != nil {
				g.XnLog.Warnf("Secondary setup rollback without Release ACK for PDU session %d: %v", session.id, releaseErr)
			}
		}
	}()

	ready := control.Ready
	if !ready.SecondaryN3IP.Is4() {
		return errors.New("expected an IPv4 address for the Secondary N3 tunnel")
	}
	transfer := buildPrimarySetupResponseTransfer(binary.BigEndian.AppendUint32(nil, ready.DLTEID), ready.SecondaryN3IP.String(), ready.QFIs)
	encoded, err := ie.MarshalBinary(&transfer)
	if err != nil {
		return fmt.Errorf("encode Secondary primary DL tunnel: %w", err)
	}
	response, err := getPduSessionResourceSetupResponse(amfID, ranID, int64(session.id), encoded)
	if err != nil {
		return err
	}
	select {
	case <-control.done:
		return fmt.Errorf("lost Secondary Xn before NGAP Setup Response: %w", control.readErr)
	default:
	}
	if !session.beginSetupResponse(ctx) {
		return errors.New("remote session setup is no longer active")
	}
	attemptedResponse = true
	if err := g.writeNGAP(response); err != nil {
		session.finishSetupResponse(false, nil)
		return fmt.Errorf("send Secondary NGAP Setup Response: %w", err)
	}

	// Remember the state advertised to the core even if N1 delivery fails.
	// A successful SCTP write does not acknowledge the UPF's PFCP update.
	active := session.finishSetupResponse(true, control)
	ownedBySession = true
	go g.watchSecondarySession(session, control)
	if !active {
		return errors.New("remote session released while sending its NGAP Setup Response")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case <-control.done:
		return fmt.Errorf("lost Secondary Xn before NAS Accept: %w", control.readErr)
	default:
	}
	if err := ranUe.writeSessionAccept(session, ctx, item.PDUSessionNASPDU.Value); err != nil {
		return fmt.Errorf("forward remote PDU Session Establishment Accept: %w", err)
	}
	return nil
}

func (g *Gnb) writeNGAP(pdu []byte) error {
	n, err := g.n2Conn.Write(pdu)
	if err == nil && n != len(pdu) {
		return io.ErrShortWrite
	}
	return err
}
