package ue

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/free-ran-ue/free-ran-ue/v2/constant"
	"github.com/free-ran-ue/free-ran-ue/v2/logger"
	"github.com/free-ran-ue/free-ran-ue/v2/model"
	"github.com/free-ran-ue/util"
	"github.com/free5gc/nas/ie"
	"github.com/free5gc/nas/message"
	"github.com/free5gc/openapi/models"
)

type authentication struct {
	supi string

	kAmf []uint8

	secCtx *message.SecCtx
}

type authenticationSubscription struct {
	authenticationMethod          models.Udr_DR_AuthMethod
	encPermanentKey               string
	encOpcKey                     string
	authenticationManagementField string
	sequenceNumber                string
}

type pduSession struct {
	dnn    string
	sNssai *models.Snssai
}

type pduSessionEstablishmentAccept struct {
	ueIp    string
	qosRule []uint8
	dnn     string
	sst     uint8
	sd      [3]uint8
}

type udpEndpoint struct {
	ip      string
	port    int
	localIP string
}

type pduSessionContext struct {
	id       uint8
	endpoint udpEndpoint
	attachID model.AttachID
	request  pduSession
	accept   pduSessionEstablishmentAccept

	tunName     string
	tun         io.ReadWriteCloser
	readFromTun chan []byte
	readFromRan chan []byte
	cancel      context.CancelFunc
	ioWorkers   sync.WaitGroup

	mu               sync.RWMutex
	ranDataPlaneConn net.Conn
	dcDataPlaneConn  net.Conn
	legacyEndpoint   udpEndpoint
	nrdcEnabled      bool
	specifiedFlow    []string
}

type Ue struct {
	ranControlPlaneIp   string
	ranControlPlanePort int

	ranControlPlaneConn net.Conn
	stopControl         context.CancelFunc
	controlDone         chan struct{}

	mcc  string
	mnc  string
	msin string

	authentication
	accessType models.AccessType
	authenticationSubscription

	sessions          map[uint8]*pduSessionContext
	sessionMode       model.PduSessionMode
	sessionConfigErr  error
	ignoreSetupTunnel bool

	*logger.UeLogger
}

func NewUe(config *model.UeConfig, logger *logger.UeLogger) *Ue {
	supi := config.Ue.PlmnId.Mcc + config.Ue.PlmnId.Mnc + config.Ue.Msin
	mode := model.SelectPduSessionMode(config.Ue.Nrdc.Enable, config.Ue.RanDataPlanePort2)
	master := udpEndpoint{ip: config.Ue.RanDataPlaneIp, port: config.Ue.RanDataPlanePort, localIP: config.Ue.LocalDataPlaneIp}
	secondary := udpEndpoint{
		ip: config.Ue.Nrdc.DcRanDataPlane.Ip, port: config.Ue.Nrdc.DcRanDataPlane.Port, localIP: config.Ue.Nrdc.DcLocalDataPlaneIp,
	}
	legacyEndpoint := secondary
	if mode == model.DualRAN {
		legacyEndpoint = udpEndpoint{}
	}

	var integrityAlgorithm ie.AlgIntegrity
	if config.Ue.IntegrityAlgorithm.Nia0 {
		integrityAlgorithm = message.AlgIntegrity128NIA0
	} else if config.Ue.IntegrityAlgorithm.Nia1 {
		integrityAlgorithm = message.AlgIntegrity128NIA1
	} else if config.Ue.IntegrityAlgorithm.Nia2 {
		integrityAlgorithm = message.AlgIntegrity128NIA2
	} else if config.Ue.IntegrityAlgorithm.Nia3 {
		integrityAlgorithm = message.AlgIntegrity128NIA3
	}

	var cipheringAlgorithm ie.AlgCiphering
	if config.Ue.CipheringAlgorithm.Nea0 {
		cipheringAlgorithm = message.AlgCiphering128NEA0
	} else if config.Ue.CipheringAlgorithm.Nea1 {
		cipheringAlgorithm = message.AlgCiphering128NEA1
	} else if config.Ue.CipheringAlgorithm.Nea2 {
		cipheringAlgorithm = message.AlgCiphering128NEA2
	} else if config.Ue.CipheringAlgorithm.Nea3 {
		cipheringAlgorithm = message.AlgCiphering128NEA3
	}

	bearer := message.OnlyOneBearer
	switch models.AccessType(config.Ue.AccessType) {
	case models.AccessType_3_GPP_ACCESS:
		bearer = message.Bearer3GPP
	case models.AccessType_NON_3_GPP_ACCESS:
		bearer = message.BearerNon3GPP
	}

	sstInt, err := strconv.Atoi(config.Ue.PduSession.Snssai.Sst)
	if err != nil {
		logger.CfgLog.Errorf("Error converting sst to int: %v", err)
	}

	ue := &Ue{
		ranControlPlaneIp:   config.Ue.RanControlPlaneIp,
		ranControlPlanePort: config.Ue.RanControlPlanePort,

		mcc:  config.Ue.PlmnId.Mcc,
		mnc:  config.Ue.PlmnId.Mnc,
		msin: config.Ue.Msin,

		authentication: authentication{
			supi: supi,

			secCtx: &message.SecCtx{
				Side:          message.UESide,
				Bearer:        bearer,
				UplinkCount:   &message.Count{},
				DownlinkCount: &message.Count{},
				CipheringAlg:  cipheringAlgorithm,
				IntegrityAlg:  integrityAlgorithm,
			},
		},

		accessType: models.AccessType(config.Ue.AccessType),
		authenticationSubscription: authenticationSubscription{
			authenticationMethod:          models.Udr_DR_AuthMethod_5_G_AKA,
			encPermanentKey:               config.Ue.AuthenticationSubscription.EncPermanentKey,
			encOpcKey:                     config.Ue.AuthenticationSubscription.EncOpcKey,
			authenticationManagementField: config.Ue.AuthenticationSubscription.AuthenticationManagementField,
			sequenceNumber:                config.Ue.AuthenticationSubscription.SequenceNumber,
		},

		sessions: map[uint8]*pduSessionContext{
			constant.PDU_SESSION_ID: {
				id:       constant.PDU_SESSION_ID,
				endpoint: master,
				request: pduSession{
					dnn: config.Ue.PduSession.Dnn,
					sNssai: &models.Snssai{
						Sst: int32(sstInt),
						Sd:  config.Ue.PduSession.Snssai.Sd,
					},
				},
				tunName:        config.Ue.UeTunnelDevice,
				nrdcEnabled:    mode == model.LegacyNRDC,
				legacyEndpoint: legacyEndpoint,
			},
		},
		ignoreSetupTunnel: config.Ue.IgnoreSetupTunnel,
		sessionMode:       mode,
		sessionConfigErr:  validateSessionEndpoints(&config.Ue, mode),

		UeLogger: logger,
	}
	if config.Ue.RanDataPlanePort2 != 0 {
		tunName := config.Ue.UeTunnelDevice2
		if tunName == "" {
			tunName = config.Ue.UeTunnelDevice + "-2"
		}
		endpoint := master
		endpoint.port = config.Ue.RanDataPlanePort2
		if mode == model.DualRAN {
			endpoint = secondary
		}
		ue.sessions[constant.PDU_SESSION_ID_2] = &pduSessionContext{
			id:       constant.PDU_SESSION_ID_2,
			endpoint: endpoint,
			tunName:  tunName,
			request: pduSession{
				dnn: config.Ue.PduSession.Dnn,
				sNssai: &models.Snssai{
					Sst: int32(sstInt),
					Sd:  config.Ue.PduSession.Snssai.Sd,
				},
			},
		}
	}
	return ue
}

func validateSessionEndpoints(config *model.UeIE, mode model.PduSessionMode) error {
	if err := mode.ValidateSecondDataPlanePort(config.RanDataPlanePort, config.RanDataPlanePort2); err != nil {
		return err
	}
	if err := util.ValidateIp(config.RanDataPlaneIp); err != nil {
		return fmt.Errorf("ranDataPlaneIp: %w", err)
	}
	if err := util.ValidatePort(config.RanDataPlanePort); err != nil {
		return fmt.Errorf("ranDataPlanePort: %w", err)
	}
	if config.LocalDataPlaneIp != "" {
		if err := util.ValidateIp(config.LocalDataPlaneIp); err != nil {
			return fmt.Errorf("localDataPlaneIp: %w", err)
		}
	}
	if err := util.ValidateNrdc(&config.Nrdc); err != nil {
		return err
	}
	if mode == model.DualRAN {
		secondaryIP := net.ParseIP(config.Nrdc.DcRanDataPlane.Ip)
		if secondaryIP.IsUnspecified() || secondaryIP.Equal(net.ParseIP(config.RanDataPlaneIp)) {
			return errors.New("dual RAN requires a secondary dcRanDataPlane.ip distinct from ranDataPlaneIp")
		}
	}
	return nil
}

func (u *Ue) Start(ctx context.Context, wg *sync.WaitGroup) (err error) {
	if u.sessionConfigErr != nil {
		return fmt.Errorf("invalid UE session configuration: %w", u.sessionConfigErr)
	}
	u.UeLog.Infof("Starting UE: imsi-%s", u.supi)

	if err := u.connectToRanControlPlane(); err != nil {
		return fmt.Errorf("connect RAN control plane: %w", err)
	}

	registered := false
	defer func() {
		if err != nil {
			u.closeSessions()
			if registered {
				u.deregister()
			}
			if closeErr := u.ranControlPlaneConn.Close(); closeErr != nil {
				u.UeLog.Warnf("Error cleaning up failed UE start: %v", closeErr)
			}
		}
	}()

	if err := u.processUeRegistration(); err != nil {
		return fmt.Errorf("register UE: %w", err)
	}
	registered = true

	var ids []uint8
	for id := range u.sessions {
		ids = append(ids, id)
	}
	// Both exchanges use the same NAS security context and TCP connection.
	slices.Sort(ids)
	for _, id := range ids {
		session := u.sessions[id]
		if err := u.processPduSessionEstablishment(id); err != nil {
			return fmt.Errorf("establish PDU session %d: %w", id, err)
		}
		if err := u.connectToRanDataPlane(ctx, session); err != nil {
			return fmt.Errorf("connect PDU session %d data plane: %w", id, err)
		}
		if err := u.setupTunnelDevice(ctx, session); err != nil {
			return fmt.Errorf("set up PDU session %d TUN: %w", id, err)
		}
	}
	if err := u.ranControlPlaneConn.SetDeadline(time.Time{}); err != nil {
		return err
	}

	controlCtx, cancel := context.WithCancel(ctx)
	u.stopControl = cancel
	u.controlDone = make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer close(u.controlDone)
		u.waitForRanMessage(controlCtx, u.sessions[constant.PDU_SESSION_ID])
	}()

	u.UeLog.Infoln("UE started")
	return nil
}

func (u *Ue) Stop() {
	u.UeLog.Infof("Stopping UE: imsi-%s", u.supi)

	u.stopControl()
	<-u.controlDone

	u.deregister()
	u.closeSessions()
	if err := u.ranControlPlaneConn.Close(); err != nil {
		u.UeLog.Warnf("Error closing RAN control connection: %v", err)
	}

	u.UeLog.Infoln("UE stopped")
}

func (u *Ue) deregister() {
	if err := u.ranControlPlaneConn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		u.RanLog.Warnf("Error setting deregistration deadline: %v", err)
	} else if err := u.processUeDeregistration(); err != nil {
		u.RanLog.Warnf("Error processing UE deregistration: %v", err)
	}
}

func (u *Ue) closeSessions() {
	for _, session := range u.sessions {
		if err := session.closeDataPlane(); err != nil {
			u.UeLog.Warnf("Error cleaning up PDU session %d: %v", session.id, err)
		}
	}
}

func (u *Ue) connectToRanControlPlane() error {
	u.RanLog.Infoln("Connecting to RAN control plane")

	u.RanLog.Tracef("RAN control plane address: %s:%d", u.ranControlPlaneIp, u.ranControlPlanePort)

	conn, err := util.TcpDialWithOptionalLocalAddress(u.ranControlPlaneIp, u.ranControlPlanePort, "")
	if err != nil {
		return err
	}

	u.RanLog.Debugln("Dial TCP to RAN control plane success")

	u.ranControlPlaneConn = conn

	u.RanLog.Infof("Connected to RAN control plane: %s:%d", u.ranControlPlaneIp, u.ranControlPlanePort)
	return nil
}

func (u *Ue) dialRanDataPlane(ip string, port int, localIP string) (net.Conn, error) {
	conn, err := util.UdpDialWithOptionalLocalAddress(ip, port, localIP)
	if err != nil {
		return nil, err
	}
	if _, err := conn.Write([]byte(constant.UE_DATA_PLANE_INITIAL_PACKET + " " + constant.UE_IMSI_PREFIX + u.supi)); err != nil {
		return nil, errors.Join(err, conn.Close())
	}
	return conn, nil
}

func (u *Ue) usesSecondary(sessionID uint8) bool {
	return u.sessionMode == model.DualRAN && sessionID == constant.PDU_SESSION_ID_2
}

func (u *Ue) connectToRanDataPlane(ctx context.Context, session *pduSessionContext) error {
	endpoint := session.endpoint
	var conn net.Conn
	var err error
	if u.usesSecondary(session.id) {
		conn, err = bindSecondaryDataPlane(ctx, endpoint, model.SessionAttachment{
			IMSI: constant.UE_IMSI_PREFIX + u.supi, SessionID: session.id, AttachID: session.attachID,
		})
	} else {
		conn, err = u.dialRanDataPlane(endpoint.ip, endpoint.port, endpoint.localIP)
	}
	if err != nil {
		return err
	}
	session.mu.Lock()
	session.ranDataPlaneConn = conn
	session.mu.Unlock()

	if session.nrdcEnabled {
		legacy := session.legacyEndpoint
		conn, err := u.dialRanDataPlane(legacy.ip, legacy.port, legacy.localIP)
		if err != nil {
			return err
		}
		session.mu.Lock()
		session.dcDataPlaneConn = conn
		session.mu.Unlock()
	}
	u.RanLog.Infof("Connected to RAN data plane: %s:%d", endpoint.ip, endpoint.port)
	return nil
}

func (u *Ue) processUeRegistration() error {
	u.RanLog.Infoln("Processing UE Registration")

	mobileIdentity5GS, err := buildUeMobileIdentity5GS(len(u.mcc), len(u.mnc), u.supi)
	if err != nil {
		return fmt.Errorf("error build mobile identity 5gs: %+v", err)
	}
	u.NasLog.Tracef("Mobile identity 5GS: %+v", mobileIdentity5GS)

	ueSecurityCapability := buildUeSecurityCapability(u.secCtx.CipheringAlg, u.secCtx.IntegrityAlg)
	u.NasLog.Tracef("UE security capability: %+v", ueSecurityCapability)

	// send ue registration request
	registrationRequest, err := getUeRegistrationRequest(ie.RegType_InitialReg, mobileIdentity5GS, nil, ueSecurityCapability, nil, nil, nil)
	if err != nil {
		return fmt.Errorf("error get ue registration request: %+v", err)
	}
	u.NasLog.Tracef("Get UE %s registration request: %+v", u.supi, registrationRequest)

	n, err := u.ranControlPlaneConn.Write(registrationRequest)
	if err != nil {
		return fmt.Errorf("error send ue registration request: %+v", err)
	}
	u.NasLog.Tracef("Sent %d bytes of UE %s registration request", n, u.supi)
	u.NasLog.Debugln("Send UE registration request")

	// receive nas authentication request
	nasAuthenticationRequestRaw := make([]byte, 1024)
	n, err = u.ranControlPlaneConn.Read(nasAuthenticationRequestRaw)
	if err != nil {
		return fmt.Errorf("error read nas authentication request: %+v", err)
	}
	u.NasLog.Tracef("Received %d bytes of NAS Authentication Request from RAN", n)

	nasPdu, err := nasDecode(u, nasAuthenticationRequestRaw[:n])
	if err != nil {
		return fmt.Errorf("error decode nas authentication request: %+v", err)
	}
	authenticationRequest, ok := nasPdu.(*message.AuthReq)
	if !ok {
		return fmt.Errorf("error nas pdu message type: %+v, expected authenticatoin request", nasPdu)
	}
	u.NasLog.Tracef("NAS authentication request: %+v", authenticationRequest)
	u.NasLog.Debugln("Receive NAS Authentication Request from RAN")

	// calculate for RES* and send nas authentication response
	rand, autn := authenticationRequest.AuthParamRAND5GAuthChlg.Rand, authenticationRequest.AuthParamAUTN5GAuthChlg.Autn

	mcc := u.mcc
	if len(mcc) == 2 {
		mcc = "0" + mcc
	}
	mnc := u.mnc
	if len(mnc) == 2 {
		mnc = "0" + mnc
	}
	snName := fmt.Sprintf("5G:mnc%s.mcc%s.3gppnetwork.org", mnc, mcc)

	kAmf, kenc, kint, resStar, newSqn, err := deriveResStarAndSetKey(fmt.Sprintf("supi-%s", u.supi), u.secCtx.CipheringAlg, u.secCtx.IntegrityAlg, u.authenticationSubscription.sequenceNumber, u.authenticationSubscription.authenticationManagementField, u.authenticationSubscription.encPermanentKey, u.authenticationSubscription.encOpcKey, rand, autn, snName)
	if err != nil {
		return fmt.Errorf("error derive res star and set key: %+v", err)
	} else {
		u.kAmf = kAmf
		copy(u.secCtx.KnasEnc[:], kenc[16:32])
		copy(u.secCtx.KnasInt[:], kint[16:32])
		u.authenticationSubscription.sequenceNumber = newSqn

		u.NasLog.Tracef("RES*: %+v", resStar)
		u.NasLog.Tracef("kAMF: %+v", kAmf)
		u.NasLog.Tracef("kNAS_ENC: %+v", kenc)
		u.NasLog.Tracef("kNAS_INT: %+v", kint)
		u.NasLog.Tracef("New SQN: %s", newSqn)
	}

	authenticationResponse, err := getAuthenticationResponse(resStar)
	if err != nil {
		return fmt.Errorf("error get authentication response: %+v", err)
	}
	u.NasLog.Tracef("Authentication response: %+v", authenticationResponse)

	n, err = u.ranControlPlaneConn.Write(authenticationResponse)
	if err != nil {
		return fmt.Errorf("error send authentication response: %+v", err)
	}
	u.NasLog.Tracef("Sent %d bytes of Authentication Response to RAN", n)
	u.NasLog.Debugln("Send Authentication Response to RAN")

	// receive nas security mode command message
	nasSecurityCommandRaw := make([]byte, 1024)
	n, err = u.ranControlPlaneConn.Read(nasSecurityCommandRaw)
	if err != nil {
		return fmt.Errorf("error read nas security command: %+v", err)
	}
	u.NasLog.Tracef("Received %d bytes of NAS Security Mode Command from RAN", n)

	nasPdu, err = nasDecode(u, nasSecurityCommandRaw[:n])
	if err != nil {
		return fmt.Errorf("error get nas pdu: %+v", err)
	}
	securityModeCommand, ok := nasPdu.(*message.SecModeCmd)
	if !ok {
		return fmt.Errorf("error nas pdu message type: %+v, expected security mode command", nasPdu)
	}
	u.NasLog.Tracef("NAS security mode command: %+v", securityModeCommand)
	u.NasLog.Debugln("Receive NAS Security Mode Command from RAN")

	u.secCtx.CipheringAlg = securityModeCommand.SelectedNASSecAlgos.CipheringAlgo
	u.secCtx.IntegrityAlg = securityModeCommand.SelectedNASSecAlgos.MsgIntAlgo

	kenc, kint, errAlg := deriveAlgorithmKey(u.kAmf, u.secCtx.CipheringAlg, u.secCtx.IntegrityAlg)
	if errAlg != nil {
		return fmt.Errorf("error deriving algorithm key: %v", errAlg)
	}
	copy(u.secCtx.KnasEnc[:], kenc[16:32])
	copy(u.secCtx.KnasInt[:], kint[16:32])

	// send nas security mode complete message
	registrationRequestWith5Gmm, err := getUeRegistrationRequest(ie.RegType_InitialReg, mobileIdentity5GS, nil, ueSecurityCapability, u.get5GmmCapability(), nil, nil)
	if err != nil {
		return fmt.Errorf("error get ue registration request with 5GMM: %+v", err)
	}
	u.NasLog.Tracef("Registration request with 5GMM: %+v", registrationRequestWith5Gmm)

	nasSecurityModeCompleteMessage := getNasSecurityModeCompleteMessage(registrationRequestWith5Gmm)
	u.NasLog.Tracef("NAS security mode complete message: %+v", nasSecurityModeCompleteMessage)

	encodedNasSecurityModeCompleteMessage, err := nasEncode(nasSecurityModeCompleteMessage, u.secCtx, message.SecHdrTypeIntegrityProtectedAndCipheredWithNew5gNasSecCtx)
	if err != nil {
		return fmt.Errorf("error encode nas security mode complete message: %+v", err)
	}
	u.NasLog.Tracef("Encoded NAS security mode complete message: %+v", encodedNasSecurityModeCompleteMessage)

	n, err = u.ranControlPlaneConn.Write(encodedNasSecurityModeCompleteMessage)
	if err != nil {
		return fmt.Errorf("error send nas security mode complete message: %+v", err)
	}
	u.NasLog.Tracef("Sent %d bytes of NAS Security Mode Complete Message to RAN", n)
	u.NasLog.Debugln("Send NAS Security Mode Complete Message to RAN")

	// receive nas registration accept
	nasRegistrationAcceptRaw := make([]byte, 1024)
	n, err = u.ranControlPlaneConn.Read(nasRegistrationAcceptRaw)
	if err != nil {
		return fmt.Errorf("error read nas registration accept: %+v", err)
	}
	u.NasLog.Tracef("Received %d bytes of NAS Registration Accept from RAN", n)

	nasPdu, err = nasDecode(u, nasRegistrationAcceptRaw[:n])
	if err != nil {
		return fmt.Errorf("error decode nas registration accept: %+v", err)
	}
	registrationAccept, ok := nasPdu.(*message.RegAccept)
	if !ok {
		return fmt.Errorf("error nas pdu message type: %+v, expected registration accept", nasPdu)
	}
	u.NasLog.Tracef("NAS registration accept: %+v", registrationAccept)
	u.NasLog.Debugln("Receive NAS Registration Accept from RAN")

	// send nas registration complete message to RAN
	nasRegistrationCompleteMessage := getNasRegistrationCompleteMessage()
	u.NasLog.Tracef("NAS registration complete message: %+v", nasRegistrationCompleteMessage)

	encodedNasRegistrationCompleteMessage, err := nasEncode(nasRegistrationCompleteMessage, u.secCtx, message.SecHdrTypeIntegrityProtectedAndCiphered)
	if err != nil {
		return fmt.Errorf("error encode nas registration complete message: %+v", err)
	}
	u.NasLog.Tracef("Encoded NAS registration complete message: %+v", encodedNasRegistrationCompleteMessage)

	n, err = u.ranControlPlaneConn.Write(encodedNasRegistrationCompleteMessage)
	if err != nil {
		return fmt.Errorf("error send nas registration complete message: %+v", err)
	}
	u.NasLog.Tracef("Sent %d bytes of NAS Registration Complete Message to RAN", n)
	u.NasLog.Debugln("Send NAS Registration Complete Message to RAN")

	// receive nas configuration update command
	nasConfigurationUpdateCommandRaw := make([]byte, 1024)
	n, err = u.ranControlPlaneConn.Read(nasConfigurationUpdateCommandRaw)
	if err != nil {
		return fmt.Errorf("error read nas configuration update command: %+v", err)
	}
	u.NasLog.Tracef("Received %d bytes of NAS Configuration Update Command from RAN", n)

	nasPdu, err = nasDecode(u, nasConfigurationUpdateCommandRaw[:n])
	if err != nil {
		return fmt.Errorf("error decode nas configuration update command: %+v", err)
	}
	configurationUpdateCommand, ok := nasPdu.(*message.CfgUpdateCmd)
	if !ok {
		return fmt.Errorf("error nas pdu message type: %+v, expected configuration update command", nasPdu)
	}
	u.NasLog.Tracef("NAS configuration update command: %+v", configurationUpdateCommand)
	u.NasLog.Debugln("Receive NAS Configuration Update Command from RAN")

	u.RanLog.Infoln("UE Registration finished")
	return nil
}

func (u *Ue) processPduSessionEstablishment(sessionID uint8) error {
	session := u.sessions[sessionID]
	if session == nil {
		return fmt.Errorf("unknown PDU session %d", sessionID)
	}
	if err := u.ranControlPlaneConn.SetDeadline(time.Now().Add(model.SessionEstablishmentTimeout)); err != nil {
		return err
	}
	u.PduLog.Infoln("Processing PDU session establishment")

	// send pdu session establishment request
	pduSessionEstablishmentRequest, err := getPduSessionEstablishmentRequest(sessionID)
	if err != nil {
		return fmt.Errorf("error get pdu session establishment request: %+v", err)
	}
	u.NasLog.Tracef("PDU session establishment request: %+v", pduSessionEstablishmentRequest)

	ulNasTransportPduSessionEstablishmentRequest := getUlNasTransportMessage(pduSessionEstablishmentRequest, sessionID, ie.ReqType_InitialReq, session.request.dnn, session.request.sNssai)
	u.NasLog.Tracef("UL NAS transport pdu session establishment request: %+v", ulNasTransportPduSessionEstablishmentRequest)

	encodedUlNasTransportPduSessionEstablishmentRequest, err := nasEncode(ulNasTransportPduSessionEstablishmentRequest, u.secCtx, message.SecHdrTypeIntegrityProtectedAndCiphered)
	if err != nil {
		return fmt.Errorf("error encode ul nas transport pdu session establishment request: %+v", err)
	}
	u.NasLog.Tracef("Encoded UL NAS transport pdu session establishment request: %+v", encodedUlNasTransportPduSessionEstablishmentRequest)

	wire := encodedUlNasTransportPduSessionEstablishmentRequest
	if u.usesSecondary(sessionID) {
		session.attachID = model.NewAttachID()
		wire, err = model.FrameN1Attachment(sessionID, session.attachID, wire)
		if err != nil {
			return err
		}
	}
	n, err := u.ranControlPlaneConn.Write(wire)
	if err != nil {
		return fmt.Errorf("error send ul nas transport pdu session establishment request: %+v", err)
	}
	u.NasLog.Tracef("Sent %d bytes of UL NAS transport pdu session establishment request to RAN", n)
	u.NasLog.Debugln("Send UL NAS transport pdu session establishment request to RAN")

	// receive pdu session establishment accept
	nasPduSessionEstablishmentAcceptRaw := make([]byte, 1024)
	n, err = u.ranControlPlaneConn.Read(nasPduSessionEstablishmentAcceptRaw)
	if err != nil {
		return fmt.Errorf("error read nas pdu session establishment accept: %+v", err)
	}
	u.NasLog.Tracef("Received %d bytes of NAS PDU Session Establishment Accept from RAN", n)

	nasPdu, err := nasDecode(u, nasPduSessionEstablishmentAcceptRaw[:n])
	if err != nil {
		return fmt.Errorf("error decode nas pdu session establishment accept: %+v", err)
	}
	dlNasTransport, ok := nasPdu.(*message.DLNASTransport)
	if !ok {
		return fmt.Errorf("error nas pdu message type: %+v, expected pdu session establishment accept", nasPdu)
	}
	u.NasLog.Tracef("NAS PDU Session Establishment Accept: %+v", dlNasTransport)
	u.NasLog.Debugln("Receive NAS PDU Session Establishment Accept from RAN")

	// store ue information
	if err := u.extractUeInformationFromNasPduSessionEstablishmentAccept(sessionID, dlNasTransport); err != nil {
		return fmt.Errorf("error extract ue information from nas pdu session establishment accept: %+v", err)
	}

	u.PduLog.Infof("UE %s PDU session establishment complete (ID %d)", u.supi, sessionID)
	return nil
}

func (u *Ue) processUeDeregistration() error {
	u.RanLog.Infoln("Processing UE deregistration")

	mobileIdentity5GS, err := buildUeMobileIdentity5GS(len(u.mcc), len(u.mnc), u.supi)
	if err != nil {
		return fmt.Errorf("error build mobile identity 5gs: %+v", err)
	}
	u.NasLog.Tracef("Mobile identity 5GS: %+v", mobileIdentity5GS)

	// send ue deregistration request
	deregistrationRequest := getUeDeRegistrationRequest(ie.AccessType_3gpp, 0x00, ie.NASKeyNA, mobileIdentity5GS)
	u.NasLog.Tracef("Get UE deregistration request: %+v", deregistrationRequest)

	encodedDeregistrationRequest, err := nasEncode(deregistrationRequest, u.secCtx, message.SecHdrTypeIntegrityProtectedAndCiphered)
	if err != nil {
		return fmt.Errorf("error encode ue deregistration request: %+v", err)
	}
	u.NasLog.Tracef("Encoded UE deregistration request: %+v", encodedDeregistrationRequest)

	n, err := u.ranControlPlaneConn.Write(encodedDeregistrationRequest)
	if err != nil {
		return fmt.Errorf("error send ue deregistration request: %+v", err)
	}
	u.NasLog.Tracef("Sent %d bytes of UE deregistration request to RAN", n)
	u.NasLog.Debugln("Send UE deregistration request to RAN")

	// receive ue deregistration accept
	ueDeRegistrationAcceptRaw := make([]byte, 1024)
	n, err = u.ranControlPlaneConn.Read(ueDeRegistrationAcceptRaw)
	if err != nil {
		return fmt.Errorf("error read ue deregistration accept: %+v", err)
	}
	u.NasLog.Tracef("Received %d bytes of UE deregistration accept from RAN", n)

	nasPdu, err := nasDecode(u, ueDeRegistrationAcceptRaw[:n])
	if err != nil {
		return fmt.Errorf("error decode ue deregistration accept: %+v", err)
	}
	ueDeRegistrationAccept, ok := nasPdu.(*message.DeregAcceptUEOrig)
	if !ok {
		return fmt.Errorf("error nas pdu message type: %+v, expected pdu session establishment accept", nasPdu)
	}
	u.NasLog.Tracef("NAS UE deregistration accept: %+v", ueDeRegistrationAccept)
	u.NasLog.Debugln("Receive NAS UE deregistration accept from RAN")

	u.RanLog.Infoln("UE deregistration complete")
	return nil
}

func (u *Ue) extractUeInformationFromNasPduSessionEstablishmentAccept(expectedID uint8, transport *message.DLNASTransport) error {
	gsmMessage, err := getNasPduFromNasPduSessionEstablishmentAccept(transport)
	if err != nil {
		return err
	}
	accepted, ok := gsmMessage.(*message.PDUSessEstAccept)
	if !ok {
		return fmt.Errorf("expected PDU Session Establishment Accept, received %T", gsmMessage)
	}
	if accepted.PDUSessId != expectedID || (transport.PDUSessID != nil && transport.PDUSessID.Value != expectedID) {
		return fmt.Errorf("NAS accept does not match pending PDU session %d (5GSM ID %d)", expectedID, accepted.PDUSessId)
	}
	session := u.sessions[accepted.PDUSessId]
	if session == nil {
		return fmt.Errorf("PDU session %d has no context", accepted.PDUSessId)
	}

	var result pduSessionEstablishmentAccept
	if accepted.PDUAddr != nil {
		addr := accepted.PDUAddr.IPv4
		result.ueIp = net.IP(addr[:]).String()
	}
	var flows []string
	if accepted.AuthoQosRules != nil {
		result.qosRule, err = accepted.AuthoQosRules.MarshalBinary()
		if err != nil {
			return fmt.Errorf("marshal authorized QoS rules: %w", err)
		}
		flows = util.GetQosRule(result.qosRule, u.UeLogger)
	}
	if accepted.DNN != nil {
		result.dnn = accepted.DNN.Value
	}
	if accepted.SNSSAI != nil {
		result.sst = accepted.SNSSAI.SST
		if sd, err := hex.DecodeString(accepted.SNSSAI.SD); err == nil {
			copy(result.sd[:], sd)
		}
	}

	session.mu.Lock()
	session.accept = result
	session.specifiedFlow = flows
	session.mu.Unlock()
	u.PduLog.Infof("PDU session UE IP: %s", result.ueIp)
	u.PduLog.Infof("PDU session QoS rule: %+v", flows)
	u.PduLog.Infof("PDU session DNN: %s", result.dnn)
	u.PduLog.Infof("PDU session SNSSAI, sst: %d, sd: %x", result.sst, result.sd)
	return nil
}

func (u *Ue) waitForRanMessage(ctx context.Context, session *pduSessionContext) {
	defer func() {
		if err := u.ranControlPlaneConn.SetReadDeadline(time.Time{}); err != nil && !errors.Is(err, net.ErrClosed) {
			u.RanLog.Warnf("Error clearing RAN control read deadline: %v", err)
		}
	}()
	buffer := make([]byte, 1024)
	for ctx.Err() == nil {
		if err := u.ranControlPlaneConn.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
			return
		}
		n, err := u.ranControlPlaneConn.Read(buffer)
		if err != nil {
			if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
				continue
			}
			if !errors.Is(err, net.ErrClosed) && !errors.Is(err, io.EOF) {
				u.RanLog.Warnf("Error reading RAN control connection: %v", err)
			}
			return
		}
		if string(buffer[:n]) == constant.UE_TUNNEL_UPDATE {
			u.updateDataPlane(ctx, session)
		} else {
			u.RanLog.Warnf("Received unknown message from RAN: %+v", buffer[:n])
		}
	}
}

func (u *Ue) setupTunnelDevice(ctx context.Context, session *pduSessionContext) error {
	if u.ignoreSetupTunnel {
		u.TunLog.Warnln("Ignore tunnel device, skip setup")
		return nil
	}
	tun, err := bringUpUeTunnelDevice(session.tunName, session.accept.ueIp)
	if err != nil {
		return err
	}
	session.tun = tun
	ctx, session.cancel = context.WithCancel(ctx)
	session.readFromTun = make(chan []byte)
	session.readFromRan = make(chan []byte, 2)

	session.ioWorkers.Go(func() { u.readDataPlane(ctx, tun, session.readFromTun, true) })
	primary := session.ranDataPlaneConn
	session.ioWorkers.Go(func() { u.readDataPlane(ctx, primary, session.readFromRan, false) })
	if conn := session.dcDataPlaneConn; conn != nil {
		session.ioWorkers.Go(func() { u.readDataPlane(ctx, conn, session.readFromRan, false) })
	}
	session.ioWorkers.Go(func() { u.handleDataPlane(ctx, session) })
	u.TunLog.Infof("UE tunnel device setup as %s", session.tunName)
	return nil
}

func (u *Ue) readDataPlane(ctx context.Context, reader io.Reader, packets chan<- []byte, fromTun bool) {
	buffer := make([]byte, 4096)
	for ctx.Err() == nil {
		n, err := reader.Read(buffer)
		if err != nil {
			if ctx.Err() == nil && !errors.Is(err, net.ErrClosed) && !errors.Is(err, io.EOF) {
				u.TunLog.Warnf("Error reading data plane: %v", err)
			}
			return
		}
		if n == 0 || (fromTun && buffer[0]>>4 == 6) {
			continue
		}
		select {
		case packets <- append([]byte(nil), buffer[:n]...):
		case <-ctx.Done():
			return
		}
	}
}

func (s *pduSessionContext) closeDataPlane() error {
	if s.cancel != nil {
		s.cancel()
	}
	s.mu.Lock()
	primary, secondary := s.ranDataPlaneConn, s.dcDataPlaneConn
	s.ranDataPlaneConn, s.dcDataPlaneConn = nil, nil
	s.mu.Unlock()

	var err error
	if primary != nil {
		err = primary.Close()
	}
	if secondary != nil {
		err = errors.Join(err, secondary.Close())
	}
	if s.tun != nil {
		// The TUN is non-persistent and disappears when its descriptor closes.
		err = errors.Join(err, s.tun.Close())
	}
	s.ioWorkers.Wait()
	s.tun = nil
	return err
}

func (s *pduSessionContext) uplinkConn(packet []byte) net.Conn {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.nrdcEnabled && s.dcDataPlaneConn != nil && util.IsIpInSpecifiedFlow(packet, s.specifiedFlow) {
		return s.dcDataPlaneConn
	}
	return s.ranDataPlaneConn
}

func (u *Ue) handleDataPlane(ctx context.Context, session *pduSessionContext) {
	for {
		select {
		case <-ctx.Done():
			return
		case packet := <-session.readFromTun:
			if conn := session.uplinkConn(packet); conn != nil {
				if _, err := conn.Write(packet); err != nil && !errors.Is(err, net.ErrClosed) {
					u.RanLog.Warnf("Error sending data to RAN: %v", err)
				}
			}
		case packet := <-session.readFromRan:
			if _, err := session.tun.Write(packet); err != nil && ctx.Err() == nil {
				u.TunLog.Warnf("Error writing to UE tunnel device: %v", err)
			}
		}
	}
}

func (u *Ue) updateDataPlane(ctx context.Context, session *pduSessionContext) {
	if u.sessionMode == model.DualRAN {
		return
	}
	session.mu.Lock()
	if session.nrdcEnabled {
		conn := session.dcDataPlaneConn
		session.dcDataPlaneConn = nil
		session.nrdcEnabled = false
		session.mu.Unlock()
		if err := conn.Close(); err != nil {
			u.RanLog.Warnf("Error closing DC RAN connection: %v", err)
		}
		u.TunLog.Infoln("Data plane is updated to non-NRDC mode")
		return
	}
	session.mu.Unlock()

	legacy := session.legacyEndpoint
	conn, err := u.dialRanDataPlane(legacy.ip, legacy.port, legacy.localIP)
	if err != nil {
		u.RanLog.Errorf("Error connecting to DC RAN data plane: %v", err)
		return
	}
	session.mu.Lock()
	session.dcDataPlaneConn = conn
	session.nrdcEnabled = true
	session.mu.Unlock()
	if session.tun != nil {
		session.ioWorkers.Go(func() { u.readDataPlane(ctx, conn, session.readFromRan, false) })
	}
	u.TunLog.Infoln("Data plane is updated to NRDC mode")
}

func (u *Ue) GetRanDataPlaneConn() net.Conn {
	session := u.sessions[constant.PDU_SESSION_ID]
	if session == nil {
		return nil
	}
	session.mu.RLock()
	defer session.mu.RUnlock()
	return session.ranDataPlaneConn
}

func (u *Ue) GetUeIp() string {
	session := u.sessions[constant.PDU_SESSION_ID]
	if session == nil {
		return ""
	}
	session.mu.RLock()
	defer session.mu.RUnlock()
	return session.accept.ueIp
}

func (u *Ue) get5GmmCapability() *ie.Capability5GMM {
	return &ie.Capability5GMM{
		Length:   1,
		S1Mode:   true,
		HOAttach: true,
		LPP:      true,
	}
}
