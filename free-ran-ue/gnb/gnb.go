package gnb

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	loggergo "github.com/Alonza0314/logger-go/v2"
	loggergoModel "github.com/Alonza0314/logger-go/v2/model"
	consoleModel "github.com/free-ran-ue/free-ran-ue/v2/console/model"
	"github.com/free-ran-ue/free-ran-ue/v2/constant"
	"github.com/free-ran-ue/free-ran-ue/v2/logger"
	"github.com/free-ran-ue/free-ran-ue/v2/model"
	"github.com/free-ran-ue/util"
	nasMessage "github.com/free5gc/nas/message"
	"github.com/free5gc/ngap/ie"
	"github.com/free5gc/ngap/message"
	"github.com/free5gc/openapi/models"
	"github.com/free5gc/sctp"
	"github.com/gin-gonic/gin"
)

type xnInterface struct {
	enable       bool
	xnListenIp   string
	xnListenPort int
	xnDialIp     string
	xnDialPort   int
}

type api struct {
	ip   string
	port int

	router *gin.Engine
	server *http.Server
}

type pendingBinding struct {
	listener *net.UDPConn
	imsi     string
}

type udpPeer struct {
	listener *net.UDPConn
	address  netip.AddrPort
}

var errUeContextReleased = errors.New("UE context released during PDU session establishment")
var errInvalidSessionAttachment = errors.New("invalid remote session attachment")

type Gnb struct {
	amfN2Ip string
	ranN2Ip string
	upfN3Ip string
	ranN3Ip string

	ranControlPlaneIp string
	ranDataPlaneIp    string

	amfN2Port int
	ranN2Port int
	upfN3Port int
	ranN3Port int

	ranControlPlanePort int
	ranDataPlanePort    int
	ranDataPlanePort2   int

	n2Conn io.ReadWriteCloser
	n3Conn *net.UDPConn

	gnbId   []byte
	gnbName string

	plmnId ie.PLMNIdentity
	tai    ie.TAI
	snssai ie.SNSSAI

	sessionMode model.PduSessionMode

	xnInterface

	ranControlPlaneListener *net.Listener
	ranDataPlaneServer      *net.UDPConn
	ranDataPlaneServer2     *net.UDPConn
	xnListener              *net.Listener

	ranUeConns        sync.Map // RAN UE NGAP ID -> *RanUe
	xnUeConns         sync.Map // *XnUe -> struct{}
	dataPlaneByTEID   sync.Map // DL TEID -> dataPlaneContext
	dataPlaneByPeer   sync.Map // udpPeer -> dataPlaneContext
	pendingBindings   sync.Map // pendingBinding -> dataPlaneContext
	xnPendingBindings sync.Map // xnPendingBinding -> *xnPduSession
	xnSessionMu       sync.Mutex
	xnSessions        map[xnSessionKey]*xnPduSession

	gtpChannel chan []byte
	stop       context.CancelFunc
	ranWorkers sync.WaitGroup

	ranUeNgapIdGenerator *RanUeNgapIdGenerator
	teidGenerator        *TeidGenerator

	*ngapDispatcher

	api

	*logger.GnbLogger
}

func NewGnb(config *model.GnbConfig, gnbLogger *logger.GnbLogger) *Gnb {
	gnbId, err := hex.DecodeString(config.Gnb.GnbId)
	if err != nil {
		gnbLogger.CfgLog.Errorf("Error decoding gnbId to bytes: %v", err)
		return nil
	}

	plmnId, err := util.PlmnIdToNgap(models.PlmnId{
		Mcc: config.Gnb.PlmnId.Mcc,
		Mnc: config.Gnb.PlmnId.Mnc,
	})
	if err != nil {
		gnbLogger.CfgLog.Errorf("Error converting plmnId to ngap: %v", err)
		return nil
	}

	tai, err := util.TaiToNgap(models.Tai{
		Tac: config.Gnb.Tai.Tac,
		PlmnId: &models.PlmnId{
			Mcc: config.Gnb.Tai.BroadcastPlmnId.Mcc,
			Mnc: config.Gnb.Tai.BroadcastPlmnId.Mnc,
		},
	})
	if err != nil {
		gnbLogger.CfgLog.Errorf("Error converting tai to ngap: %v", err)
		return nil
	}

	sstInt, err := strconv.Atoi(config.Gnb.Snssai.Sst)
	if err != nil {
		gnbLogger.CfgLog.Errorf("Error converting sst to int: %v", err)
		return nil
	}
	snssai, err := util.SNssaiToNgap(models.Snssai{
		Sst: int32(sstInt),
		Sd:  config.Gnb.Snssai.Sd,
	})
	if err != nil {
		gnbLogger.CfgLog.Errorf("Error converting snssai to ngap: %v", err)
		return nil
	}

	return &Gnb{
		amfN2Ip:           config.Gnb.AmfN2Ip,
		ranN2Ip:           config.Gnb.RanN2Ip,
		upfN3Ip:           config.Gnb.UpfN3Ip,
		ranN3Ip:           config.Gnb.RanN3Ip,
		ranControlPlaneIp: config.Gnb.RanControlPlaneIp,
		ranDataPlaneIp:    config.Gnb.RanDataPlaneIp,

		amfN2Port:           config.Gnb.AmfN2Port,
		ranN2Port:           config.Gnb.RanN2Port,
		upfN3Port:           config.Gnb.UpfN3Port,
		ranN3Port:           config.Gnb.RanN3Port,
		ranControlPlanePort: config.Gnb.RanControlPlanePort,
		ranDataPlanePort:    config.Gnb.RanDataPlanePort,
		ranDataPlanePort2:   config.Gnb.RanDataPlanePort2,

		gnbId:   gnbId,
		gnbName: config.Gnb.GnbName,

		plmnId: plmnId,
		tai:    tai,
		snssai: snssai,

		sessionMode: model.SelectPduSessionMode(config.Gnb.StaticNrdc, config.Gnb.RanDataPlanePort2),
		xnInterface: xnInterface{
			enable:       config.Gnb.XnInterface.Enable,
			xnListenIp:   config.Gnb.XnInterface.XnListenIp,
			xnListenPort: config.Gnb.XnInterface.XnListenPort,
			xnDialIp:     config.Gnb.XnInterface.XnDialIp,
			xnDialPort:   config.Gnb.XnInterface.XnDialPort,
		},

		ranUeNgapIdGenerator: NewRanUeNgapIdGenerator(),
		teidGenerator:        NewTeidGenerator(),

		ngapDispatcher: &ngapDispatcher{},

		api: api{
			ip:   config.Gnb.Api.Ip,
			port: config.Gnb.Api.Port,

			router: nil,
			server: nil,
		},

		GnbLogger: gnbLogger,
	}
}

func (g *Gnb) Start(ctx context.Context) error {
	if err := g.validateSessionEndpoints(); err != nil {
		return fmt.Errorf("invalid gNB session configuration: %w", err)
	}
	g.RanLog.Infoln("Starting GNB")

	if err := g.connectToAmf(); err != nil {
		g.SctpLog.Errorf("Error connecting to AMF: %v", err)
		return err
	}

	if err := g.setupN2(); err != nil {
		g.NgapLog.Errorf("Error setting up N2: %v", err)
		if err := g.n2Conn.Close(); err != nil {
			g.SctpLog.Errorf("Error closing N2 connection: %v", err)
		}
		return err
	}

	if err := g.connectToUpf(); err != nil {
		g.GtpLog.Errorf("Error connecting to UPF: %v", err)
		if err := g.n2Conn.Close(); err != nil {
			g.SctpLog.Errorf("Error closing N2 connection: %v", err)
		}
		return err
	}

	if g.xnInterface.enable {
		if err := g.startXnListener(); err != nil {
			g.XnLog.Errorf("Error starting XN listener: %v", err)
			if err := g.n3Conn.Close(); err != nil {
				g.GtpLog.Errorf("Error closing N3 connection: %v", err)
			}
			if err := g.n2Conn.Close(); err != nil {
				g.SctpLog.Errorf("Error closing N2 connection: %v", err)
			}
			return err
		}
	}

	go g.ngapDispatcher.start(g)

	if err := g.startRanControlPlaneListener(); err != nil {
		g.RanLog.Errorf("Error starting ran control plane listener: %v", err)

		if g.xnListener != nil {
			if err := (*g.xnListener).Close(); err != nil {
				g.XnLog.Errorf("Error closing XN listener: %v", err)
			}
		}

		if err := g.n3Conn.Close(); err != nil {
			g.GtpLog.Errorf("Error closing N3 connection: %v", err)
		}
		if err := g.n2Conn.Close(); err != nil {
			g.SctpLog.Errorf("Error closing N2 connection: %v", err)
		}
		return err
	}

	if err := g.startRanDataPlaneServer(); err != nil {
		g.RanLog.Errorf("Error starting ran data plane listener: %v", err)
		if err := (*g.ranControlPlaneListener).Close(); err != nil {
			g.RanLog.Errorf("Error closing ran control plane listener: %v", err)
		}
		if g.xnListener != nil {
			if err := (*g.xnListener).Close(); err != nil {
				g.XnLog.Errorf("Error closing XN listener: %v", err)
			}
		}
		if err := g.n3Conn.Close(); err != nil {
			g.GtpLog.Errorf("Error closing N3 connection: %v", err)
		}
		if err := g.n2Conn.Close(); err != nil {
			g.SctpLog.Errorf("Error closing N2 connection: %v", err)
		}
		return err
	}

	ctx, g.stop = context.WithCancel(ctx)
	g.startGtpProcessor(ctx)

	g.ranWorkers.Go(func() { g.startDataPlaneProcessor(ctx, g.ranDataPlaneServer) })
	if g.ranDataPlaneServer2 != nil {
		g.ranWorkers.Go(func() { g.startDataPlaneProcessor(ctx, g.ranDataPlaneServer2) })
	}

	g.ranWorkers.Go(func() {
		if !g.xnInterface.enable {
			return
		}

		for {
			conn, err := (*g.xnListener).Accept()
			if err != nil {
				if errors.Is(err, net.ErrClosed) {
					return
				}
				g.XnLog.Errorf("Error accepting XN connection: %v", err)
				continue
			}
			g.XnLog.Infof("New XN connection accepted from: %v", conn.RemoteAddr())
			g.ranWorkers.Go(func() { xnInterfaceProcessor(ctx, conn, g) })
		}
	})

	g.ranWorkers.Go(func() {
		for {
			conn, err := (*g.ranControlPlaneListener).Accept()
			if err != nil {
				if errors.Is(err, net.ErrClosed) {
					return
				}
				g.RanLog.Errorf("Error accepting UE connection: %v", err)
				continue
			}
			g.RanLog.Infof("New UE connection accepted from: %v", conn.RemoteAddr())
			ranUe := NewRanUe(conn, g.ranUeNgapIdGenerator)
			if g.sessionMode == model.LegacyNRDC {
				ranUe.ActivateNrdc()
			}

			g.ranUeConns.Store(ranUe.GetRanUeId(), ranUe)
			g.ranWorkers.Go(func() { g.handleRanConnection(ctx, ranUe) })
		}
	})

	g.startApiServer()

	g.RanLog.Infoln("GNB started")
	return nil
}

func (g *Gnb) Stop() {
	g.RanLog.Infoln("Stopping GNB")

	g.stop()
	g.stopApiServer()

	for _, listener := range []*net.UDPConn{g.ranDataPlaneServer, g.ranDataPlaneServer2} {
		if listener != nil {
			if err := listener.Close(); err != nil {
				g.RanLog.Errorf("Error stopping ran data plane listener: %v", err)
			}
		}
	}
	g.RanLog.Debugln("ran data plane listener stopped")
	g.RanLog.Tracef("ran data plane listener stopped at %s:%d", g.ranDataPlaneIp, g.ranDataPlanePort)

	if err := (*g.ranControlPlaneListener).Close(); err != nil {
		g.RanLog.Errorf("Error stopping gNB: %v", err)
		return
	}
	g.RanLog.Debugln("gNB listener stopped")
	g.RanLog.Tracef("gNB listener stopped at %s:%d", g.ranControlPlaneIp, g.ranControlPlanePort)

	if g.xnInterface.enable {
		if err := (*g.xnListener).Close(); err != nil {
			g.XnLog.Errorf("Error closing XN listener: %v", err)
		}
		g.XnLog.Debugln("XN listener stopped")
		g.XnLog.Tracef("XN listener stopped at %s:%d", g.xnInterface.xnListenIp, g.xnInterface.xnListenPort)
	}

	if err := g.n3Conn.Close(); err != nil {
		g.RanLog.Errorf("Error stopping N3 connection: %v", err)
		return
	}
	g.GtpLog.Tracef("N3 connection closed at %s:%d", g.ranN3Ip, g.ranN3Port)
	g.GtpLog.Debugln("N3 connection closed")

	if err := g.n2Conn.Close(); err != nil {
		g.SctpLog.Errorf("Error stopping N2 connection: %v", err)
		return
	}
	g.SctpLog.Tracef("N2 connection closed at %s:%d", g.ranN2Ip, g.ranN2Port)
	g.SctpLog.Debugln("N2 connection closed")

	g.ranWorkers.Wait()
	g.RanLog.Infoln("GNB stopped")
}

func (g *Gnb) connectToAmf() error {
	g.RanLog.Infoln("Connecting to AMF")

	amfAddr, gnbAddr, err := getAmfAndGnbSctpN2Addr(g.amfN2Ip, g.ranN2Ip, g.amfN2Port, g.ranN2Port)
	if err != nil {
		return err
	}
	g.SctpLog.Tracef("AMF N2 address: %v", amfAddr.String())
	g.SctpLog.Tracef("GNB N2 address: %v", gnbAddr.String())

	conn, err := sctp.DialSCTP("sctp", gnbAddr, amfAddr)
	if err != nil {
		return fmt.Errorf("error connecting to AMF: %v", err)
	}
	g.SctpLog.Debugln("Dial SCTP to AMF success")
	connected := false
	defer func() {
		if !connected {
			_ = conn.Close()
		}
	}()
	if err := conn.SetWriteTimeout(syscall.NsecToTimeval(int64(time.Second))); err != nil {
		return fmt.Errorf("set N2 write timeout: %w", err)
	}

	info, err := conn.GetDefaultSentParam()
	if err != nil {
		return err
	}
	g.SctpLog.Tracef("N2 connection default sent param: %+v", info)

	info.PPID = constant.NGAP_PPID
	if err := conn.SetDefaultSentParam(info); err != nil {
		return fmt.Errorf("error setting default sent param: %v", err)
	}

	g.n2Conn = conn
	connected = true

	g.RanLog.Infof("Connected to AMF: %v", amfAddr.String())
	return nil
}

func (g *Gnb) connectToUpf() error {
	g.RanLog.Infoln("Connecting to UPF")
	upfAddr, err := net.ResolveUDPAddr("udp", fmt.Sprintf("%s:%d", g.upfN3Ip, g.upfN3Port))
	if err != nil {
		return fmt.Errorf("error resolving UPF N3 IP address: %v", err)
	}

	ranAddr, err := net.ResolveUDPAddr("udp", fmt.Sprintf("%s:%d", g.ranN3Ip, g.ranN3Port))
	if err != nil {
		return fmt.Errorf("error resolving RAN N3 IP address: %v", err)
	}

	conn, err := net.DialUDP("udp", ranAddr, upfAddr)
	if err != nil {
		return fmt.Errorf("error connecting to UPF: %v", err)
	}
	g.GtpLog.Debugln("Dial UDP to UPF success")

	g.n3Conn = conn
	g.RanLog.Infof("Connected to UPF: %v, local: %v", upfAddr.String(), conn.LocalAddr().String())
	return nil
}

func (g *Gnb) setupN2() error {
	g.RanLog.Infoln("Setting up N2")

	request, err := getNgapSetupRequest(g.gnbId, g.gnbName, g.plmnId, g.tai, g.snssai)
	if err != nil {
		return fmt.Errorf("error getting NGAP setup request: %v", err)
	}
	g.NgapLog.Tracef("NGAP setup request: %+v", request)

	n, err := g.n2Conn.Write(request)
	if err != nil {
		return fmt.Errorf("error sending NGAP setup request: %v", err)
	}
	g.NgapLog.Tracef("Sent %d bytes of NGAP setup request", n)
	g.NgapLog.Debugln("Sent NGAP setup request to AMF")

	responseRaw := make([]byte, 2048)
	n, err = g.n2Conn.Read(responseRaw)
	if err != nil {
		return fmt.Errorf("error reading NGAP setup response: %v", err)
	}
	g.NgapLog.Tracef("NGAP setup responseRaw: %+v", responseRaw[:n])

	response, err := message.Parse(responseRaw[:n])
	if err != nil {
		return fmt.Errorf("error decoding NGAP setup response: %v", err)
	}
	g.NgapLog.Tracef("NGAP setup response: %+v", response)
	g.NgapLog.Debugln("Received NGAP setup response from AMF")

	if _, ok := response.(*message.NGSetupResponse); !ok {
		return fmt.Errorf("error NGAP setup response: %+v", response)
	}

	g.NgapLog.Infoln("============= gNB Info =============")

	g.NgapLog.Infof("gNB ID: %s, name: %s", hex.EncodeToString(g.gnbId), g.gnbName)

	plmnId := util.PlmnIdToModels(g.plmnId)
	g.NgapLog.Infof("PLMN ID: %v", plmnId)

	tai := util.TaiToModels(g.tai)
	g.NgapLog.Infof("TAC: %v, broadcast PLMN ID: %v", tai.Tac, tai.PlmnId)

	snssai := util.SNssaiToModels(g.snssai)
	g.NgapLog.Infof("SST: %v, SD: %v", snssai.Sst, snssai.Sd)

	g.NgapLog.Infoln("====================================")

	g.RanLog.Infoln("N2 setup complete")
	return nil
}

func (g *Gnb) setupN1(ctx context.Context, ranUe *RanUe) error {
	g.RanLog.Infoln("Setting up N1")
	if err := g.processUeInitialization(ranUe); err != nil {
		return fmt.Errorf("error process ue initialization: %w", err)
	}

	sessions, err := g.prepareUeSessions(ranUe)
	if err != nil {
		return err
	}
	for _, session := range sessions {
		if err := g.processUePduSessionEstablishment(ctx, ranUe, session); err != nil {
			return err
		}
	}
	g.RanLog.Infof("UE %s N1 setup complete", ranUe.GetMobileIdentityIMSI())
	return nil
}

func (g *Gnb) prepareUeSessions(ranUe *RanUe) ([]*ranPduSession, error) {
	if g.ranDataPlaneServer == nil {
		return nil, errors.New("missing Master UDP listener for PDU session 4")
	}
	if g.sessionMode == model.SingleRAN && g.ranDataPlanePort2 != 0 && g.ranDataPlaneServer2 == nil {
		return nil, errors.New("missing Master UDP listener for PDU session 5")
	}
	first, err := ranUe.addSession(constant.PDU_SESSION_ID, g.teidGenerator, g.ranDataPlaneServer, "")
	if err != nil {
		return nil, err
	}
	if g.ranDataPlanePort2 == 0 {
		return []*ranPduSession{first}, nil
	}

	var secondary string
	listener := g.ranDataPlaneServer2
	if g.sessionMode == model.DualRAN {
		secondary = net.JoinHostPort(g.xnDialIp, strconv.Itoa(g.xnDialPort))
		listener = nil
	}
	second, err := ranUe.addSession(constant.PDU_SESSION_ID_2, g.teidGenerator, listener, secondary)
	if err != nil {
		return nil, err
	}
	return []*ranPduSession{first, second}, nil
}

func (g *Gnb) startGtpProcessor(ctx context.Context) {
	g.GtpLog.Infoln("Starting GTP processor")

	g.gtpChannel = make(chan []byte)

	go forwardGtpPacketToN3Conn(ctx, g.n3Conn, g.gtpChannel, g.GnbLogger)
	g.GtpLog.Debugln("Forward GTP packet to N3 connection started")

	go receiveGtpPacketFromN3Conn(g.n3Conn, g.GnbLogger, &g.dataPlaneByTEID)
	g.GtpLog.Debugln("Receive GTP packet from N3 connection started")

	g.GtpLog.Infoln("GTP processor started")
}

func (g *Gnb) startXnListener() error {
	g.XnLog.Infoln("Starting XN listener")

	listener, err := net.Listen("tcp", fmt.Sprintf("%s:%d", g.xnInterface.xnListenIp, g.xnInterface.xnListenPort))
	if err != nil {
		return err
	}
	g.xnListener = &listener

	g.XnLog.Infoln("============= XN Info ==============")
	g.XnLog.Infof("XN access address: %s:%d", g.xnInterface.xnListenIp, g.xnInterface.xnListenPort)
	g.XnLog.Infoln("====================================")

	g.XnLog.Infoln("XN listener started")
	return nil
}

func (g *Gnb) startRanControlPlaneListener() error {
	g.RanLog.Infoln("Starting RAN control plane listener")

	listener, err := net.Listen("tcp", fmt.Sprintf("%s:%d", g.ranControlPlaneIp, g.ranControlPlanePort))
	if err != nil {
		return err
	}
	g.ranControlPlaneListener = &listener

	g.RanLog.Infoln("====== RAN Control Plane Info ======")
	g.RanLog.Infof("RAN Control Plane access address: %s:%d", g.ranControlPlaneIp, g.ranControlPlanePort)
	g.RanLog.Infoln("====================================")

	g.RanLog.Infoln("RAN control plane listener started")
	return nil
}

func (g *Gnb) validateSessionEndpoints() error {
	if err := g.sessionMode.ValidateSecondDataPlanePort(g.ranDataPlanePort, g.ranDataPlanePort2); err != nil {
		return err
	}
	if err := util.ValidateIp(g.ranDataPlaneIp); err != nil {
		return fmt.Errorf("ranDataPlaneIp: %w", err)
	}
	if err := util.ValidatePort(g.ranDataPlanePort); err != nil {
		return fmt.Errorf("ranDataPlanePort: %w", err)
	}
	if g.sessionMode != model.SingleRAN && !g.xnInterface.enable {
		return errors.New("staticNrdc requires xnInterface.enable")
	}
	return util.ValidateXnInterfaceIe(&model.XnInterfaceIE{
		Enable: g.xnInterface.enable, XnListenIp: g.xnListenIp, XnListenPort: g.xnListenPort,
		XnDialIp: g.xnDialIp, XnDialPort: g.xnDialPort,
	})
}

func (g *Gnb) startRanDataPlaneServer() error {
	g.RanLog.Infoln("Starting RAN data plane server")

	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(g.ranDataPlaneIp), Port: g.ranDataPlanePort})
	if err != nil {
		return err
	}
	if g.ranDataPlanePort2 != 0 && g.sessionMode == model.SingleRAN {
		g.ranDataPlaneServer2, err = net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(g.ranDataPlaneIp), Port: g.ranDataPlanePort2})
		if err != nil {
			return errors.Join(fmt.Errorf("listen on second RAN data plane endpoint: %w", err), conn.Close())
		}
		g.RanLog.Infof("Second RAN data plane address: %s", g.ranDataPlaneServer2.LocalAddr())
	}
	g.ranDataPlaneServer = conn

	g.RanLog.Infoln("======= RAN Data Plane Info ========")
	g.RanLog.Infof("RAN Data Plane access address: %s:%d", g.ranDataPlaneIp, g.ranDataPlanePort)
	g.RanLog.Infoln("====================================")

	g.RanLog.Infoln("RAN data plane server started")
	return nil
}

func (g *Gnb) handleRanConnection(ctx context.Context, ranUe *RanUe) {
	closeOnCancel := context.AfterFunc(ctx, func() { _ = ranUe.GetN1Conn().Close() })
	defer func() {
		closeOnCancel()
		_ = ranUe.GetN1Conn().Close()
		g.releaseRanUe(ranUe)
	}()

	if err := g.setupN1(ctx, ranUe); err != nil {
		if errors.Is(err, errUeContextReleased) {
			return
		}
		g.RanLog.Errorf("Error setting up N1: %v", err)
		if ctx.Err() != nil || ranUe.GetAmfUeId() < 0 {
			return
		}
		if ranUe.releasingContext() {
			g.awaitUeContextRelease(ctx, ranUe)
			return
		}
		if errors.Is(err, errInvalidSessionAttachment) {
			g.requestUeContextRelease(ctx, ranUe)
			return
		}
		// A UE that detected the setup failure may still send protected NAS
		// Deregistration on the shared connection.
		_ = ranUe.GetN1Conn().SetReadDeadline(time.Now().Add(13 * time.Second))
	}
	if err := g.forwardConnectedNAS(ctx, ranUe); err != nil {
		if ranUe.releasingContext() {
			g.awaitUeContextRelease(ctx, ranUe)
		} else if ctx.Err() == nil {
			g.RanLog.Warnf("Lost UE access connection: %v", err)
			g.requestUeContextRelease(ctx, ranUe)
			return
		} else {
			return
		}
	}
	g.RanLog.Infof("UE %s N1 released", ranUe.GetMobileIdentityIMSI())
}

func (g *Gnb) publishDataPlane(imsi string, target dataPlaneContext) {
	plane := target.dataPlane()
	plane.mu.Lock()
	defer plane.mu.Unlock()
	if !plane.closed {
		g.dataPlaneByTEID.Store(hex.EncodeToString(plane.dlTeid), target)
		if plane.dataPlaneAddress == nil {
			g.pendingBindings.Store(pendingBinding{plane.listener, imsi}, target)
		}
	}
}

func (g *Gnb) bindDataPlane(imsi string, peer *net.UDPAddr, target dataPlaneContext) bool {
	plane := target.dataPlane()
	plane.mu.Lock()
	defer plane.mu.Unlock()
	binding := pendingBinding{plane.listener, imsi}
	if plane.closed || !g.pendingBindings.CompareAndDelete(binding, target) {
		return false
	}
	key := udpPeer{plane.listener, peer.AddrPort()}
	if existing, loaded := g.dataPlaneByPeer.LoadOrStore(key, target); loaded {
		if _, remote := existing.(*xnPduSession); remote || !g.dataPlaneByPeer.CompareAndSwap(key, existing, target) {
			g.pendingBindings.LoadOrStore(binding, target)
			return false
		}
	}
	plane.dataPlaneAddress = peer
	return true
}

func (g *Gnb) releaseDataPlane(imsi string, target dataPlaneContext) {
	plane := target.dataPlane()
	plane.mu.Lock()
	defer plane.mu.Unlock()
	if plane.closed {
		return
	}
	plane.closed = true
	if remote, ok := target.(*xnPduSession); ok {
		g.xnPendingBindings.CompareAndDelete(xnPendingBinding{plane.listener, remote.request.SessionAttachment}, remote)
	} else {
		g.pendingBindings.CompareAndDelete(pendingBinding{plane.listener, imsi}, target)
	}
	g.dataPlaneByTEID.CompareAndDelete(hex.EncodeToString(plane.dlTeid), target)
	if plane.dataPlaneAddress != nil {
		g.dataPlaneByPeer.CompareAndDelete(udpPeer{plane.listener, plane.dataPlaneAddress.AddrPort()}, target)
		plane.dataPlaneAddress = nil
	}
	g.teidGenerator.ReleaseTeid(plane.dlTeid)
}

func (g *Gnb) startDataPlaneProcessor(ctx context.Context, listener *net.UDPConn) {
	buffer := make([]byte, 4096)
	for {
		n, ueAddress, err := listener.ReadFromUDP(buffer)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				g.RanLog.Infoln("RAN data plane server closed")
				return
			}
			g.RanLog.Warnf("Error reading from RAN data plane server: %v", err)
			continue
		}
		g.RanLog.Tracef("Received %d bytes of data from UE: %+v", n, buffer[:n])
		g.RanLog.Tracef("Received %d bytes of data from UE", n)

		tmp := make([]byte, n)
		copy(tmp, buffer[:n])
		if model.IsUDPBindControl(tmp) {
			g.handleXnUDPBind(listener, ueAddress, tmp)
		} else if imsi, ok := strings.CutPrefix(string(tmp), constant.UE_DATA_PLANE_INITIAL_PACKET+" "); ok {
			key := pendingBinding{listener, imsi}
			if !g.bindPendingDataPlane(key, ueAddress) {
				g.ranWorkers.Go(func() { g.waitForDataPlaneBinding(ctx, key, ueAddress) })
			}
		} else {
			g.handleUeDataPlanePacket(ctx, listener, ueAddress, tmp)
		}
	}
}

func (g *Gnb) bindPendingDataPlane(key pendingBinding, ueAddress *net.UDPAddr) bool {
	target, exists := g.pendingBindings.Load(key)
	if exists && g.bindDataPlane(key.imsi, ueAddress, target.(dataPlaneContext)) {
		g.RanLog.Infof("Set data plane address %s on %s for UE: %s", ueAddress, key.listener.LocalAddr(), key.imsi)
		return true
	}
	return false
}

func (g *Gnb) waitForDataPlaneBinding(ctx context.Context, key pendingBinding, ueAddress *net.UDPAddr) {
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for range 101 {
		if g.bindPendingDataPlane(key, ueAddress) {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
	g.RanLog.Errorf("No pending data plane on %s for IMSI: %s", key.listener.LocalAddr(), key.imsi)
}

func (g *Gnb) handleUeDataPlanePacket(ctx context.Context, listener *net.UDPConn, ueAddress *net.UDPAddr, buffer []byte) {
	target, exists := g.dataPlaneByPeer.Load(udpPeer{listener, ueAddress.AddrPort()})
	if !exists {
		g.RanLog.Warnf("No session found for data plane address: %s", ueAddress)
		return
	}
	plane := target.(dataPlaneContext).dataPlane()
	plane.mu.RLock()
	teid := plane.ulTeid
	active := !plane.closed && len(teid) == 4
	plane.mu.RUnlock()
	if active {
		formatGtpPacketAndWriteToGtpChannel(ctx, teid, buffer, g.gtpChannel, g.GnbLogger)
	}
}

func (g *Gnb) processUeInitialization(ranUe *RanUe) error {
	g.RanLog.Infoln("Processing UE initialization")

	// receive ue registration request from UE and send to AMF
	ueRegistrationRequest := make([]byte, 1024)
	n, err := ranUe.GetN1Conn().Read(ueRegistrationRequest)
	if err != nil {
		return fmt.Errorf("error receive ue registration request from UE: %v", err)
	}
	g.NasLog.Tracef("Received %d bytes of UE registration request from UE", n)
	ueRegistrationRequest = ueRegistrationRequest[:n]

	gmmMessage, err := nasMessage.ParseGMM(ueRegistrationRequest)
	if err != nil {
		return fmt.Errorf("error decode ue registration request from UE: %v", err)
	}
	registrationRequest, ok := gmmMessage.(*nasMessage.RegReq)
	if !ok {
		return fmt.Errorf("error decode ue registration request from UE: unexpected message type %T", gmmMessage)
	}
	ranUe.SetMobileIdentity5GS(registrationRequest.MobileId5GS)
	g.NasLog.Debugf("Receive UE %s registration request from UE", ranUe.GetMobileIdentityIMSI())

	ueInitialMessage, err := getInitialUeMessage(ranUe.GetRanUeId(), ueRegistrationRequest, g.plmnId, g.tai, g.gnbId)
	if err != nil {
		return fmt.Errorf("error get initial ue message: %v", err)
	}
	g.NgapLog.Tracef("Get initial UE message: %+v", ueInitialMessage)

	if n, err = g.n2Conn.Write(ueInitialMessage); err != nil {
		return fmt.Errorf("error send initial ue message to AMF: %v", err)
	}
	g.NgapLog.Tracef("Sent %d bytes of initial UE message to AMF", n)
	g.NgapLog.Debugln("Sent initial UE message to AMF")

	// wait dispatcher to receive nas authentication request from AMF and send to UE

	// receive nas authentication response from UE and send to AMF
	nasAuthenticationResponse := make([]byte, 1024)
	n, err = ranUe.GetN1Conn().Read(nasAuthenticationResponse)
	if err != nil {
		return fmt.Errorf("error receive nas authentication response from UE: %v", err)
	}
	g.NasLog.Tracef("Received %d bytes of NAS Authentication Response from UE", n)
	g.NasLog.Debugln("Receive NAS Authentication Response from UE")

	uplinkNasTransport, err := getUplinkNasTransport(ranUe.GetAmfUeId(), ranUe.GetRanUeId(), g.plmnId, g.tai, nasAuthenticationResponse[:n], g.gnbId)
	if err != nil {
		return fmt.Errorf("error get uplink nas transport: %v", err)
	}
	g.NgapLog.Tracef("Get uplink NAS transport: %+v", uplinkNasTransport)

	n, err = g.n2Conn.Write(uplinkNasTransport)
	if err != nil {
		return fmt.Errorf("error send uplink nas transport to AMF: %v", err)
	}
	g.NgapLog.Tracef("Sent %d bytes of uplink NAS transport to AMF", n)
	g.NgapLog.Debugln("Sent uplink NAS transport to AMF")

	// wait dispatcher to receive nas security mode command message from AMF and send to UE

	// receive nas security mode complete message from UE and send to AMF
	nasSecurityModeComplete := make([]byte, 1024)
	n, err = ranUe.GetN1Conn().Read(nasSecurityModeComplete)
	if err != nil {
		return fmt.Errorf("error receive nas security mode complete from UE: %v", err)
	}
	g.NasLog.Tracef("Received %d bytes of NAS Security Mode Complete from UE", n)
	g.NasLog.Debugln("Receive NAS Security Mode Complete from UE")

	uplinkNasTransport, err = getUplinkNasTransport(ranUe.GetAmfUeId(), ranUe.GetRanUeId(), g.plmnId, g.tai, nasSecurityModeComplete[:n], g.gnbId)
	if err != nil {
		return fmt.Errorf("error get uplink nas transport: %v", err)
	}
	g.NgapLog.Tracef("Get uplink NAS transport: %+v", uplinkNasTransport)

	n, err = g.n2Conn.Write(uplinkNasTransport)
	if err != nil {
		return fmt.Errorf("error send uplink nas transport to AMF: %v", err)
	}
	g.NgapLog.Tracef("Sent %d bytes of uplink NAS transport to AMF", n)
	g.NgapLog.Debugln("Sent uplink NAS transport to AMF")

	// wait dispatcher to receive ngap initial context setup request from AMF

	// receive nas registration complete message from UE and send to AMF
	nasRegistrationComplete := make([]byte, 1024)
	n, err = ranUe.GetN1Conn().Read(nasRegistrationComplete)
	if err != nil {
		return fmt.Errorf("error receive nas registration complete from UE: %v", err)
	}
	g.NasLog.Tracef("Received %d bytes of NAS Registration Complete from UE", n)
	g.NasLog.Debugln("Receive NAS Registration Complete from UE")

	uplinkNasTransport, err = getUplinkNasTransport(ranUe.GetAmfUeId(), ranUe.GetRanUeId(), g.plmnId, g.tai, nasRegistrationComplete[:n], g.gnbId)
	if err != nil {
		return fmt.Errorf("error get uplink nas transport: %v", err)
	}
	g.NgapLog.Tracef("Get uplink NAS transport: %+v", uplinkNasTransport)

	n, err = g.n2Conn.Write(uplinkNasTransport)
	if err != nil {
		return fmt.Errorf("error send uplink nas transport to AMF: %v", err)
	}
	g.NgapLog.Tracef("Sent %d bytes of uplink NAS transport to AMF", n)
	g.NgapLog.Debugln("Send NAS Registration Complete to AMF")

	// wait dispatcher to receive ue configuration update command message from AMF

	g.RanLog.Infof("UE %s initialized", ranUe.GetMobileIdentityIMSI())
	return nil
}

func (g *Gnb) processUePduSessionEstablishment(ctx context.Context, ranUe *RanUe, session *ranPduSession) (err error) {
	defer func() {
		if err != nil {
			g.releaseRanSession(ranUe, session)
		}
	}()
	if err := ctx.Err(); err != nil {
		return err
	}
	g.NgapLog.Infof("Processing UE %s PDU session establishment", ranUe.GetMobileIdentityIMSI())

	// A remote session has a bounded setup budget shared with its NGAP handler.
	if session.secondary != "" {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, model.SessionEstablishmentTimeout-2*time.Second)
		defer cancel()
	}
	pduSessionEstablishmentRequest, err := readSessionEstablishmentNAS(ctx, ranUe.GetN1Conn(), session)
	if err != nil {
		return fmt.Errorf("error receive pdu session establishment request from UE: %w", err)
	}
	g.NasLog.Tracef("Received %d bytes of PDU Session Establishment Request from UE", len(pduSessionEstablishmentRequest))
	g.NasLog.Debugln("Receive PDU Session Establishment Request from UE")

	uplinkNasTransport, err := getUplinkNasTransport(ranUe.GetAmfUeId(), ranUe.GetRanUeId(), g.plmnId, g.tai, pduSessionEstablishmentRequest, g.gnbId)
	if err != nil {
		return fmt.Errorf("error get uplink nas transport: %v", err)
	}
	g.NgapLog.Tracef("Get uplink NAS transport: %+v", uplinkNasTransport)

	n, err := g.n2Conn.Write(uplinkNasTransport)
	if err != nil {
		return fmt.Errorf("error send uplink nas transport to AMF: %v", err)
	}
	g.NgapLog.Tracef("Sent %d bytes of uplink NAS transport to AMF", n)
	g.NgapLog.Debugln("Send PDU Session Establishment Request to AMF")

	// wait dispatcher to receive ngap pdu session resource setup request from AMF

	select {
	case err := <-session.setupResult:
		if err == nil {
			g.NgapLog.Infof("UE %s PDU session establishment completed (ID %d)", ranUe.GetMobileIdentityIMSI(), session.id)
		}
		return err
	case <-ctx.Done():
		return ctx.Err()
	case <-ranUe.ueContextReleaseCompleteChan:
		return errUeContextReleased
	case <-time.After(15 * time.Second):
		return fmt.Errorf("timed out waiting for PDU session %d setup", session.id)
	}
}

func readSessionEstablishmentNAS(ctx context.Context, conn net.Conn, session *ranPduSession) ([]byte, error) {
	if session.secondary == "" {
		var buf [1024]byte
		n, err := conn.Read(buf[:])
		if err == nil && model.IsN1AttachmentPrefix(buf[:n]) {
			return nil, errInvalidSessionAttachment
		}
		return buf[:n], err
	}
	deadline, _ := ctx.Deadline()
	if err := conn.SetReadDeadline(deadline); err != nil {
		return nil, err
	}
	id, nas, err := model.ReadN1Attachment(conn, session.id)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errInvalidSessionAttachment, err)
	}
	if err := conn.SetReadDeadline(time.Time{}); err != nil {
		return nil, err
	}
	if err := session.setAttachment(ctx, id); err != nil {
		return nil, fmt.Errorf("%w: %w", errInvalidSessionAttachment, err)
	}
	return nas, nil
}

func (g *Gnb) processUePduSessionModifyIndication(ranUe *RanUe) error {
	if g.sessionMode == model.DualRAN {
		return errors.New("legacy NR-DC modification is unavailable in Dual RAN mode")
	}
	g.NgapLog.Infoln("Processing UE PDU Session Modify Indication")

	session := ranUe.session(constant.PDU_SESSION_ID)
	if session == nil || session.local == nil || !session.hasActiveDataPlane() {
		return errors.New("no established PDU session to modify")
	}
	pduSessionModifyIndicationTransfer, err := getPDUSessionResourceModifyIndicationTransfer(session.local.GetDlTeid(), g.ranN3Ip, 1)
	if err != nil {
		return fmt.Errorf("error get pdu session modify indication transfer: %v", err)
	}
	g.NgapLog.Tracef("Get pdu session modify indication transfer: %+v", pduSessionModifyIndicationTransfer)

	// send ngap pdu session resource modify indication to AMF
	pduSessionModifyIndication, err := getPDUSessionResourceModifyIndication(ranUe.GetAmfUeId(), ranUe.GetRanUeId(), int64(session.id), pduSessionModifyIndicationTransfer)
	if err != nil {
		return fmt.Errorf("error get pdu session modify indication: %v", err)
	}
	g.NgapLog.Tracef("Get pdu session modify indication: %+v", pduSessionModifyIndication)

	if pduSessionModifyIndication, err = g.xnPduSessionResourceModifyIndication(ranUe.GetMobileIdentityIMSI(), pduSessionModifyIndication); err != nil {
		g.XnLog.Errorf("Error xn pdu session resource modify indication: %v", err)
		return fmt.Errorf("error xn pdu session resource modify indication: %v", err)
	}
	g.XnLog.Tracef("Get pdu session modify indication: %+v", pduSessionModifyIndication)

	n, err := g.n2Conn.Write(pduSessionModifyIndication)
	if err != nil {
		return fmt.Errorf("error send pdu session modify indication to AMF: %v", err)
	}
	g.NgapLog.Tracef("Sent %d bytes of pdu session modify indication to AMF", n)
	g.NgapLog.Debugln("Send PDU Session Modify Indication to AMF")

	// wait dispatcher to receive ngap pdu session resource setup request from AMF

	select {
	case <-ranUe.pduSessionModifyIndicationCompleteChan:
	case <-ranUe.done:
		return errors.New("UE released while waiting for PDU session modify")
	}
	g.NgapLog.Infof("UE %s PDU session modify indication completed", ranUe.GetMobileIdentityIMSI())
	return nil
}

// The RAN transports opaque NAS on the active UE-associated NG connection.
func (g *Gnb) forwardConnectedNAS(ctx context.Context, ranUe *RanUe) error {
	conn := ranUe.GetN1Conn()
	var buf [1024]byte
	forwarded := false
	for {
		n, err := conn.Read(buf[:])
		if err != nil {
			if forwarded && errors.Is(err, io.EOF) {
				// A UE may close after consuming Deregistration Accept,
				// before the separately delivered AMF release command.
				timer := time.NewTimer(3 * time.Second)
				defer timer.Stop()
				select {
				case <-ranUe.ueContextReleaseCompleteChan:
					return nil
				case <-ctx.Done():
					return ctx.Err()
				case <-timer.C:
				}
			}
			return fmt.Errorf("read connected UE NAS: %w", err)
		}
		if model.IsN1AttachmentPrefix(buf[:n]) {
			return errInvalidSessionAttachment
		}
		raw, err := getUplinkNasTransport(ranUe.GetAmfUeId(), ranUe.GetRanUeId(), g.plmnId, g.tai, buf[:n], g.gnbId)
		if err == nil {
			err = g.writeConnectedUplinkNAS(ranUe, raw)
		}
		if err != nil {
			return fmt.Errorf("forward connected UE NAS: %w", err)
		}
		forwarded = true
	}
}

// Drain an already-started uplink before acknowledging Context Release.
func (g *Gnb) writeConnectedUplinkNAS(ranUe *RanUe, pdu []byte) error {
	ranUe.releaseProcedureMu.Lock()
	defer ranUe.releaseProcedureMu.Unlock()
	if ranUe.releasingContext() {
		return errUeContextReleased
	}
	return g.writeNGAP(pdu)
}

// A lost N1 connection cannot carry NAS Deregistration. Ask the AMF to
// release the RAN context before retiring the session indexes and NGAP ID.
func (g *Gnb) requestUeContextRelease(ctx context.Context, ranUe *RanUe) {
	if ranUe.releasingContext() {
		g.awaitUeContextRelease(ctx, ranUe)
		return
	}
	msg := message.UEContextReleaseRequest{
		AMFUENGAPID: &ie.AMFUENGAPID{Value: ranUe.GetAmfUeId()},
		RANUENGAPID: &ie.RANUENGAPID{Value: ranUe.GetRanUeId()},
		Cause: &ie.Cause{Choice: &ie.CauseRadioNetwork{
			Value: ie.CauseRadioNetworkPresentReleaseDueToNgranGeneratedReason,
		}},
	}
	if ids := ranUe.n3ResourcesToDeactivate(); len(ids) > 0 {
		msg.PDUSessionResourceListCxtRelReq = &ie.PDUSessionResourceListCxtRelReq{}
		for _, id := range ids {
			msg.PDUSessionResourceListCxtRelReq.List = append(msg.PDUSessionResourceListCxtRelReq.List, ie.PDUSessionResourceItemCxtRelReq{
				PDUSessionID: &ie.PDUSessionID{Value: id},
			})
		}
	}
	raw, err := msg.MarshalBinary()
	if err == nil {
		err = g.writeNGAP(raw)
	}
	if err != nil {
		g.NgapLog.Warnf("Could not request UE context release: %v", err)
		return
	}
	select {
	case <-ranUe.ueContextReleaseCompleteChan:
	case <-ctx.Done():
	case <-time.After(3 * time.Second):
		g.NgapLog.Warnf("Timed out releasing RAN UE %d", ranUe.GetRanUeId())
	}
}

func (g *Gnb) xnPduSessionResourceSetupRequestTransfer(imsi string, ngapPduSessionResourceSetupRequestRaw []byte) (ie.QosFlowPerTNLInformationItem, error) {
	g.XnLog.Infoln("Processing XN PDU Session Resource Setup Request Transfer")

	var qosFlowPerTNLInformationItem ie.QosFlowPerTNLInformationItem

	xnConn, err := util.TcpDialWithOptionalLocalAddress(g.xnInterface.xnDialIp, g.xnInterface.xnDialPort, "")
	if err != nil {
		return qosFlowPerTNLInformationItem, fmt.Errorf("error dial xn: %v", err)
	}
	defer func() { _ = xnConn.Close() }()
	g.XnLog.Debugf("Dial XN at %s:%d", g.xnInterface.xnDialIp, g.xnInterface.xnDialPort)

	xnPdu := NewXnPdu(imsi, ngapPduSessionResourceSetupRequestRaw)
	xnPduBytes, err := xnPdu.Marshal()
	if err != nil {
		return qosFlowPerTNLInformationItem, fmt.Errorf("error marshal xn pdu: %v", err)
	}

	n, err := xnConn.Write(xnPduBytes)
	if err != nil {
		return qosFlowPerTNLInformationItem, fmt.Errorf("error send ngap pdu session resource setup request to xn: %v", err)
	}
	g.XnLog.Tracef("Sent %d bytes of NGAP PDU Session Resource Setup Request to XN", n)
	g.XnLog.Debugln("Send NGAP PDU Session Resource Setup Request to XN")

	if err = xnConn.SetReadDeadline(time.Now().Add(time.Second * 5)); err != nil {
		return qosFlowPerTNLInformationItem, fmt.Errorf("error set read deadline: %v", err)
	}
	buffer := make([]byte, 4096)
	n, err = xnConn.Read(buffer)
	if err != nil {
		return qosFlowPerTNLInformationItem, fmt.Errorf("error read ngap pdu session resource setup response from xn: %v", err)
	}
	g.XnLog.Tracef("Received %d bytes of NGAP PDU Session Resource Setup Response from XN", n)
	g.XnLog.Debugln("Receive NGAP PDU Session Resource Setup Response from XN")

	xnPdu = &XnPdu{}
	if err := xnPdu.Unmarshal(buffer[:n]); err != nil {
		return qosFlowPerTNLInformationItem, fmt.Errorf("error unmarshal xn pdu: %v", err)
	}
	g.XnLog.Tracef("Received XN PDU: %+v", xnPdu)
	g.XnLog.Debugln("Receive XN PDU")

	if err := ie.UnmarshalBinary(xnPdu.Data, &qosFlowPerTNLInformationItem); err != nil {
		return qosFlowPerTNLInformationItem, fmt.Errorf("error unmarshal qos flow per tnl information item: %v", err)
	}
	g.XnLog.Tracef("Get QoS Flow per TNL Information Item: %+v", qosFlowPerTNLInformationItem)

	g.XnLog.Infoln("XN PDU Session Resource Setup Request Transfer completed")
	return qosFlowPerTNLInformationItem, nil
}

func (g *Gnb) xnPduSessionResourceModifyIndication(imsi string, ngapPduSessionResourceModifyIndicationRaw []byte) ([]byte, error) {
	g.XnLog.Infoln("Processing XN PDU Session Resource Modify Indication Transfer")

	xnConn, err := util.TcpDialWithOptionalLocalAddress(g.xnInterface.xnDialIp, g.xnInterface.xnDialPort, "")
	if err != nil {
		return nil, fmt.Errorf("error dial xn: %v", err)
	}
	defer func() { _ = xnConn.Close() }()
	g.XnLog.Debugf("Dial XN at %s:%d", g.xnInterface.xnDialIp, g.xnInterface.xnDialPort)

	xnPdu := NewXnPdu(imsi, ngapPduSessionResourceModifyIndicationRaw)
	xnPduBytes, err := xnPdu.Marshal()
	if err != nil {
		return nil, fmt.Errorf("error marshal xn pdu: %v", err)
	}

	n, err := xnConn.Write(xnPduBytes)
	if err != nil {
		return nil, fmt.Errorf("error send ngap pdu session resource modify indication transfer to xn: %v", err)
	}
	g.XnLog.Tracef("Sent %d bytes of NGAP PDU Session Resource Modify Indication Transfer to XN", n)
	g.XnLog.Debugln("Send NGAP PDU Session Resource Modify Indication Transfer to XN")

	// if the modify is from 2 -> 1, here will read the same pdu as the request
	// if the modify is from 1 -> 2, here will read the appended pdu with secondary tunnel information
	if err = xnConn.SetReadDeadline(time.Now().Add(time.Second * 5)); err != nil {
		return nil, fmt.Errorf("error set read deadline: %v", err)
	}
	buffer := make([]byte, 4096)
	n, err = xnConn.Read(buffer)
	if err != nil {
		return nil, fmt.Errorf("error read ngap pdu session resource modify indication response from xn: %v", err)
	}
	g.XnLog.Tracef("Received %d bytes of NGAP PDU Session Resource Modify Indication Response from XN", n)
	g.XnLog.Debugln("Receive NGAP PDU Session Resource Modify Indication Response from XN")

	xnPdu = &XnPdu{}
	if err := xnPdu.Unmarshal(buffer[:n]); err != nil {
		return nil, fmt.Errorf("error unmarshal xn pdu: %v", err)
	}
	g.XnLog.Tracef("Received XN PDU: %+v", xnPdu)
	g.XnLog.Debugln("Receive XN PDU")

	g.XnLog.Infoln("XN PDU Session Resource Modify Indication Transfer completed")
	return xnPdu.Data, nil
}

func (g *Gnb) xnPduSessionResourceModifyConfirm(imsi string, ngapPduSessionResourceModifyConfirmRaw []byte) ([]byte, error) {
	g.XnLog.Infoln("Processing XN PDU Session Resource Modify Confirm")

	xnConn, err := util.TcpDialWithOptionalLocalAddress(g.xnInterface.xnDialIp, g.xnInterface.xnDialPort, "")
	if err != nil {
		return nil, fmt.Errorf("error dial xn: %v", err)
	}
	defer func() { _ = xnConn.Close() }()
	g.XnLog.Debugf("Dial XN at %s:%d", g.xnInterface.xnDialIp, g.xnInterface.xnDialPort)

	xnPdu := NewXnPdu(imsi, ngapPduSessionResourceModifyConfirmRaw)
	xnPduBytes, err := xnPdu.Marshal()
	if err != nil {
		return nil, fmt.Errorf("error marshal xn pdu: %v", err)
	}

	n, err := xnConn.Write(xnPduBytes)
	if err != nil {
		return nil, fmt.Errorf("error send ngap pdu session resource modify confirm to xn: %v", err)
	}
	g.XnLog.Tracef("Sent %d bytes of NGAP PDU Session Resource Modify Confirm to XN", n)
	g.XnLog.Debugln("Send NGAP PDU Session Resource Modify Confirm to XN")

	if err = xnConn.SetReadDeadline(time.Now().Add(time.Second * 5)); err != nil {
		return nil, fmt.Errorf("error set read deadline: %v", err)
	}
	buffer := make([]byte, 4096)
	n, err = xnConn.Read(buffer)
	if err != nil {
		return nil, fmt.Errorf("error read ngap pdu session resource modify confirm response from xn: %v", err)
	}
	g.XnLog.Tracef("Received %d bytes of NGAP PDU Session Resource Modify Confirm Response from XN", n)
	g.XnLog.Debugln("Receive NGAP PDU Session Resource Modify Confirm Response from XN")

	g.XnLog.Infoln("XN PDU Session Resource Modify Confirm completed")
	return nil, nil
}

func (g *Gnb) startApiServer() {
	g.ApiLog.Infoln("Starting API server")

	gin.DefaultWriter, gin.DefaultErrorWriter = loggergo.NewGinWriter(g.ApiLog), loggergo.NewGinWriter(g.ApiLog)

	g.api.router = util.NewGinRouter(constant.API_PREFIX_GNB, g.initApiRoutes())

	g.api.server = &http.Server{
		Addr:    fmt.Sprintf("%s:%d", g.api.ip, g.api.port),
		Handler: g.api.router,
	}

	go func() {
		if err := g.api.server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			g.ApiLog.Errorf("Failed to start API server: %v", err)
		}
	}()

	time.Sleep(500 * time.Millisecond)

	g.ApiLog.Infoln("============= API Info =============")
	g.ApiLog.Infof("API access address: %s:%d", g.api.ip, g.api.port)
	g.ApiLog.Infoln("====================================")

	g.ApiLog.Infoln("API server started")
}

func (g *Gnb) stopApiServer() {
	g.ApiLog.Infoln("Stopping API server")

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutdownCancel()

	if err := g.api.server.Shutdown(shutdownCtx); err != nil {
		g.ApiLog.Errorf("Failed to stop API server: %v", err)
	} else {
		g.ApiLog.Infoln("API server stopped successfully")
	}
}

func (g *Gnb) initApiRoutes() util.Routes {
	return util.Routes{
		{
			Name:        "Console GNB Info",
			Method:      constant.API_GNB_INFO_METHOD,
			Pattern:     constant.API_GNB_INFO,
			HandlerFunc: withLogging("Console GNB Info", g.ApiLog, g.handleConsoleGnbInfo),
		},
		{
			Name:        "Console GNB UE NRDC Modify",
			Method:      constant.API_GNB_UE_NRDC_METHOD,
			Pattern:     constant.API_GNB_UE_NRDC,
			HandlerFunc: withLogging("Console GNB UE NRDC Modify", g.ApiLog, g.handleConsoleGnbUeNrdcModify),
		},
	}
}

// withLogging wraps a route's handler so the request is logged exactly once,
// after it completes, with the level derived from the response status code
// the handler wrote (via c.JSON/c.Status).
func withLogging(name string, lg loggergoModel.LoggerInterface, handler gin.HandlerFunc) gin.HandlerFunc {
	return func(c *gin.Context) {
		handler(c)

		status := c.Writer.Status()
		switch {
		case status >= http.StatusInternalServerError:
			lg.Errorf("%s failed (status %d) for %s", name, status, c.ClientIP())
		case status >= http.StatusBadRequest:
			lg.Warnf("%s failed (status %d) for %s", name, status, c.ClientIP())
		default:
			lg.Infof("%s succeeded (status %d) for %s", name, status, c.ClientIP())
		}
	}
}

func (g *Gnb) handleConsoleGnbInfo(c *gin.Context) {
	plmnId := util.PlmnIdToModels(g.plmnId)
	snssai := util.SNssaiToModels(g.snssai)

	ranUeList := []consoleModel.RanUeInfo{}
	g.ranUeConns.Range(func(key, value any) bool {
		ranUe := value.(*RanUe)
		ranUeList = append(ranUeList, consoleModel.RanUeInfo{
			Imsi:          ranUe.GetMobileIdentityIMSI(),
			NrdcIndicator: ranUe.IsNrdcActivated(),
		})
		return true
	})

	xnUeList := []consoleModel.XnUeInfo{}
	g.xnUeConns.Range(func(key, value any) bool {
		xnUe := key.(*XnUe)
		xnUeList = append(xnUeList, consoleModel.XnUeInfo{
			Imsi: xnUe.GetIMSI(),
		})
		return true
	})

	c.JSON(http.StatusOK, consoleModel.ConsoleGnbInfoResponse{
		Message: "Get gNB info successful",
		GnbInfo: consoleModel.GnbInfo{
			GnbId:   hex.EncodeToString(g.gnbId),
			GnbName: g.gnbName,

			PlmnId: plmnId.Mcc + plmnId.Mnc,

			Snssai: consoleModel.SnssaiIE{
				Sst: strconv.Itoa(int(snssai.Sst)),
				Sd:  snssai.Sd,
			},

			RanUeList: ranUeList,
			XnUeList:  xnUeList,
		},
	})
}

func (g *Gnb) handleConsoleGnbUeNrdcModify(c *gin.Context) {
	var request consoleModel.ConsoleGnbUeNrdcModifyRequest
	if err := c.ShouldBindJSON(&request); err != nil {
		g.ApiLog.Warnf("Error bind console gnb ue nrdc modify request: %v", err)
		c.JSON(http.StatusBadRequest, consoleModel.ConsoleGnbUeNrdcModifyResponse{
			Message: fmt.Sprintf("Error bind console gnb ue nrdc modify request: %v", err),
		})
		return
	}

	var ranUe *RanUe
	g.ranUeConns.Range(func(key, value any) bool {
		if value.(*RanUe).GetMobileIdentityIMSI() == request.Imsi {
			ranUe = value.(*RanUe)
		}
		return true
	})

	if ranUe == nil {
		g.ApiLog.Warnf("UE %s not found", request.Imsi)
		c.JSON(http.StatusNotFound, consoleModel.ConsoleGnbUeNrdcModifyResponse{
			Message: fmt.Sprintf("UE %s not found", request.Imsi),
		})
		return
	}
	if err := g.processUePduSessionModifyIndication(ranUe); err != nil {
		g.ApiLog.Errorf("Error process ue pdu session modify indication: %v", err)
		c.JSON(http.StatusInternalServerError, consoleModel.ConsoleGnbUeNrdcModifyResponse{
			Message: fmt.Sprintf("Error process ue pdu session modify indication: %v", err),
		})
		return
	}

	c.JSON(http.StatusOK, consoleModel.ConsoleGnbUeNrdcModifyResponse{
		Message: fmt.Sprintf("UE %s NRDC modify success", request.Imsi),
	})
}
