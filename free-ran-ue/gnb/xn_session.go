package gnb

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/free-ran-ue/free-ran-ue/v2/model"
)

type xnSessionKey struct {
	masterIP  netip.Addr
	imsi      string
	sessionID uint8
}

type xnPendingBinding struct {
	listener *net.UDPConn
	model.SessionAttachment
}

type xnPduSession struct {
	ranDataPlane
	key     xnSessionKey
	request xnSetupRequest
	bindBy  time.Time
}

type xnSessionControl struct {
	net.Conn
	Ready xnSetupReady

	releasing chan struct{}
	done      chan struct{}
	// readErr is published by the sole frame reader when it closes done.
	readErr     error
	releaseOnce sync.Once
	releaseErr  error
}

func newXnSessionControl(conn net.Conn, ready xnSetupReady) *xnSessionControl {
	control := &xnSessionControl{
		Conn: conn, Ready: ready, releasing: make(chan struct{}), done: make(chan struct{}),
	}
	go func() {
		defer close(control.done)
		control.readErr = control.readReleaseACK()
		select {
		case <-control.releasing:
			// The releasing writer closes the socket after collecting the
			// reader result. This preserves the write error on a timeout.
		default:
			_ = conn.Close()
		}
	}()
	return control
}

func (c *xnSessionControl) readReleaseACK() error {
	frame, err := readXnSessionFrame(c.Conn)
	if err != nil {
		return err
	}
	select {
	case <-c.releasing:
	default:
		return errors.New("unsolicited Xn session frame")
	}
	if frame.kind == xnSetupErrorType {
		var reply xnSetupError
		if err := frame.decode(&reply); err != nil {
			return err
		}
		return fmt.Errorf("release rejected by Secondary: %s", reply.Message)
	}
	var attachment model.SessionAttachment
	if frame.kind != xnReleaseACKType || frame.decode(&attachment) != nil || attachment != c.Ready.SessionAttachment {
		return errors.New("invalid Xn Release ACK or attachment mismatch")
	}
	return nil
}

func (c *xnSessionControl) release(timeout time.Duration) error {
	c.releaseOnce.Do(func() {
		defer func() {
			_ = c.Close()
			<-c.done
		}()
		select {
		case <-c.done:
			c.releaseErr = c.readErr
			return
		default:
		}
		close(c.releasing)
		c.releaseErr = c.SetDeadline(time.Now().Add(timeout))
		if c.releaseErr == nil {
			c.releaseErr = writeXnSessionFrame(c.Conn, xnReleaseRequestType, c.Ready.SessionAttachment)
		}
		if c.releaseErr == nil {
			<-c.done
			c.releaseErr = c.readErr
		}
	})
	return c.releaseErr
}

// The caller owns the returned control. Release or close it on rollback.
func (g *Gnb) setupSecondarySession(ctx context.Context, session *ranPduSession, req xnSetupRequest) (*xnSessionControl, error) {
	if session.secondary == "" || session.id != req.SessionID {
		return nil, errors.New("remote session does not match the Xn request")
	}
	if err := req.validate(); err != nil {
		return nil, err
	}
	dialer := net.Dialer{Timeout: xnSessionTimeout, LocalAddr: &net.TCPAddr{IP: net.ParseIP(g.xnListenIp)}}
	conn, err := dialer.DialContext(ctx, "tcp", session.secondary)
	if err != nil {
		return nil, fmt.Errorf("dial Secondary Xn: %w", err)
	}
	keep := false
	defer func() {
		if !keep {
			_ = conn.Close()
		}
	}()
	stopCancel := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopCancel()

	if err := conn.SetDeadline(time.Now().Add(xnSessionTimeout)); err != nil {
		return nil, err
	}
	if err := writeXnSessionFrame(conn, xnSetupRequestType, req); err != nil {
		return nil, fmt.Errorf("write Xn Setup: %w", err)
	}
	ready, err := readXnSetupReady(conn, req)
	if err != nil {
		return nil, err
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return nil, err
	}
	if !stopCancel() {
		return nil, ctx.Err()
	}
	keep = true
	return newXnSessionControl(conn, ready), nil
}

func readXnSetupReady(r io.Reader, req xnSetupRequest) (xnSetupReady, error) {
	frame, err := readXnSessionFrame(r)
	if err != nil {
		return xnSetupReady{}, fmt.Errorf("read Xn Setup reply: %w", err)
	}
	switch frame.kind {
	case xnSetupErrorType:
		var reply xnSetupError
		if err := frame.decode(&reply); err != nil || reply.Message == "" {
			return xnSetupReady{}, errors.New("invalid Xn Setup error response")
		}
		return xnSetupReady{}, fmt.Errorf("setup rejected by Secondary: %s", reply.Message)
	case xnSetupReadyType:
		var ready xnSetupReady
		if err := frame.decode(&ready); err != nil {
			return xnSetupReady{}, fmt.Errorf("decode Xn Setup Ready: %w", err)
		}
		if ready.SessionAttachment != req.SessionAttachment {
			return xnSetupReady{}, errors.New("identity mismatch in Xn Setup Ready")
		}
		if !ready.SecondaryN3IP.IsValid() || ready.SecondaryN3IP.IsUnspecified() || ready.SecondaryN3IP.IsMulticast() ||
			ready.DLTEID == 0 || !slices.Equal(req.QFIs, ready.QFIs) {
			return xnSetupReady{}, errors.New("invalid Xn Setup Ready tunnel or QFIs")
		}
		return ready, nil
	default:
		return xnSetupReady{}, errors.New("unexpected Xn Setup reply type")
	}
}

func (g *Gnb) prepareXnSession(ctx context.Context, masterIP netip.Addr, req xnSetupRequest, bindingTimeout time.Duration) (*xnPduSession, xnSetupReady, error) {
	if err := req.validate(); err != nil {
		return nil, xnSetupReady{}, err
	}
	if err := ctx.Err(); err != nil {
		return nil, xnSetupReady{}, err
	}
	configuredPeer, err := netip.ParseAddr(g.xnDialIp)
	if err != nil || configuredPeer.Unmap() != masterIP.Unmap() {
		return nil, xnSetupReady{}, errors.New("unexpected Master Xn peer")
	}
	if g.n3Conn == nil || g.ranDataPlaneServer == nil {
		return nil, xnSetupReady{}, errors.New("missing Secondary N3 socket or UDP listener")
	}
	local, localOK := g.n3Conn.LocalAddr().(*net.UDPAddr)
	upf, upfOK := g.n3Conn.RemoteAddr().(*net.UDPAddr)
	if !localOK || !upfOK {
		return nil, xnSetupReady{}, errors.New("unconnected Secondary N3 socket")
	}
	upfAddr := upf.AddrPort()
	if netip.AddrPortFrom(upfAddr.Addr().Unmap(), upfAddr.Port()) != req.UPFEndpoint {
		return nil, xnSetupReady{}, errors.New("UPF endpoint differs from Secondary N3 peer")
	}
	localIP := local.AddrPort().Addr().Unmap()
	if !localIP.IsValid() || localIP.IsUnspecified() {
		return nil, xnSetupReady{}, errors.New("invalid Secondary N3 address")
	}

	key := xnSessionKey{masterIP.Unmap(), req.IMSI, req.SessionID}
	g.xnSessionMu.Lock()
	defer g.xnSessionMu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, xnSetupReady{}, err
	}
	if g.xnSessions[key] != nil {
		return nil, xnSetupReady{}, errors.New("session already owned by an active Xn control connection")
	}
	dlTeid := g.teidGenerator.AllocateTeid()
	if len(dlTeid) == 0 {
		return nil, xnSetupReady{}, errors.New("no Secondary DL TEID available")
	}
	req.QFIs = slices.Clone(req.QFIs)
	session := &xnPduSession{
		ranDataPlane: ranDataPlane{
			ulTeid: binary.BigEndian.AppendUint32(nil, req.ULTEID), dlTeid: dlTeid, listener: g.ranDataPlaneServer,
		},
		key: key, request: req, bindBy: time.Now().Add(bindingTimeout),
	}
	binding := xnPendingBinding{session.listener, req.SessionAttachment}
	teidKey := hex.EncodeToString(dlTeid)
	g.dataPlaneByTEID.Store(teidKey, session)
	if _, exists := g.xnPendingBindings.LoadOrStore(binding, session); exists {
		g.dataPlaneByTEID.CompareAndDelete(teidKey, session)
		g.teidGenerator.ReleaseTeid(dlTeid)
		return nil, xnSetupReady{}, errors.New("pending binding already exists for Xn session")
	}
	if g.xnSessions == nil {
		g.xnSessions = make(map[xnSessionKey]*xnPduSession)
	}
	g.xnSessions[key] = session
	ready := xnSetupReady{req.SessionAttachment, localIP, binary.BigEndian.Uint32(dlTeid), slices.Clone(req.QFIs)}
	return session, ready, nil
}

func (g *Gnb) releaseXnSession(session *xnPduSession) bool {
	g.xnSessionMu.Lock()
	if g.xnSessions[session.key] != session {
		g.xnSessionMu.Unlock()
		return false
	}
	delete(g.xnSessions, session.key)
	g.releaseDataPlane(session.request.IMSI, session)
	g.xnSessionMu.Unlock()
	if g.GnbLogger != nil {
		g.XnLog.Debugf("Released Secondary PDU session %d: DL TEID %x, attachment %x", session.key.sessionID, session.dlTeid, session.request.AttachID)
	}
	return true
}

func (g *Gnb) serveXnSession(ctx context.Context, conn net.Conn, r *bufio.Reader, masterIP netip.Addr, bindingTimeout time.Duration) error {
	defer func() { _ = conn.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	var session *xnPduSession
	defer func() {
		if session != nil {
			g.releaseXnSession(session)
		}
	}()
	if err := conn.SetReadDeadline(time.Now().Add(xnSessionTimeout)); err != nil {
		return err
	}
	var ready xnSetupReady
	var releasedBy time.Time
	var bindTimer *time.Timer
	defer func() {
		if bindTimer != nil {
			bindTimer.Stop()
		}
	}()
	for {
		frame, err := readXnSessionFrame(r)
		if err != nil {
			return err
		}
		replyType, reply := xnSetupReadyType, any(nil)
		switch frame.kind {
		case xnSetupRequestType:
			var req xnSetupRequest
			err = frame.decode(&req)
			switch {
			case err != nil:
			case !releasedBy.IsZero():
				err = errors.New("control connection has already released its Xn attachment")
			case session == nil:
				session, ready, err = g.prepareXnSession(ctx, masterIP, req, bindingTimeout)
				if err == nil {
					bindTimer = time.AfterFunc(time.Until(session.bindBy), func() {
						session.mu.RLock()
						unbound := !session.closed && session.dataPlaneAddress == nil
						session.mu.RUnlock()
						if unbound {
							_ = conn.Close()
						}
					})
				}
			case req.SessionAttachment != session.request.SessionAttachment || req.UPFEndpoint != session.request.UPFEndpoint ||
				req.ULTEID != session.request.ULTEID || !slices.Equal(req.QFIs, session.request.QFIs):
				err = errors.New("setup differs from the active Xn attachment")
			}
			reply = ready
		case xnReleaseRequestType:
			var attachment model.SessionAttachment
			err = frame.decode(&attachment)
			if err == nil {
				err = attachment.Validate()
			}
			if err == nil && (session == nil || attachment != session.request.SessionAttachment) {
				err = errors.New("release differs from the Xn connection's attachment")
			}
			if err == nil {
				if releasedBy.IsZero() {
					if g.releaseXnSession(session) {
						bindTimer.Stop()
						// Keep a short, connection-local record for duplicate ACKs.
						releasedBy = time.Now().Add(xnReleaseTimeout)
					} else {
						err = errors.New("connection no longer owns the Xn attachment")
					}
				}
				if err == nil {
					replyType, reply = xnReleaseACKType, attachment
				}
			}
		default:
			err = errors.New("unexpected Xn session request type")
		}
		if err != nil {
			replyType, reply = xnSetupErrorType, xnSetupError{err.Error()}
		}
		if err := conn.SetWriteDeadline(time.Now().Add(xnReleaseTimeout)); err != nil {
			return err
		}
		if writeErr := writeXnSessionFrame(conn, replyType, reply); writeErr != nil {
			return writeErr
		}
		if session == nil {
			return err
		}
		// An active session can idle. Bound partial frames and the entire
		// post-release retry window.
		if err := conn.SetReadDeadline(releasedBy); err != nil {
			return err
		}
		if _, err := r.Peek(1); err != nil {
			return err
		}
		if releasedBy.IsZero() {
			if err := conn.SetReadDeadline(time.Now().Add(xnSessionTimeout)); err != nil {
				return err
			}
		}
	}
}
