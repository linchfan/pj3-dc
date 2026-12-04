package gnb

import (
	"net"
	"time"

	"github.com/free-ran-ue/free-ran-ue/v2/model"
)

func (g *Gnb) handleXnUDPBind(listener *net.UDPConn, peer *net.UDPAddr, packet []byte) {
	req, err := model.ParseUDPBindRequest(packet)
	if err != nil || !g.bindXnPeer(listener, peer, req) {
		return
	}
	ack, err := (model.UDPBindACK{SessionID: req.SessionID, AttachID: req.AttachID}).MarshalBinary()
	if err != nil {
		g.RanLog.Warnf("Encode UDP bind ACK: %v", err)
		return
	}
	if _, err := listener.WriteToUDP(ack, peer); err != nil {
		g.RanLog.Warnf("Send UDP bind ACK: %v", err)
	}
}

func (g *Gnb) bindXnPeer(listener *net.UDPConn, peer *net.UDPAddr, req model.UDPBindRequest) bool {
	binding := xnPendingBinding{listener, req.SessionAttachment}
	peerKey := udpPeer{listener, peer.AddrPort()}
	target, ok := g.xnPendingBindings.Load(binding)
	if !ok {
		// An ACK can be lost. Accept retries from the peer that already owns
		// this attachment even after its pending entry has been removed.
		target, _ = g.dataPlaneByPeer.Load(peerKey)
	}
	session, ok := target.(*xnPduSession)
	if !ok || session.request.SessionAttachment != req.SessionAttachment {
		return false
	}
	session.mu.Lock()
	defer session.mu.Unlock()
	if session.closed {
		return false
	}
	if session.dataPlaneAddress != nil {
		return session.dataPlaneAddress.AddrPort() == peerKey.address
	}
	if pending, exists := g.xnPendingBindings.Load(binding); !exists || pending != session || !time.Now().Before(session.bindBy) {
		return false
	}
	if _, occupied := g.dataPlaneByPeer.LoadOrStore(peerKey, session); occupied {
		return false
	}
	session.dataPlaneAddress = peer
	g.xnPendingBindings.CompareAndDelete(binding, session)
	return true
}
