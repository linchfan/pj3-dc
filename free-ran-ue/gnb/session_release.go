package gnb

import (
	"context"

	"github.com/free5gc/ngap/aper"
	"github.com/free5gc/ngap/ie"
	"github.com/free5gc/ngap/message"
)

type ranSessionRelease struct {
	session *ranPduSession
	owner   bool
}

func (s *ranPduSession) beginRelease() ranSessionRelease {
	s.mu.Lock()
	release := ranSessionRelease{session: s, owner: s.releaseDone == nil}
	if release.owner {
		s.releaseDone = make(chan struct{})
	}
	cancel := s.cancelSetup
	s.mu.Unlock()
	if release.owner && cancel != nil {
		cancel()
	}
	return release
}

// The caller holds the UE lock. Gate every session before draining setup.
func (r *RanUe) beginContextRelease() []ranSessionRelease {
	r.releasing = true
	releases := make([]ranSessionRelease, 0, len(r.sessions))
	for _, session := range r.sessions {
		releases = append(releases, session.beginRelease())
	}
	return releases
}

func (g *Gnb) finishRanReleases(ranUe *RanUe, releases []ranSessionRelease) {
	imsi := ranUe.GetMobileIdentityIMSI()
	for _, release := range releases {
		release.finish(g, imsi)
	}
}

func (g *Gnb) releaseRanSession(ranUe *RanUe, session *ranPduSession) {
	session.beginRelease().finish(g, ranUe.GetMobileIdentityIMSI())
}

func (r ranSessionRelease) finish(g *Gnb, imsi string) {
	s := r.session
	s.mu.RLock()
	done, setupDone := s.releaseDone, s.setupWorkDone
	s.mu.RUnlock()
	if !r.owner {
		<-done
		return
	}

	// An already-started NGAP write can change the Core-facing state.
	// Drain the bounded setup and its rollback before releasing the owner.
	if setupDone != nil {
		<-setupDone
	}
	s.mu.Lock()
	control := s.remote
	s.remote = nil
	s.state = sessionReleased
	s.mu.Unlock()
	if control != nil {
		if err := control.release(xnReleaseTimeout); err != nil {
			g.XnLog.Warnf("Xn Release for PDU session %d ended without ACK: %v", s.id, err)
		} else {
			g.XnLog.Debugf("Received Xn Release ACK for PDU session %d", s.id)
		}
	}
	if s.local != nil {
		g.releaseDataPlane(imsi, s.local)
	}
	close(done)
}

func (g *Gnb) releaseRanUe(ranUe *RanUe) {
	ranUe.releaseProcedureMu.Lock()
	defer ranUe.releaseProcedureMu.Unlock()
	ranUe.mu.Lock()
	if ranUe.sessions == nil {
		ranUe.mu.Unlock()
		return
	}
	releases := ranUe.beginContextRelease()
	ranUe.mu.Unlock()
	g.finishRanReleases(ranUe, releases)

	ranUe.mu.Lock()
	ranUe.sessions = nil
	close(ranUe.done)
	id := ranUe.ranUeNgapId
	ranUe.mu.Unlock()
	g.ranUeConns.CompareAndDelete(id, ranUe)
	g.ranUeNgapIdGenerator.ReleaseRanUeId(id)
}

func (g *Gnb) watchSecondarySession(session *ranPduSession, control *xnSessionControl) {
	<-control.done
	session.mu.Lock()
	lost := session.remote == control && session.releaseDone == nil
	if lost {
		session.remote = nil
		session.state = sessionRemoteLost
	}
	session.mu.Unlock()
	if lost {
		g.XnLog.Warnf("Secondary Xn disconnected for PDU session %d: %v", session.id, control.readErr)
	}
}

func (r *RanUe) releasingContext() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.releaseCommand
}

func (g *Gnb) awaitUeContextRelease(ctx context.Context, ranUe *RanUe) {
	select {
	case <-ranUe.ueContextReleaseCompleteChan:
	case <-ctx.Done():
	}
}

func (d *ngapDispatcher) pduSessionResourceReleaseProcessor(g *Gnb, ranUe *RanUe, msg *message.PDUSessionResourceReleaseCommand) {
	if msg.AMFUENGAPID == nil || msg.PDUSessionResourceToReleaseListRelCmd == nil {
		g.NgapLog.Warnln("PDU Session Resource Release Command missing mandatory IE")
		return
	}
	if ranUe.GetAmfUeId() != msg.AMFUENGAPID.Value {
		return
	}

	encoded, err := ie.MarshalBinary(&ie.PDUSessionResourceReleaseResponseTransfer{})
	if err != nil {
		g.NgapLog.Warnf("Encode PDU session release transfer: %v", err)
		return
	}
	transfer := aper.OctetString(encoded)

	ranUe.releaseProcedureMu.Lock()
	defer ranUe.releaseProcedureMu.Unlock()
	ranUe.mu.RLock()
	if ranUe.releasing {
		ranUe.mu.RUnlock()
		return
	}
	var releases []ranSessionRelease
	list := &ie.PDUSessionResourceReleasedListRelRes{}
	var seen [256]bool
	for _, item := range msg.PDUSessionResourceToReleaseListRelCmd.List {
		if item.PDUSessionID == nil || item.PDUSessionID.Value < 1 || item.PDUSessionID.Value > 255 {
			continue
		}
		id := uint8(item.PDUSessionID.Value)
		if seen[id] {
			continue
		}
		seen[id] = true
		if session := ranUe.sessions[id]; session != nil {
			releases = append(releases, session.beginRelease())
		}
		list.List = append(list.List, ie.PDUSessionResourceReleasedItemRelRes{
			PDUSessionID: item.PDUSessionID, PDUSessionResourceReleaseResponseTransfer: &transfer,
		})
	}
	ranUe.mu.RUnlock()
	if len(list.List) == 0 {
		return
	}

	g.finishRanReleases(ranUe, releases)
	if msg.NASPDU != nil {
		if err := ranUe.writeN1(msg.NASPDU.Value); err != nil {
			g.NgapLog.Warnf("Forward PDU session release NAS: %v", err)
		}
	}
	reply := message.PDUSessionResourceReleaseResponse{
		AMFUENGAPID:                          msg.AMFUENGAPID,
		RANUENGAPID:                          msg.RANUENGAPID,
		PDUSessionResourceReleasedListRelRes: list,
		UserLocationInformation:              buildUserLocationInformationNR(g.plmnId, g.tai, g.gnbId),
	}
	raw, err := reply.MarshalBinary()
	if err == nil {
		err = g.writeNGAP(raw)
	}
	if err != nil {
		g.NgapLog.Warnf("Send PDU Session Resource Release Response: %v", err)
		return
	}
	ranUe.mu.Lock()
	defer ranUe.mu.Unlock()
	for _, release := range releases {
		session := release.session
		if ranUe.sessions[session.id] == session {
			delete(ranUe.sessions, session.id)
		}
	}
}
