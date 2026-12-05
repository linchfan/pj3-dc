package gnb

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/free-ran-ue/free-ran-ue/v2/constant"
	"github.com/free-ran-ue/free-ran-ue/v2/model"
	"github.com/free5gc/nas/ie"
)

type RanUeNgapIdGenerator struct {
	usedRanUeIds sync.Map
	mtx          sync.Mutex
}

func NewRanUeNgapIdGenerator() *RanUeNgapIdGenerator {
	return &RanUeNgapIdGenerator{
		usedRanUeIds: sync.Map{},
		mtx:          sync.Mutex{},
	}
}

func (g *RanUeNgapIdGenerator) AllocateRanUeId() int64 {
	g.mtx.Lock()
	defer g.mtx.Unlock()

	for i := 1; i <= 65535; i++ {
		if _, exists := g.usedRanUeIds.Load(int64(i)); !exists {
			g.usedRanUeIds.Store(int64(i), true)
			return int64(i)
		}
	}

	return -1
}

func (g *RanUeNgapIdGenerator) ReleaseRanUeId(ranUeId int64) {
	g.mtx.Lock()
	defer g.mtx.Unlock()

	g.usedRanUeIds.Delete(ranUeId)
}

// ranDataPlane is a local N3 tunnel leg, owned by either a RAN session or XnUe.
type ranDataPlane struct {
	mu               sync.RWMutex
	ulTeid           []byte
	dlTeid           []byte       // Immutable after allocation.
	listener         *net.UDPConn // Immutable after allocation.
	dataPlaneAddress *net.UDPAddr
	closed           bool
}

type dataPlaneContext interface {
	dataPlane() *ranDataPlane
}

func (p *ranDataPlane) dataPlane() *ranDataPlane { return p }

func (p *ranDataPlane) GetDlTeid() []byte { return slices.Clone(p.dlTeid) }

func (p *ranDataPlane) SetUlTeid(teid []byte) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.closed {
		p.ulTeid = slices.Clone(teid)
	}
}

type pduSessionState uint8

const (
	sessionPending pduSessionState = iota
	sessionSettingUp
	sessionResponding
	sessionEstablished
	sessionRemoteLost
	sessionFailed
	sessionReleased
)

type ranPduSession struct {
	id uint8
	// Ownership is immutable. Only local sessions own an N3 plane.
	local     *ranDataPlane
	secondary string

	// The state lock is independent of the data plane lock. No I/O is done
	// while holding it. Only the dispatcher that wins startSetup sends a result.
	mu            sync.RWMutex
	state         pduSessionState
	setupResult   chan error
	setupWorkDone chan struct{}
	attachID      model.AttachID
	setupCtx      context.Context
	cancelSetup   context.CancelFunc
	remote        *xnSessionControl
	releaseDone   chan struct{}
	n3Advertised  bool // The advertised N3 resource still needs Core-side deactivation.
}

func (s *ranPduSession) setAttachment(ctx context.Context, attachID model.AttachID) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.secondary == "" || s.local != nil || s.state != sessionPending || s.releaseDone != nil || s.setupCtx != nil {
		return errors.New("unexpected or duplicate remote session attachment")
	}
	s.setupCtx, s.cancelSetup = context.WithCancel(ctx)
	s.attachID = attachID
	return nil
}

func (s *ranPduSession) startSetup() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state != sessionPending || s.releaseDone != nil || (s.secondary != "" && s.setupCtx == nil) {
		return false
	}
	s.state = sessionSettingUp
	return true
}

func (s *ranPduSession) trackSetup() (func(), bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state != sessionSettingUp || s.releaseDone != nil || s.setupWorkDone != nil {
		return nil, false
	}
	done := make(chan struct{})
	s.setupWorkDone = done
	return func() { close(done) }, true
}

func (s *ranPduSession) beginSetupResponse(ctx context.Context) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state != sessionSettingUp || s.releaseDone != nil || ctx.Err() != nil {
		return false
	}
	s.state = sessionResponding
	return true
}

// A successful NGAP write counts as Core-facing establishment even when
// release has been requested or the remote data plane has become unavailable.
func (s *ranPduSession) finishSetupResponse(written bool, control *xnSessionControl) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !written {
		s.state = sessionFailed
		return false
	}
	s.n3Advertised = true
	s.state = sessionEstablished
	s.remote = control
	return s.releaseDone == nil
}

// Used by local setup fixtures to publish an established session.
func (s *ranPduSession) markEstablished() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state != sessionSettingUp || s.releaseDone != nil {
		return false
	}
	s.n3Advertised = true
	s.state = sessionEstablished
	return true
}

func (s *ranPduSession) hasActiveDataPlane() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.state == sessionEstablished && s.releaseDone == nil
}

func (s *ranPduSession) needsN3Deactivation() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.n3Advertised
}

type RanUe struct {
	mu                 sync.RWMutex
	amfUeNgapId        int64
	ranUeNgapId        int64
	mobileIdentity5GS  *ie.MobileId5GS
	n1Conn             net.Conn
	sessions           map[uint8]*ranPduSession
	releasing          bool
	releaseCommand     bool
	ngapControlTail    chan struct{} // Orders NAS and Release on this UE-associated NG connection.
	releaseProcedureMu sync.Mutex    // Serializes NGAP release procedures and final UE retirement.
	n1WriteMu          sync.Mutex    // Serializes N1 writes and their deadline. Independent of context locks.

	ueContextReleaseCompleteChan           chan struct{}
	pduSessionModifyIndicationCompleteChan chan struct{}
	done                                   chan struct{}
	nrdcIndicator                          bool
}

func NewRanUe(n1Conn net.Conn, ranUeNgapIdGenerator *RanUeNgapIdGenerator) *RanUe {
	ranUeId := ranUeNgapIdGenerator.AllocateRanUeId()
	if ranUeId == -1 {
		panic("Failed to allocate ranUeId")
	}

	return &RanUe{
		amfUeNgapId:                            -1,
		ranUeNgapId:                            ranUeId,
		mobileIdentity5GS:                      &ie.MobileId5GS{},
		n1Conn:                                 n1Conn,
		sessions:                               make(map[uint8]*ranPduSession),
		ueContextReleaseCompleteChan:           make(chan struct{}),
		pduSessionModifyIndicationCompleteChan: make(chan struct{}),
		done:                                   make(chan struct{}),
	}
}

func (r *RanUe) addSession(id uint8, generator *TeidGenerator, listener *net.UDPConn, secondary string) (*ranPduSession, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.sessions == nil || r.releasing {
		return nil, fmt.Errorf("RAN UE %d has been released", r.ranUeNgapId)
	}
	if r.sessions[id] != nil {
		return nil, fmt.Errorf("PDU session %d already exists", id)
	}
	session := &ranPduSession{
		id:          id,
		secondary:   secondary,
		setupResult: make(chan error, 1),
	}
	if secondary == "" {
		dlTeid := generator.AllocateTeid()
		if len(dlTeid) == 0 {
			return nil, fmt.Errorf("no DL TEID available for PDU session %d", id)
		}
		session.local = &ranDataPlane{dlTeid: dlTeid, listener: listener}
	}
	r.sessions[id] = session
	return session, nil
}

func (r *RanUe) session(id uint8) *ranPduSession {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.sessions[id]
}

// Include the N3 resources advertised to the AMF and still associated with
// this NG connection. Losing the local Xn leg does not deactivate the UPF's
// N3 tunnel. A completed individual NGAP resource release removes its slot.
func (r *RanUe) n3ResourcesToDeactivate() []int64 {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var ids []int64
	for id, session := range r.sessions {
		if session.needsN3Deactivation() {
			ids = append(ids, int64(id))
		}
	}
	slices.Sort(ids)
	return ids
}

func (r *RanUe) GetAmfUeId() int64 {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.amfUeNgapId
}

func (r *RanUe) GetRanUeId() int64 {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.ranUeNgapId
}

func (r *RanUe) GetMobileIdentityIMSI() string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	suci := r.mobileIdentity5GS.IdStr()
	parts := strings.Split(suci, "-")
	if len(parts) < 8 {
		return constant.UE_IMSI_PREFIX
	}
	// suci-0-mcc-mnc-routingInd-protectionScheme-homeNetworkPKI-schemeOutput
	return fmt.Sprintf("%s%s%s%s", constant.UE_IMSI_PREFIX, parts[2], parts[3], parts[7])
}

// Called by the N2 reader in receive order. A slow UE's NAS write or Xn
// cleanup must not block dispatch for other UEs.
func (r *RanUe) queueNGAPControl(run func()) {
	r.mu.Lock()
	prev := r.ngapControlTail
	done := make(chan struct{})
	r.ngapControlTail = done
	r.mu.Unlock()
	go func() {
		if prev != nil {
			<-prev
		}
		run()
		close(done)
		r.mu.Lock()
		if r.ngapControlTail == done {
			r.ngapControlTail = nil
		}
		r.mu.Unlock()
	}()
}

func (r *RanUe) writeN1(pdu []byte) error {
	r.n1WriteMu.Lock()
	defer r.n1WriteMu.Unlock()
	return r.writeN1Locked(pdu, time.Now().Add(xnSessionTimeout))
}

func (r *RanUe) writeSessionAccept(s *ranPduSession, ctx context.Context, pdu []byte) error {
	r.n1WriteMu.Lock()
	defer r.n1WriteMu.Unlock()
	if !s.hasActiveDataPlane() {
		return errors.New("PDU session no longer active for NAS Accept")
	}

	deadline := time.Now().Add(xnSessionTimeout)
	if err := ctx.Err(); err != nil {
		return err
	}
	if setupDeadline, ok := ctx.Deadline(); ok && setupDeadline.Before(deadline) {
		deadline = setupDeadline
	}
	return r.writeN1Locked(pdu, deadline)
}

func (r *RanUe) writeN1Locked(pdu []byte, deadline time.Time) error {
	if err := r.n1Conn.SetWriteDeadline(deadline); err != nil {
		return err
	}
	n, err := r.n1Conn.Write(pdu)
	if err == nil && n != len(pdu) {
		return io.ErrShortWrite
	}
	return err
}

func (r *RanUe) GetN1Conn() net.Conn { return r.n1Conn }

func (r *RanUe) SetAmfUeId(amfUeId int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.amfUeNgapId = amfUeId
}

func (r *RanUe) SetRanUeId(ranUeId int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ranUeNgapId = ranUeId
}

func (r *RanUe) SetMobileIdentity5GS(identity *ie.MobileId5GS) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.mobileIdentity5GS = identity
}

func (r *RanUe) IsNrdcActivated() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.nrdcIndicator
}

func (r *RanUe) ActivateNrdc() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.nrdcIndicator = true
}

func (r *RanUe) DeactivateNrdc() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.nrdcIndicator = false
}
