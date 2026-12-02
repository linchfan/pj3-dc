package gnb

import (
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"

	"github.com/free-ran-ue/free-ran-ue/v2/constant"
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

type ranPduSession struct {
	ranDataPlane
	id           uint8
	setupStarted bool
	established  bool
	setupResult  chan error
}

func (s *ranPduSession) startSetup() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.setupStarted {
		return false
	}
	s.setupStarted = true
	return true
}

func (s *ranPduSession) isEstablished() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.established && !s.closed
}

type RanUe struct {
	mu                sync.RWMutex
	amfUeNgapId       int64
	ranUeNgapId       int64
	mobileIdentity5GS *ie.MobileId5GS
	n1Conn            net.Conn
	sessions          map[uint8]*ranPduSession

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
		ueContextReleaseCompleteChan:           make(chan struct{}, 1),
		pduSessionModifyIndicationCompleteChan: make(chan struct{}),
		done:                                   make(chan struct{}),
	}
}

func (r *RanUe) addSession(id uint8, generator *TeidGenerator, listener *net.UDPConn) (*ranPduSession, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.sessions == nil {
		return nil, fmt.Errorf("RAN UE %d has been released", r.ranUeNgapId)
	}
	if r.sessions[id] != nil {
		return nil, fmt.Errorf("PDU session %d already exists", id)
	}
	dlTeid := generator.AllocateTeid()
	if len(dlTeid) == 0 {
		return nil, fmt.Errorf("no DL TEID available for PDU session %d", id)
	}
	session := &ranPduSession{
		ranDataPlane: ranDataPlane{dlTeid: dlTeid, listener: listener},
		id:           id,
		setupResult:  make(chan error, 1),
	}
	r.sessions[id] = session
	return session, nil
}

func (r *RanUe) session(id uint8) *ranPduSession {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.sessions[id]
}

func (r *RanUe) establishedSessionIDs() []int64 {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var ids []int64
	for id, session := range r.sessions {
		if session.isEstablished() {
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
