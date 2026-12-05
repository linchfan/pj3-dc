package gnb

import (
	"context"
	"encoding/hex"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/free-ran-ue/free-ran-ue/v2/logger"
	"github.com/free-ran-ue/free-ran-ue/v2/model"
	"github.com/free5gc/ngap/ie"
	"github.com/free5gc/ngap/message"
	"github.com/stretchr/testify/require"
)

func openXnReleaseTestSession(t *testing.T, address string, req xnSetupRequest) (net.Conn, xnSetupReady) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", address, time.Second)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	require.NoError(t, conn.SetDeadline(time.Now().Add(time.Second)))
	require.NoError(t, writeXnSessionFrame(conn, xnSetupRequestType, req))
	ready, err := readXnSetupReady(conn, req)
	require.NoError(t, err)
	return conn, ready
}

func sendXnReleaseTestFrame(t *testing.T, conn net.Conn, attachment model.SessionAttachment, expected xnMessageType) {
	t.Helper()
	require.NoError(t, writeXnSessionFrame(conn, xnReleaseRequestType, attachment))
	frame, err := readXnSessionFrame(conn)
	require.NoError(t, err)
	require.Equal(t, expected, frame.kind)
	if expected == xnReleaseACKType {
		var ack model.SessionAttachment
		require.NoError(t, frame.decode(&ack))
		require.Equal(t, attachment, ack)
	}
}

func TestXnReleaseValidatesOwnerAndACKsAfterCleanup(t *testing.T) {
	g, req := newXnTestSecondary(t)
	address := runXnTestListener(t, g)
	control, ready := openXnReleaseTestSession(t, address, req)
	owner := lookupXnTestSession(g, req)
	require.NotNil(t, owner)
	peer := listenXnTestUDP(t).LocalAddr().(*net.UDPAddr)
	require.True(t, g.bindXnPeer(owner.listener, peer, model.UDPBindRequest{SessionAttachment: req.SessionAttachment}))

	for _, wrong := range []model.SessionAttachment{
		{IMSI: "imsi-001010000009999", SessionID: req.SessionID, AttachID: req.AttachID},
		{IMSI: req.IMSI, SessionID: 4, AttachID: req.AttachID},
		{IMSI: req.IMSI, SessionID: req.SessionID, AttachID: model.NewAttachID()},
	} {
		sendXnReleaseTestFrame(t, control, wrong, xnSetupErrorType)
		require.Same(t, owner, lookupXnTestSession(g, req))
	}

	sendXnReleaseTestFrame(t, control, req.SessionAttachment, xnReleaseACKType)
	require.Nil(t, lookupXnTestSession(g, req))
	_, found := g.xnPendingBindings.Load(xnPendingBinding{owner.listener, req.SessionAttachment})
	require.False(t, found)
	_, found = g.dataPlaneByPeer.Load(udpPeer{owner.listener, peer.AddrPort()})
	require.False(t, found)
	_, found = g.dataPlaneByTEID.Load(hex.EncodeToString(owner.dlTeid))
	require.False(t, found)

	next := req
	next.AttachID = model.NewAttachID()
	newConn, newReady := openXnReleaseTestSession(t, address, next)
	newOwner := lookupXnTestSession(g, next)
	require.Equal(t, ready.DLTEID, newReady.DLTEID)
	// A duplicate on the old connection and a stale ID on the new
	// connection must leave the replacement and its recycled TEID intact.
	sendXnReleaseTestFrame(t, control, req.SessionAttachment, xnReleaseACKType)
	sendXnReleaseTestFrame(t, newConn, req.SessionAttachment, xnSetupErrorType)
	require.Same(t, newOwner, lookupXnTestSession(g, next))
	require.NoError(t, control.Close())
	value, found := g.dataPlaneByTEID.Load(hex.EncodeToString(newOwner.dlTeid))
	require.True(t, found)
	require.Same(t, newOwner, value)
	require.NotEqual(t, newOwner.dlTeid, g.teidGenerator.AllocateTeid())

	// Session teardown cannot close either of the shared UDP sockets.
	_, err := g.n3Conn.Write([]byte("socket remains usable"))
	require.NoError(t, err)
	_, err = g.ranDataPlaneServer.WriteToUDP([]byte("listener remains usable"), peer)
	require.NoError(t, err)
}

func TestXnExplicitReleaseRacesEOF(t *testing.T) {
	g, req := newXnTestSecondary(t)
	address := runXnTestListener(t, g)
	for range 16 {
		req.AttachID = model.NewAttachID()
		control, _ := openXnReleaseTestSession(t, address, req)
		owner := lookupXnTestSession(g, req)
		require.NotNil(t, owner)
		var workers sync.WaitGroup
		workers.Go(func() { _ = writeXnSessionFrame(control, xnReleaseRequestType, req.SessionAttachment) })
		workers.Go(func() { _ = control.Close() })
		workers.Wait()
		require.Eventually(t, func() bool { return lookupXnTestSession(g, req) == nil }, time.Second, time.Millisecond)
		_, pending := g.xnPendingBindings.Load(xnPendingBinding{owner.listener, req.SessionAttachment})
		_, teid := g.dataPlaneByTEID.Load(hex.EncodeToString(owner.dlTeid))
		require.False(t, pending)
		require.False(t, teid)
	}
}

func TestXnReleaseTimeoutClosesControl(t *testing.T) {
	for _, readRequest := range []bool{false, true} {
		name := "blocked write"
		if readRequest {
			name = "missing ACK"
		}
		t.Run(name, func(t *testing.T) {
			left, peer := testSessionPipe(t)
			control := newXnSessionControl(left, xnSetupReady{SessionAttachment: model.SessionAttachment{IMSI: "imsi-001010000000001", SessionID: 5, AttachID: model.NewAttachID()}})
			if readRequest {
				request := make(chan error, 1)
				go func() {
					_, err := readXnSessionFrame(peer)
					request <- err
				}()
				t.Cleanup(func() { require.NoError(t, <-request) })
			}
			err := control.release(30 * time.Millisecond)
			var timeout net.Error
			require.ErrorAs(t, err, &timeout)
			require.True(t, timeout.Timeout())
			require.ErrorIs(t, control.release(time.Second), err)
			select {
			case <-control.done:
			default:
				t.Fatal("frame reader still running after release")
			}
		})
	}
}

func TestSessionReleaseDrainsInFlightSetup(t *testing.T) {
	g := Gnb{teidGenerator: NewTeidGenerator()}
	ue := NewRanUe(nil, NewRanUeNgapIdGenerator())
	session, err := ue.addSession(4, g.teidGenerator, nil, "")
	require.NoError(t, err)
	require.True(t, session.startSetup())
	finishSetup, ok := session.trackSetup()
	require.True(t, ok)
	require.True(t, session.beginSetupResponse(t.Context()))

	release := session.beginRelease()
	require.False(t, session.startSetup())
	released := make(chan struct{})
	go func() {
		release.finish(&g, ue.GetMobileIdentityIMSI())
		close(released)
	}()
	// Simulate a successful N2 write finishing while Release is in flight.
	require.False(t, session.finishSetupResponse(true, nil))
	require.NotEqual(t, session.local.dlTeid, g.teidGenerator.AllocateTeid(), "TEID retired while setup still owns it")
	finishSetup()
	<-released
	require.Equal(t, []int64{4}, ue.n3ResourcesToDeactivate())
	require.False(t, session.hasActiveDataPlane())
	require.Equal(t, session.local.dlTeid, g.teidGenerator.AllocateTeid())
}

func TestRemoteLossAndNGAPReleaseKeepLocalSession(t *testing.T) {
	for _, disconnect := range []bool{false, true} {
		name := "Core command with Xn ACK"
		if disconnect {
			name = "EOF then Core command"
		}
		t.Run(name, func(t *testing.T) {
			secondary, req := newXnTestSecondary(t)
			n1, _ := testSessionPipe(t)
			n2, core := testSessionPipe(t)
			log := logger.NewGnbLogger("error", "", true)
			config := testBuildUplinkNasTransportCases[0]
			master := Gnb{GnbLogger: &log, n2Conn: n2, sessionMode: model.DualRAN,
				teidGenerator: NewTeidGenerator(), ranUeNgapIdGenerator: NewRanUeNgapIdGenerator(),
				xnInterface: xnInterface{xnListenIp: testXnIP.String()},
				plmnId:      config.plmnId, tai: config.tai, gnbId: []byte{0, 3, 0x14}}
			ue := NewRanUe(n1, master.ranUeNgapIdGenerator)
			ue.SetAmfUeId(42)
			master.ranUeConns.Store(ue.GetRanUeId(), ue)
			t.Cleanup(func() { master.releaseRanUe(ue) })
			listener := listenXnTestUDP(t)
			local, err := ue.addSession(4, master.teidGenerator, listener, "")
			require.NoError(t, err)
			require.True(t, local.startSetup())
			require.True(t, local.markEstablished())
			imsi := ue.GetMobileIdentityIMSI()
			master.publishDataPlane(imsi, local.local)
			peer := listenXnTestUDP(t)
			require.True(t, master.bindDataPlane(imsi, peer.LocalAddr().(*net.UDPAddr), local.local))

			remote, err := ue.addSession(5, nil, nil, runXnTestListener(t, secondary))
			require.NoError(t, err)
			require.NoError(t, remote.setAttachment(t.Context(), req.AttachID))
			require.True(t, remote.startSetup())
			control, err := master.setupSecondarySession(t.Context(), remote, req)
			require.NoError(t, err)
			require.True(t, remote.beginSetupResponse(t.Context()))
			require.True(t, remote.finishSetupResponse(true, control))
			go master.watchSecondarySession(remote, control)
			if disconnect {
				require.NoError(t, control.Close())
				require.Eventually(t, func() bool {
					remote.mu.RLock()
					defer remote.mu.RUnlock()
					return remote.state == sessionRemoteLost && remote.remote == nil
				}, time.Second, time.Millisecond)
				require.Equal(t, []int64{4, 5}, ue.n3ResourcesToDeactivate())
			}
			command := &message.PDUSessionResourceReleaseCommand{
				AMFUENGAPID: &ie.AMFUENGAPID{Value: 42}, RANUENGAPID: &ie.RANUENGAPID{Value: ue.GetRanUeId()},
				PDUSessionResourceToReleaseListRelCmd: &ie.PDUSessionResourceToReleaseListRelCmd{
					List: []ie.PDUSessionResourceToReleaseItemRelCmd{{PDUSessionID: &ie.PDUSessionID{Value: 5}}},
				},
			}
			done := make(chan struct{})
			go func() {
				(&ngapDispatcher{}).pduSessionResourceReleaseProcessor(&master, ue, command)
				close(done)
			}()
			response := readSetupNGAP(t, core).(*message.PDUSessionResourceReleaseResponse)
			require.NotNil(t, response.UserLocationInformation)
			require.Len(t, response.PDUSessionResourceReleasedListRelRes.List, 1)
			require.Equal(t, int64(5), response.PDUSessionResourceReleasedListRelRes.List[0].PDUSessionID.Value)
			<-done
			if !disconnect {
				require.NoError(t, control.release(time.Second))
				require.Nil(t, lookupXnTestSession(secondary, req))
			}
			require.Equal(t, []int64{4}, ue.n3ResourcesToDeactivate())
			require.Nil(t, ue.session(5))
			replacement, err := ue.addSession(5, nil, nil, remote.secondary)
			require.NoError(t, err)
			require.NotSame(t, remote, replacement)
			require.True(t, local.hasActiveDataPlane())
			key := udpPeer{listener, peer.LocalAddr().(*net.UDPAddr).AddrPort()}
			value, found := master.dataPlaneByPeer.Load(key)
			require.True(t, found)
			require.Same(t, local.local, value)
		})
	}
}

func TestUEContextReleaseDrainsSetupAndKeepsNASDelivery(t *testing.T) {
	n1, peer := testSessionPipe(t)
	n2, core := testSessionPipe(t)
	log := logger.NewGnbLogger("error", "", true)
	config := testBuildUplinkNasTransportCases[0]
	g := Gnb{GnbLogger: &log, n2Conn: n2, plmnId: config.plmnId, tai: config.tai, gnbId: []byte{0, 3, 0x14},
		teidGenerator: NewTeidGenerator(), ranUeNgapIdGenerator: NewRanUeNgapIdGenerator()}
	ran := NewRanUe(n1, g.ranUeNgapIdGenerator)
	ran.SetAmfUeId(42)
	amfID, ranID := &ie.AMFUENGAPID{Value: 42}, &ie.RANUENGAPID{Value: ran.GetRanUeId()}
	g.ranUeConns.Store(ranID.Value, ran)
	t.Cleanup(func() { g.releaseRanUe(ran) })
	inFlight, err := ran.addSession(4, g.teidGenerator, nil, "")
	require.NoError(t, err)
	pending, err := ran.addSession(5, g.teidGenerator, nil, "")
	require.NoError(t, err)
	require.True(t, inFlight.startSetup())
	finishSetup, ok := inFlight.trackSetup()
	require.True(t, ok)
	var completeOnce sync.Once
	t.Cleanup(func() { completeOnce.Do(finishSetup) })
	require.True(t, inFlight.beginSetupResponse(t.Context()))

	// Queue the AMF-only form of Context Release immediately after
	// Deregistration Accept, as two ordered messages on the N2 connection.
	command := &message.UEContextReleaseCommand{
		UENGAPIDs: &ie.UENGAPIDs{Choice: amfID},
		Cause:     &ie.Cause{Choice: &ie.CauseNas{Value: ie.CauseNasPresentDeregister}},
	}
	dispatcher := &ngapDispatcher{}
	downlink, err := (&message.DownlinkNASTransport{
		AMFUENGAPID: amfID, RANUENGAPID: ranID, NASPDU: &ie.NASPDU{Value: []byte{0x46}},
	}).MarshalBinary()
	require.NoError(t, err)
	release, err := command.MarshalBinary()
	require.NoError(t, err)
	dispatcher.dispatch(&g, downlink)
	dispatcher.dispatch(&g, release)

	var accept [1]byte
	_, err = peer.Read(accept[:])
	require.NoError(t, err)
	require.Equal(t, byte(0x46), accept[0])
	require.Eventually(t, func() bool {
		pending.mu.RLock()
		defer pending.mu.RUnlock()
		return pending.releaseDone != nil
	}, time.Second, time.Millisecond)
	require.False(t, pending.startSetup())

	// Successful N2 Setup Response already in flight must appear in Complete.
	require.False(t, inFlight.finishSetupResponse(true, nil))
	completeOnce.Do(finishSetup)
	complete := readSetupNGAP(t, core).(*message.UEContextReleaseComplete)
	require.Len(t, complete.PDUSessionResourceListCxtRelCpl.List, 1)
	require.Equal(t, int64(4), complete.PDUSessionResourceListCxtRelCpl.List[0].PDUSessionID.Value)
	select {
	case <-ran.ueContextReleaseCompleteChan:
	case <-time.After(time.Second):
		t.Fatal("UE Context Release Complete did not notify N1")
	}
	_, err = peer.Read(accept[:])
	require.ErrorIs(t, err, io.EOF)
}

func TestConnectedNASDoesNotRetireSessions(t *testing.T) {
	n1, peer := testSessionPipe(t)
	n2, core := testSessionPipe(t)
	config := testBuildUplinkNasTransportCases[0]
	g := Gnb{n2Conn: n2, plmnId: config.plmnId, tai: config.tai, gnbId: []byte{0, 3, 0x14},
		teidGenerator: NewTeidGenerator(), ranUeNgapIdGenerator: NewRanUeNgapIdGenerator()}
	ran := NewRanUe(n1, g.ranUeNgapIdGenerator)
	ran.SetAmfUeId(42)
	local, err := ran.addSession(4, g.teidGenerator, nil, "")
	require.NoError(t, err)
	require.True(t, local.startSetup())
	require.True(t, local.markEstablished())
	result := make(chan error, 1)
	go func() { result <- g.forwardConnectedNAS(t.Context(), ran) }()
	for _, nas := range [][]byte{{0x7e, 0x02, 0x01}, {0x7e, 0x02, 0x02}} {
		_, err = peer.Write(nas)
		require.NoError(t, err)
		transport := readSetupNGAP(t, core).(*message.UplinkNASTransport)
		require.Equal(t, nas, []byte(transport.NASPDU.Value))
		require.True(t, local.hasActiveDataPlane())
		require.Equal(t, []int64{4}, ran.n3ResourcesToDeactivate())
	}
	require.NoError(t, n1.Close())
	require.ErrorIs(t, <-result, io.ErrClosedPipe)
	g.releaseRanUe(ran)
}

func TestANReleaseRequestIdentifiesOutstandingN3Resources(t *testing.T) {
	n2, core := testSessionPipe(t)
	log := logger.NewGnbLogger("error", "", true)
	g := Gnb{GnbLogger: &log, n2Conn: n2, teidGenerator: NewTeidGenerator(),
		ranUeNgapIdGenerator: NewRanUeNgapIdGenerator()}
	ran := NewRanUe(nil, g.ranUeNgapIdGenerator)
	ran.SetAmfUeId(42)
	t.Cleanup(func() { g.releaseRanUe(ran) })
	local, err := ran.addSession(4, g.teidGenerator, nil, "")
	require.NoError(t, err)
	require.True(t, local.startSetup())
	require.True(t, local.markEstablished())
	_, err = ran.addSession(5, nil, nil, "secondary:31415")
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan struct{})
	go func() {
		g.requestUeContextRelease(ctx, ran)
		close(done)
	}()
	request := readSetupNGAP(t, core).(*message.UEContextReleaseRequest)
	require.Len(t, request.PDUSessionResourceListCxtRelReq.List, 1)
	require.Equal(t, int64(4), request.PDUSessionResourceListCxtRelReq.List[0].PDUSessionID.Value)
	require.True(t, local.hasActiveDataPlane())
	cancel()
	<-done
}
