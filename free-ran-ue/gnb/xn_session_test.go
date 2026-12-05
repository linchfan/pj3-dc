package gnb

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/free-ran-ue/free-ran-ue/v2/logger"
	"github.com/free-ran-ue/free-ran-ue/v2/model"
	"github.com/stretchr/testify/require"
)

var testXnIP = netip.MustParseAddr("127.0.0.1")

func testXnRequest(upf netip.AddrPort) xnSetupRequest {
	return xnSetupRequest{
		SessionAttachment: model.SessionAttachment{IMSI: "imsi-208930000000001", SessionID: 5, AttachID: model.NewAttachID()},
		UPFEndpoint:       upf, ULTEID: 0x120, QFIs: []int64{1, 7},
	}
}

func TestXnSetupFrames(t *testing.T) {
	req := testXnRequest(netip.MustParseAddrPort("127.0.0.1:2152"))
	ready := xnSetupReady{req.SessionAttachment, testXnIP, 9, req.QFIs}
	var wire bytes.Buffer
	require.NoError(t, writeXnSessionFrame(&wire, xnSetupRequestType, req))
	require.NoError(t, writeXnSessionFrame(&wire, xnSetupReadyType, ready))
	server, client := net.Pipe()
	defer func() { _ = server.Close() }()
	defer func() { _ = client.Close() }()
	require.NoError(t, server.SetReadDeadline(time.Now().Add(time.Second)))
	written := make(chan error, 1)
	go func() {
		for _, b := range wire.Bytes() {
			if _, err := client.Write([]byte{b}); err != nil {
				written <- err
				return
			}
		}
		written <- client.Close()
	}()

	r := bufio.NewReader(server)
	frame, err := readXnSessionFrame(r)
	require.NoError(t, err)
	require.Equal(t, xnSetupRequestType, frame.kind)
	var decoded xnSetupRequest
	require.NoError(t, frame.decode(&decoded))
	require.Equal(t, req, decoded)
	reply, err := readXnSetupReady(r, req)
	require.NoError(t, err)
	require.Equal(t, ready, reply)
	require.NoError(t, <-written)
	_, err = readXnSessionFrame(r)
	require.ErrorIs(t, err, io.EOF)
}

func TestXnSetupMalformedAndTimeout(t *testing.T) {
	header := func(version, kind byte, length uint32) []byte {
		return binary.BigEndian.AppendUint32([]byte{0, 0, version, kind}, length)
	}
	for _, tc := range []struct {
		name   string
		packet []byte
		want   string
	}{
		{"version", header(2, 1, 1), "marker, version or type"},
		{"type", header(1, 9, 1), "marker, version or type"},
		{"zero", header(1, 1, 0), "body length"},
		{"oversize", header(1, 1, xnSessionMaxBody+1), "body length"},
		{"truncated", append(header(1, 1, 4), 'x'), "unexpected EOF"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := readXnSessionFrame(bytes.NewReader(tc.packet))
			require.ErrorContains(t, err, tc.want)
		})
	}
	var req xnSetupRequest
	for _, body := range []string{`{"imsi":}`, `{"unknown":1}`, `{"attachId":"01"}`, `{} {}`} {
		require.Error(t, (xnSessionFrame{body: []byte(body)}).decode(&req))
	}
	server, client := net.Pipe()
	defer func() { _ = server.Close() }()
	defer func() { _ = client.Close() }()
	require.NoError(t, server.SetReadDeadline(time.Now().Add(20*time.Millisecond)))
	_, err := readXnSessionFrame(server)
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)
}

func TestXnSetupRejectsMismatchedReady(t *testing.T) {
	req := testXnRequest(netip.MustParseAddrPort("127.0.0.1:2152"))
	for _, mismatched := range []model.SessionAttachment{
		{IMSI: "imsi-208930000000002", SessionID: req.SessionID, AttachID: req.AttachID},
		{IMSI: req.IMSI, SessionID: 4, AttachID: req.AttachID},
		{IMSI: req.IMSI, SessionID: req.SessionID, AttachID: model.NewAttachID()},
	} {
		var wire bytes.Buffer
		require.NoError(t, writeXnSessionFrame(&wire, xnSetupReadyType, xnSetupReady{mismatched, testXnIP, 9, req.QFIs}))
		_, err := readXnSetupReady(&wire, req)
		require.ErrorContains(t, err, "identity mismatch")
	}
}

func listenXnTestUDP(t *testing.T) *net.UDPConn {
	t.Helper()
	conn, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(testXnIP, 0)))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func newXnTestSecondary(t *testing.T) (*Gnb, xnSetupRequest) {
	t.Helper()
	log := logger.NewGnbLogger("error", "", true)
	upf := listenXnTestUDP(t)
	n3, err := net.DialUDP("udp4", nil, upf.LocalAddr().(*net.UDPAddr))
	require.NoError(t, err)
	t.Cleanup(func() { _ = n3.Close() })
	return &Gnb{
		GnbLogger: &log, teidGenerator: NewTeidGenerator(), n3Conn: n3,
		xnInterface: xnInterface{xnDialIp: testXnIP.String()}, ranDataPlaneServer: listenXnTestUDP(t),
		gtpChannel: make(chan []byte, 8),
	}, testXnRequest(upf.LocalAddr().(*net.UDPAddr).AddrPort())
}

func lookupXnTestSession(g *Gnb, req xnSetupRequest) *xnPduSession {
	g.xnSessionMu.Lock()
	defer g.xnSessionMu.Unlock()
	return g.xnSessions[xnSessionKey{testXnIP, req.IMSI, req.SessionID}]
}

func runXnTestListener(t *testing.T, g *Gnb) string {
	t.Helper()
	listener, err := net.Listen("tcp4", net.JoinHostPort(testXnIP.String(), "0"))
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	var group sync.WaitGroup
	group.Go(func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			group.Go(func() { xnInterfaceProcessor(ctx, conn, g) })
		}
	})
	t.Cleanup(func() {
		cancel()
		_ = listener.Close()
		group.Wait()
	})
	return listener.Addr().String()
}

func TestXnSetupLoopbackOwnershipAndRetry(t *testing.T) {
	secondary, req := newXnTestSecondary(t)
	address := runXnTestListener(t, secondary)
	master := Gnb{teidGenerator: NewTeidGenerator(), xnInterface: xnInterface{xnListenIp: testXnIP.String()}}
	ue := NewRanUe(nil, NewRanUeNgapIdGenerator())
	remote, err := ue.addSession(req.SessionID, master.teidGenerator, nil, address)
	require.NoError(t, err)
	handle, err := net.DialTimeout("tcp", address, time.Second)
	require.NoError(t, err)
	t.Cleanup(func() { _ = handle.Close() })
	require.NoError(t, handle.SetDeadline(time.Now().Add(time.Second)))
	require.NoError(t, writeXnSessionFrame(handle, xnSetupRequestType, req))
	firstReady, err := readXnSetupReady(handle, req)
	require.NoError(t, err)
	require.Equal(t, []byte{0, 0, 0, 1}, master.teidGenerator.AllocateTeid())
	require.Nil(t, remote.local)

	first := lookupXnTestSession(secondary, req)
	require.NotNil(t, first)
	require.Equal(t, testXnIP, firstReady.SecondaryN3IP)
	require.Equal(t, uint32(1), firstReady.DLTEID)
	require.Equal(t, req.ULTEID, binary.BigEndian.Uint32(first.ulTeid))
	binding := xnPendingBinding{first.listener, req.SessionAttachment}
	pending, found := secondary.xnPendingBindings.Load(binding)
	require.True(t, found)
	require.Same(t, first, pending)
	downlink, found := secondary.dataPlaneByTEID.Load(hex.EncodeToString(first.dlTeid))
	require.True(t, found)
	require.Same(t, first, downlink)

	require.NoError(t, handle.SetDeadline(time.Now().Add(time.Second)))
	// Two frames in one write exercise both idempotency and frame boundaries.
	var requests bytes.Buffer
	require.NoError(t, writeXnSessionFrame(&requests, xnSetupRequestType, req))
	require.NoError(t, writeXnSessionFrame(&requests, xnSetupRequestType, req))
	_, err = handle.Write(requests.Bytes())
	require.NoError(t, err)
	for range 2 {
		ready, err := readXnSetupReady(handle, req)
		require.NoError(t, err)
		require.Equal(t, firstReady, ready)
	}
	_, err = master.setupSecondarySession(t.Context(), remote, req)
	require.ErrorContains(t, err, "already owned")
	next := req
	next.AttachID = model.NewAttachID()
	_, err = master.setupSecondarySession(t.Context(), remote, next)
	require.ErrorContains(t, err, "already owned")

	require.NoError(t, handle.Close())
	require.Eventually(t, func() bool { return lookupXnTestSession(secondary, req) == nil }, time.Second, time.Millisecond)
	nextHandle, err := master.setupSecondarySession(t.Context(), remote, next)
	require.NoError(t, err)
	t.Cleanup(func() { _ = nextHandle.Close() })
	require.Equal(t, firstReady.DLTEID, nextHandle.Ready.DLTEID)
	second := lookupXnTestSession(secondary, next)
	require.NotNil(t, second)
	secondary.releaseXnSession(first)
	require.Same(t, second, lookupXnTestSession(secondary, next))
	require.False(t, secondary.bindXnPeer(second.listener, net.UDPAddrFromAddrPort(netip.AddrPortFrom(testXnIP, 50001)),
		model.UDPBindRequest{SessionAttachment: req.SessionAttachment}))
	downlink, found = secondary.dataPlaneByTEID.Load(hex.EncodeToString(second.dlTeid))
	require.True(t, found)
	require.Same(t, second, downlink)
}

func TestXnSetupFailureCleanup(t *testing.T) {
	t.Run("UPF mismatch", func(t *testing.T) {
		secondary, req := newXnTestSecondary(t)
		req.UPFEndpoint = netip.MustParseAddrPort("192.0.2.5:2152")
		_, _, err := secondary.prepareXnSession(t.Context(), testXnIP, req, time.Second)
		require.ErrorContains(t, err, "UPF endpoint differs")
		require.Equal(t, []byte{0, 0, 0, 1}, secondary.teidGenerator.AllocateTeid())
	})
	t.Run("publication conflict", func(t *testing.T) {
		secondary, req := newXnTestSecondary(t)
		key := xnPendingBinding{secondary.ranDataPlaneServer, req.SessionAttachment}
		existing := &xnPduSession{}
		secondary.xnPendingBindings.Store(key, existing)
		_, _, err := secondary.prepareXnSession(t.Context(), testXnIP, req, time.Second)
		require.ErrorContains(t, err, "pending binding already exists")
		_, found := secondary.dataPlaneByTEID.Load("00000001")
		require.False(t, found)
		pending, found := secondary.xnPendingBindings.Load(key)
		require.True(t, found)
		require.Same(t, existing, pending)
		require.Equal(t, []byte{0, 0, 0, 1}, secondary.teidGenerator.AllocateTeid())
	})
	for _, tc := range []struct {
		name  string
		ready bool
	}{
		{"write Ready fails", false},
		{"UDP bind deadline expires", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			secondary, req := newXnTestSecondary(t)
			server, client := net.Pipe()
			defer func() { _ = server.Close() }()
			defer func() { _ = client.Close() }()
			require.NoError(t, client.SetDeadline(time.Now().Add(2*time.Second)))
			done := make(chan error, 1)
			go func() {
				done <- secondary.serveXnSession(t.Context(), server, bufio.NewReader(server), testXnIP, 100*time.Millisecond)
			}()
			require.NoError(t, writeXnSessionFrame(client, xnSetupRequestType, req))
			if tc.ready {
				_, err := readXnSetupReady(client, req)
				require.NoError(t, err)
			} else {
				require.NoError(t, client.Close())
			}
			select {
			case err := <-done:
				require.Error(t, err)
			case <-time.After(time.Second):
				t.Fatal("Xn session did not close")
			}
			require.Nil(t, lookupXnTestSession(secondary, req))
			_, found := secondary.xnPendingBindings.Load(xnPendingBinding{secondary.ranDataPlaneServer, req.SessionAttachment})
			require.False(t, found)
			_, found = secondary.dataPlaneByTEID.Load("00000001")
			require.False(t, found)
			require.Equal(t, []byte{0, 0, 0, 1}, secondary.teidGenerator.AllocateTeid())
		})
	}
}

func TestXnSetupCanceledDuringFrame(t *testing.T) {
	secondary, req := newXnTestSecondary(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	listener, err := net.Listen("tcp4", net.JoinHostPort(testXnIP.String(), "0"))
	require.NoError(t, err)
	defer func() { _ = listener.Close() }()
	client, err := net.DialTimeout("tcp4", listener.Addr().String(), time.Second)
	require.NoError(t, err)
	defer func() { _ = client.Close() }()
	server, err := listener.Accept()
	require.NoError(t, err)
	require.NoError(t, client.SetDeadline(time.Now().Add(time.Second)))
	done := make(chan struct{})
	go func() {
		defer close(done)
		xnInterfaceProcessor(ctx, server, secondary)
	}()
	_, err = client.Write([]byte{0, 0, 1, 1, 0})
	require.NoError(t, err)
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Xn reader did not stop after cancellation")
	}
	require.Nil(t, lookupXnTestSession(secondary, req))
	require.Equal(t, []byte{0, 0, 0, 1}, secondary.teidGenerator.AllocateTeid())
}
