package ue

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"time"

	"github.com/free-ran-ue/free-ran-ue/v2/model"
)

const (
	udpBindAttempts = 3
	udpBindTimeout  = 250 * time.Millisecond
)

// bindSecondaryDataPlane returns the connected, bound socket for the session's
// user plane. The caller owns it after a successful return.
func bindSecondaryDataPlane(ctx context.Context, endpoint udpEndpoint, attachment model.SessionAttachment) (net.Conn, error) {
	req, err := (model.UDPBindRequest{SessionAttachment: attachment}).MarshalBinary()
	if err != nil {
		return nil, err
	}
	dialer := net.Dialer{Timeout: udpBindTimeout}
	if endpoint.localIP != "" {
		dialer.LocalAddr = &net.UDPAddr{IP: net.ParseIP(endpoint.localIP)}
	}
	conn, err := dialer.DialContext(ctx, "udp", net.JoinHostPort(endpoint.ip, strconv.Itoa(endpoint.port)))
	if err != nil {
		return nil, fmt.Errorf("dial Secondary UDP: %w", err)
	}
	keep := false
	defer func() {
		if !keep {
			_ = conn.Close()
		}
	}()
	stopCancel := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopCancel()
	if err := awaitUDPBindACK(conn, req, attachment); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return nil, err
	}
	if !stopCancel() {
		return nil, ctx.Err()
	}
	keep = true
	return conn, nil
}

func awaitUDPBindACK(conn net.Conn, request []byte, attachment model.SessionAttachment) error {
	var packet [256]byte
	for range udpBindAttempts {
		if err := conn.SetDeadline(time.Now().Add(udpBindTimeout)); err != nil {
			return err
		}
		if _, err := conn.Write(request); err != nil {
			return fmt.Errorf("send Secondary UDP bind: %w", err)
		}
		for {
			n, err := conn.Read(packet[:])
			if errors.Is(err, os.ErrDeadlineExceeded) {
				break
			}
			if err != nil {
				return fmt.Errorf("read waiting for Secondary UDP bind ACK: %w", err)
			}
			ack, err := model.ParseUDPBindACK(packet[:n])
			if err == nil && ack.SessionID == attachment.SessionID && ack.AttachID == attachment.AttachID {
				return nil
			}
		}
	}
	return fmt.Errorf("waiting for Secondary UDP bind ACK: %w", os.ErrDeadlineExceeded)
}
