package gnb

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"time"

	"github.com/free-ran-ue/free-ran-ue/v2/model"
)

const (
	xnSessionMarker  = "\x00\x00" // A zero IMSI length is reserved for framed messages.
	xnSessionVersion = 1
	xnSessionMaxBody = 4096
	xnSessionTimeout = 5 * time.Second
	xnReleaseTimeout = 2 * time.Second
	xnBindingTimeout = 20 * time.Second
)

type xnMessageType uint8

const (
	xnSetupRequestType xnMessageType = iota + 1
	xnSetupReadyType
	xnSetupErrorType
	xnReleaseRequestType
	xnReleaseACKType
)

type xnSetupRequest struct {
	model.SessionAttachment
	UPFEndpoint netip.AddrPort `json:"upfEndpoint"`
	ULTEID      uint32         `json:"ulTeid"`
	QFIs        []int64        `json:"qfis"`
}

func (req xnSetupRequest) validate() error {
	if err := req.Validate(); err != nil {
		return err
	}
	if !req.UPFEndpoint.IsValid() || req.UPFEndpoint.Addr().IsUnspecified() || req.UPFEndpoint.Addr().IsMulticast() || req.UPFEndpoint.Port() == 0 || req.ULTEID == 0 {
		return errors.New("invalid UPF endpoint or UL TEID")
	}
	if len(req.QFIs) == 0 || len(req.QFIs) > 63 {
		return errors.New("invalid QFI count")
	}
	var seen [64]bool
	for _, qfi := range req.QFIs {
		if qfi < 1 || qfi > 63 || seen[qfi] {
			return fmt.Errorf("invalid or duplicate QFI %d", qfi)
		}
		seen[qfi] = true
	}
	return nil
}

type xnSetupReady struct {
	model.SessionAttachment
	SecondaryN3IP netip.Addr `json:"secondaryN3Ip"`
	DLTEID        uint32     `json:"dlTeid"`
	QFIs          []int64    `json:"qfis"`
}

type xnSetupError struct {
	Message string `json:"error"`
}

type xnSessionFrame struct {
	kind xnMessageType
	body []byte
}

func writeXnSessionFrame(w io.Writer, kind xnMessageType, msg any) error {
	body, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	if len(body) > xnSessionMaxBody {
		return errors.New("body exceeds maximum Xn frame length")
	}
	packet := append([]byte(xnSessionMarker), xnSessionVersion, byte(kind))
	packet = binary.BigEndian.AppendUint32(packet, uint32(len(body)))
	packet = append(packet, body...)
	n, err := w.Write(packet)
	if err == nil && n != len(packet) {
		return io.ErrShortWrite
	}
	return err
}

func readXnSessionFrame(r io.Reader) (xnSessionFrame, error) {
	var header [8]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return xnSessionFrame{}, err
	}
	kind := xnMessageType(header[3])
	if string(header[:2]) != xnSessionMarker || header[2] != xnSessionVersion ||
		kind < xnSetupRequestType || kind > xnReleaseACKType {
		return xnSessionFrame{}, errors.New("invalid Xn frame marker, version or type")
	}
	length := binary.BigEndian.Uint32(header[4:])
	if length == 0 || length > xnSessionMaxBody {
		return xnSessionFrame{}, fmt.Errorf("invalid Xn frame body length %d", length)
	}
	body := make([]byte, length)
	if _, err := io.ReadFull(r, body); err != nil {
		return xnSessionFrame{}, err
	}
	return xnSessionFrame{kind: kind, body: body}, nil
}

func (frame xnSessionFrame) decode(msg any) error {
	dec := json.NewDecoder(bytes.NewReader(frame.body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(msg); err != nil {
		return err
	}
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		return errors.New("unexpected data after Xn message")
	}
	return nil
}
