package model

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

type AttachID [16]byte

func NewAttachID() AttachID {
	var id AttachID
	_, _ = rand.Read(id[:]) // crypto/rand.Read fills the array or terminates the process.
	return id
}

func (id AttachID) MarshalText() ([]byte, error) {
	return []byte(hex.EncodeToString(id[:])), nil
}

func (id *AttachID) UnmarshalText(text []byte) error {
	if len(text) != hex.EncodedLen(len(id)) {
		return errors.New("attach ID must be 32 hexadecimal digits")
	}
	_, err := hex.Decode(id[:], text)
	return err
}

type SessionAttachment struct {
	IMSI      string   `json:"imsi"`
	SessionID uint8    `json:"sessionId"`
	AttachID  AttachID `json:"attachId"`
}

func (a SessionAttachment) Validate() error {
	digits, ok := strings.CutPrefix(a.IMSI, "imsi-")
	if !ok || len(digits) < 5 || len(digits) > 15 || strings.IndexFunc(digits, func(r rune) bool {
		return r < '0' || r > '9'
	}) >= 0 {
		return errors.New("invalid IMSI")
	}
	return validateBindingID(a.SessionID, a.AttachID)
}

func validateBindingID(sessionID uint8, attachID AttachID) error {
	if sessionID < 1 || sessionID > 15 {
		return fmt.Errorf("invalid PDU session ID %d", sessionID)
	}
	if attachID == (AttachID{}) {
		return errors.New("empty attach ID")
	}
	return nil
}

const (
	udpBindMagic   = "\x00PJB"
	udpBindVersion = 1
	udpBindRequest = 1
	udpBindAck     = 2
	udpBindIDStart = len(udpBindMagic) + 3
	udpBindHeader  = udpBindIDStart + len(AttachID{})
)

type UDPBindRequest struct {
	SessionAttachment
}

type UDPBindACK struct {
	SessionID uint8
	AttachID  AttachID
}

func IsUDPBindControl(packet []byte) bool {
	return len(packet) >= len(udpBindMagic) && string(packet[:len(udpBindMagic)]) == udpBindMagic
}

func encodeUDPBindHeader(kind, sessionID uint8, attachID AttachID) []byte {
	packet := append([]byte(udpBindMagic), udpBindVersion, kind, sessionID)
	return append(packet, attachID[:]...)
}

func decodeUDPBindHeader(packet []byte, kind uint8) (UDPBindACK, error) {
	if len(packet) < udpBindHeader || !IsUDPBindControl(packet) ||
		packet[len(udpBindMagic)] != udpBindVersion || packet[len(udpBindMagic)+1] != kind {
		return UDPBindACK{}, errors.New("invalid UDP binding header")
	}
	ack := UDPBindACK{SessionID: packet[udpBindIDStart-1]}
	copy(ack.AttachID[:], packet[udpBindIDStart:udpBindHeader])
	return ack, validateBindingID(ack.SessionID, ack.AttachID)
}

func (req UDPBindRequest) MarshalBinary() ([]byte, error) {
	if err := req.Validate(); err != nil {
		return nil, err
	}
	return append(encodeUDPBindHeader(udpBindRequest, req.SessionID, req.AttachID), req.IMSI...), nil
}

func ParseUDPBindRequest(packet []byte) (UDPBindRequest, error) {
	if len(packet) > udpBindHeader+len("imsi-")+15 {
		return UDPBindRequest{}, errors.New("invalid UDP binding request length")
	}
	id, err := decodeUDPBindHeader(packet, udpBindRequest)
	if err != nil {
		return UDPBindRequest{}, err
	}
	req := UDPBindRequest{SessionAttachment{IMSI: string(packet[udpBindHeader:]), SessionID: id.SessionID, AttachID: id.AttachID}}
	return req, req.Validate()
}

func (ack UDPBindACK) MarshalBinary() ([]byte, error) {
	if err := validateBindingID(ack.SessionID, ack.AttachID); err != nil {
		return nil, err
	}
	return encodeUDPBindHeader(udpBindAck, ack.SessionID, ack.AttachID), nil
}

func ParseUDPBindACK(packet []byte) (UDPBindACK, error) {
	if len(packet) != udpBindHeader {
		return UDPBindACK{}, errors.New("invalid UDP binding ACK length")
	}
	return decodeUDPBindHeader(packet, udpBindAck)
}
