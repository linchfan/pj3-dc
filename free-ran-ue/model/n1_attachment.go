package model

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"time"
)

// SessionEstablishmentTimeout bounds a single UE NAS exchange on simulator N1.
const SessionEstablishmentTimeout = 12 * time.Second

const (
	n1AttachmentMagic   = "\x00PJN"
	n1AttachmentVersion = 1
	n1AttachOffset      = len(n1AttachmentMagic) + 2
	n1NASLengthOffset   = n1AttachOffset + len(AttachID{})
	n1AttachmentHeader  = n1NASLengthOffset + 2
	maxN1AttachmentNAS  = 4096
)

// FrameN1Attachment wraps the protected NAS bytes for a remote session's uplink
// establishment request. NAS encoding and integrity protection remain at the UE.
func FrameN1Attachment(sessionID uint8, attachID AttachID, nas []byte) ([]byte, error) {
	if err := validateBindingID(sessionID, attachID); err != nil {
		return nil, err
	}
	if len(nas) == 0 || len(nas) > maxN1AttachmentNAS {
		return nil, fmt.Errorf("invalid N1 attachment NAS length %d", len(nas))
	}
	frame := append([]byte(n1AttachmentMagic), n1AttachmentVersion, sessionID)
	frame = append(frame, attachID[:]...)
	frame = binary.BigEndian.AppendUint16(frame, uint16(len(nas)))
	return append(frame, nas...), nil
}

func ReadN1Attachment(r io.Reader, expectedID uint8) (AttachID, []byte, error) {
	var header [n1AttachmentHeader]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return AttachID{}, nil, fmt.Errorf("read N1 attachment header: %w", err)
	}
	if string(header[:len(n1AttachmentMagic)]) != n1AttachmentMagic || header[len(n1AttachmentMagic)] != n1AttachmentVersion {
		return AttachID{}, nil, errors.New("invalid N1 attachment marker or version")
	}
	id := header[n1AttachOffset-1]
	if id != expectedID {
		return AttachID{}, nil, fmt.Errorf("N1 attachment session ID %d, expected %d", id, expectedID)
	}
	var attachID AttachID
	copy(attachID[:], header[n1AttachOffset:n1NASLengthOffset])
	if err := validateBindingID(id, attachID); err != nil {
		return AttachID{}, nil, err
	}
	length := binary.BigEndian.Uint16(header[n1NASLengthOffset:])
	if length == 0 || length > maxN1AttachmentNAS {
		return AttachID{}, nil, fmt.Errorf("invalid N1 attachment NAS length %d", length)
	}
	nas := make([]byte, length)
	if _, err := io.ReadFull(r, nas); err != nil {
		return AttachID{}, nil, fmt.Errorf("read N1 attachment NAS: %w", err)
	}
	return attachID, nas, nil
}

// IsN1AttachmentPrefix recognizes the reserved byte outside the NAS EPD space.
// This also recognizes a partial prefix on the post-setup N1 read path.
func IsN1AttachmentPrefix(data []byte) bool {
	return len(data) != 0 && data[0] == n1AttachmentMagic[0]
}
