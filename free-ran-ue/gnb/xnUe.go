package gnb

import "net"

type XnUe struct {
	ranDataPlane
	imsi string
}

func NewXnUe(imsi string, dlTeid []byte, listener *net.UDPConn) *XnUe {
	return &XnUe{
		ranDataPlane: ranDataPlane{dlTeid: dlTeid, listener: listener},
		imsi:         imsi,
	}
}

func (x *XnUe) GetIMSI() string {
	return x.imsi
}
