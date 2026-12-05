package model

import "fmt"

type PduSessionMode uint8

const (
	SingleRAN PduSessionMode = iota
	DualRAN
	LegacyNRDC
)

func SelectPduSessionMode(nrdc bool, secondPort int) PduSessionMode {
	if !nrdc {
		return SingleRAN
	}
	if secondPort == 0 {
		return LegacyNRDC
	}
	return DualRAN
}

// ValidateSecondDataPlanePort accepts zero for configurations with one session.
// In Dual RAN mode the second port selects the mode, while the UE dials the
// configured secondary endpoint.
func (mode PduSessionMode) ValidateSecondDataPlanePort(firstPort, secondPort int) error {
	if secondPort < 0 || secondPort > 65535 {
		return fmt.Errorf("ranDataPlanePort2 must be in 0–65535, got %d", secondPort)
	}
	if mode == SingleRAN && secondPort != 0 && secondPort == firstPort {
		return fmt.Errorf("ranDataPlanePort2 must differ from ranDataPlanePort in Single RAN mode")
	}
	return nil
}
