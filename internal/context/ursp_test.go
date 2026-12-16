package context

import (
	"testing"

	"github.com/free5gc/nas/ie"
	"github.com/stretchr/testify/require"
)

// TestBuildStaticSliceSteeringURSPCommand checks the encoder byte-for-byte against hand-computed
// TS 24.501 Annex D.5.1/D.6.2 and TS 24.526 clause 5.2 encoding for:
//
//	pti=1, upsc=1, PLMN 001/01, S-NSSAI{SST:1, SD:"000001"}, DNN "internet".
func TestBuildStaticSliceSteeringURSPCommand(t *testing.T) {
	snssai := ie.SNSSAI{SST: 1, SD: "000001"}
	got, err := BuildStaticSliceSteeringURSPCommand(1, 1, "001", "01", snssai, "internet")
	require.NoError(t, err)

	want := []byte{
		0x01, 0x01, // PTI, MANAGE UE POLICY COMMAND message identity
		0x00, 0x2B, // length of UE policy section management list contents (43)
		0x00, 0x29, // length of UE policy section management sublist (41)
		0x00, 0xF1, 0x10, // PLMN 001/01 (MCC digit2|digit1, MNC digit3|MCC digit3, MNC digit2|digit1)
		0x00, 0x24, // instruction contents length (36)
		0x00, 0x01, // UPSC = 1
		0x00, 0x20, // UE policy part contents length (32)
		0x01,       // UE policy part type = URSP
		0x00, 0x1D, // length of URSP rule (29)
		0x00,       // precedence value of URSP rule
		0x00, 0x01, // length of traffic descriptor (1)
		0x01,       // traffic descriptor component type = match-all
		0x00, 0x17, // length of route selection descriptor list (23)
		0x00, 0x15, // length of route selection descriptor (21)
		0x00,       // precedence value of route selection descriptor
		0x00, 0x12, // length of route selection descriptor contents (18)
		0x02, 0x05, // S-NSSAI component type, S-NSSAI length field (5)
		0x04, 0x01, 0x00, 0x00, 0x01, // length of S-NSSAI contents (4), SST=1, SD=000001
		0x04, 0x09, // DNN component type, DNN length field (9)
		0x08, 'i', 'n', 't', 'e', 'r', 'n', 'e', 't', // APN label length (8) + "internet"
	}
	require.Equal(t, want, got)
}

func TestBuildURSPRuleRejectsInvalidSNSSAI(t *testing.T) {
	_, err := buildURSPRule(0, ie.SNSSAI{SST: 0}, "internet")
	require.Error(t, err)
}
