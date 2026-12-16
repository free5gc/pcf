package context

import (
	"encoding/binary"

	"github.com/free5gc/nas/ie"
)

// TS 24.501 Table D.6.1.1: UE policy delivery service message type.
const uePolicyMsgIdManageUEPolicyCommand = 0x01

// TS 24.526 clause 5.2: traffic descriptor component type identifiers.
const tdComponentMatchAll = 0x01

// TS 24.526 clause 5.2: route selection descriptor component type identifiers.
const (
	rsdComponentSNSSAI = 0x02
	rsdComponentDNN    = 0x04
)

// TS 24.501 Table D.6.2.1: UE policy part type.
const uePolicyPartTypeURSP = 0x01

// appendLV16 appends a 2-octet big-endian length followed by contents.
func appendLV16(b []byte, contents []byte) []byte {
	b = binary.BigEndian.AppendUint16(b, uint16(len(contents)))
	return append(b, contents...)
}

// buildURSPRule builds one URSP rule (TS 24.526 clause 5.2, figures 5.2.2-5.2.4): a match-all
// traffic descriptor and a single route selection descriptor naming snssai/dnn. Phase 1 scope:
// one static rule, no additional indications, no location criteria or time window.
func buildURSPRule(precedence uint8, snssai ie.SNSSAI, dnn string) ([]byte, error) {
	trafficDescriptor := []byte{tdComponentMatchAll}

	snssaiRaw, err := snssai.MarshalBinary() // SST(+SD); no mapped HPLMN fields, excluded by TS 24.526 5.2
	if err != nil {
		return nil, err
	}
	// TS 24.501 9.11.2.8 "Length of S-NSSAI contents" octet precedes SST/SD inside the
	// S-NSSAI value field that the route selection component (below) wraps again.
	snssaiValue := append([]byte{byte(len(snssaiRaw))}, snssaiRaw...)

	dnnRaw, err := (&ie.DNN{Value: dnn}).MarshalBinary()
	if err != nil {
		return nil, err
	}

	var rsdContents []byte
	rsdContents = append(rsdContents, rsdComponentSNSSAI, byte(len(snssaiValue)))
	rsdContents = append(rsdContents, snssaiValue...)
	rsdContents = append(rsdContents, rsdComponentDNN, byte(len(dnnRaw)))
	rsdContents = append(rsdContents, dnnRaw...)

	// route selection descriptor (Figure 5.2.4): length, precedence, length of contents, contents
	var rsd []byte
	rsd = binary.BigEndian.AppendUint16(rsd, uint16(1+2+len(rsdContents)))
	rsd = append(rsd, 0) // precedence value of route selection descriptor
	rsd = appendLV16(rsd, rsdContents)

	// URSP rule (Figure 5.2.2): length, precedence, length of TD, TD, length of RSD list, RSD list
	tdLen := len(trafficDescriptor)
	rsdListLen := len(rsd) // the one route selection descriptor is the whole list, Phase 1 scope
	var rule []byte
	rule = binary.BigEndian.AppendUint16(rule, uint16(1+2+tdLen+2+rsdListLen))
	rule = append(rule, precedence)
	rule = appendLV16(rule, trafficDescriptor)
	rule = appendLV16(rule, rsd)
	return rule, nil
}

// BuildStaticSliceSteeringURSPCommand builds a MANAGE UE POLICY COMMAND message (TS 24.501
// Annex D.5.1) carrying one URSP rule that steers all traffic (match-all) to snssai/dnn via a
// single UE policy section identified by upsc, for the PLMN given by plmnMCC/plmnMNC.
//
// Phase 1 scope only: one static rule, one PLMN, one UPSC, no dynamic per-subscriber rule
// generation, and no MANAGE UE POLICY COMMAND REJECT handling - pti is a fixed value, not
// tracked for retransmission (TS 24.501 clause D.2.1 abnormal cases are out of scope).
func BuildStaticSliceSteeringURSPCommand(
	pti uint8, upsc uint16, plmnMCC, plmnMNC string, snssai ie.SNSSAI, dnn string,
) ([]byte, error) {
	rule, err := buildURSPRule(0, snssai, dnn)
	if err != nil {
		return nil, err
	}

	// UE policy part (Figure D.6.2.7): length, spare(4)+type(4), contents.
	// Length covers the type octet and the contents (TS 24.501 Annex D.6.2 NOTE 2).
	part := binary.BigEndian.AppendUint16(nil, uint16(1+len(rule)))
	part = append(part, uePolicyPartTypeURSP)
	part = append(part, rule...)

	// instruction (Figure D.6.2.5): length, UPSC, UE policy section contents (one or more parts)
	var instruction []byte
	upscAndSection := binary.BigEndian.AppendUint16(nil, upsc)
	upscAndSection = append(upscAndSection, part...)
	instruction = binary.BigEndian.AppendUint16(instruction, uint16(len(upscAndSection)))
	instruction = append(instruction, upscAndSection...)

	// UE policy section management sublist (Figure D.6.2.3): length, PLMN (3 octets BCD), instructions
	plmn := make([]byte, 3)
	plmnId := ie.PlmnId{MCC: plmnMCC, MNC: plmnMNC}
	if err := plmnId.MarshalBinary(plmn); err != nil {
		return nil, err
	}
	sublistContents := append(append([]byte{}, plmn...), instruction...)
	var sublist []byte
	sublist = binary.BigEndian.AppendUint16(sublist, uint16(len(sublistContents)))
	sublist = append(sublist, sublistContents...)

	// MANAGE UE POLICY COMMAND message content (Table D.5.1.1.1): PTI, message identity,
	// UE policy section management list (LV-E: no IEI in this message, just length+contents).
	msg := []byte{pti, uePolicyMsgIdManageUEPolicyCommand}
	msg = appendLV16(msg, sublist)
	return msg, nil
}
