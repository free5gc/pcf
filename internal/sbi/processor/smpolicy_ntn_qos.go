package processor

import (
	"slices"

	"github.com/free5gc/openapi"
	"github.com/free5gc/openapi/models"
)

// NTN slice identifiers and default 5QI for PDU sessions on that slice. These are
// deliberately local defaults, not read from pcfcfg.yaml: they identify the same
// satellite-backhaul slice as the Npcf_UEPolicyControl NTN-steering work, but that
// work's config-driven ntnSlice section is not yet merged to main.
const (
	ntnSliceSst = 10
	ntnSliceSd  = "000001"
	ntnSliceDnn = "ntn-backhaul"

	// ntnDefault5Qi is 5QI 10 (TS 23.501 Table 5.7.4-1): Non-GBR, PDB 1100 ms, PER 10^-6. Note 17 says it
	// can accommodate the worst-case PDB of GEO satellite access. Using it for these sessions is PCF
	// policy: the specification does not require a 5QI for them.
	ntnDefault5Qi int32 = 10

	// satBackhaulCategoryChgFeature is the "SatBackhaulCategoryChg" feature of Npcf_SMPolicyControl
	// (TS 29.512 Table 5.8-1).
	satBackhaulCategoryChgFeature = 53
)

// isNtnSlice reports whether an SM Policy request targets the NTN-labeled slice.
func isNtnSlice(slice *models.Snssai, dnn string) bool {
	return slice != nil && slice.Sst == ntnSliceSst && slice.Sd == ntnSliceSd && dnn == ntnSliceDnn
}

// satBackhaulCategoryChgSupported reports whether the negotiated features include SatBackhaulCategoryChg.
func satBackhaulCategoryChgSupported(suppFeat string) bool {
	feat, err := openapi.NewSupportedFeature(suppFeat)
	return err == nil && feat.GetFeature(satBackhaulCategoryChgFeature)
}

// armSatBackhaulCategoryChg provisions the SAT_CATEGORY_CHG trigger when the feature is negotiated.
func armSatBackhaulCategoryChg(decision *models.Pcf_SMPolCtrl_SmPolicyDecision) {
	const trigger = models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_SAT_CATEGORY_CHG
	if satBackhaulCategoryChgSupported(decision.SuppFeat) && !slices.Contains(decision.PolicyCtrlReqTriggers, trigger) {
		decision.PolicyCtrlReqTriggers = append(decision.PolicyCtrlReqTriggers, trigger)
	}
}

// default5Qi returns the 5QI of the authorized default QoS: the subscribed one, or 5QI 10 on the NTN slice
// or on a GEO backhaul (reported only when SatBackhaulCategoryChg is negotiated).
func default5Qi(policy *models.Pcf_SMPolCtrl_SmPolicyContextData, suppFeat string) int32 {
	backhaul := policy.SatBackhaulCategory
	if !satBackhaulCategoryChgSupported(suppFeat) {
		backhaul = ""
	}
	if needsNtnDefault5Qi(policy.SliceInfo, policy.Dnn, backhaul) {
		return ntnDefault5Qi
	}
	if policy.SubsDefQos == nil {
		return 0
	}
	return policy.SubsDefQos.Var5qi
}

// needsNtnDefault5Qi also covers a reported GEO backhaul, the satellite category whose worst-case delay
// Note 17 of TS 23.501 Table 5.7.4-1 says 5QI 10 can accommodate; other categories keep the subscribed default.
func needsNtnDefault5Qi(slice *models.Snssai, dnn string, backhaul models.SatelliteBackhaulCategory) bool {
	return backhaul == models.SatelliteBackhaulCategory_GEO || isNtnSlice(slice, dnn)
}
