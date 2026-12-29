package processor

import "github.com/free5gc/openapi/models"

// NTN slice identifiers and default 5QI for PDU sessions on that slice. These are
// deliberately local defaults, not read from pcfcfg.yaml: they identify the same
// satellite-backhaul slice as the Npcf_UEPolicyControl NTN-steering work, but that
// work's config-driven ntnSlice section is not yet merged to main.
const (
	ntnSliceSst = 10
	ntnSliceSd  = "000001"
	ntnSliceDnn = "ntn-backhaul"

	// ntnDefault5Qi is 5QI 10 (TS 23.501 Table 5.7.4-1): Non-GBR, PDB 1100 ms, PER
	// 10^-6. Its Example Services cell and Notes 17/18 explicitly cover satellite
	// access, including the worst-case GEO PDB; it is the standardized 5QI that
	// best accommodates satellite-backhaul latency.
	ntnDefault5Qi int32 = 10
)

// isNtnSlice reports whether an SM Policy request targets the NTN-labeled slice.
func isNtnSlice(slice *models.Snssai, dnn string) bool {
	return slice != nil && slice.Sst == ntnSliceSst && slice.Sd == ntnSliceSd && dnn == ntnSliceDnn
}

// needsNtnDefault5Qi also covers a reported GEO backhaul, the one satellite category Note 17 of
// TS 23.501 Table 5.7.4-1 names for 5QI 10; other categories keep the subscribed default.
func needsNtnDefault5Qi(slice *models.Snssai, dnn string, backhaul models.SatelliteBackhaulCategory) bool {
	return backhaul == models.SatelliteBackhaulCategory_GEO || isNtnSlice(slice, dnn)
}
