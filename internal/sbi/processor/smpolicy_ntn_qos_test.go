package processor

import (
	"testing"

	"github.com/free5gc/openapi/models"
)

func TestIsNtnSlice(t *testing.T) {
	ntnSlice := &models.Snssai{Sst: ntnSliceSst, Sd: ntnSliceSd}

	testCases := []struct {
		name  string
		slice *models.Snssai
		dnn   string
		want  bool
	}{
		{"ntn slice and dnn", ntnSlice, ntnSliceDnn, true},
		{"ntn slice, non-ntn dnn", ntnSlice, "internet", false},
		{"non-ntn slice, ntn dnn", &models.Snssai{Sst: 1}, ntnSliceDnn, false},
		{"nil slice", nil, ntnSliceDnn, false},
		{"different sd", &models.Snssai{Sst: ntnSliceSst, Sd: "ffffff"}, ntnSliceDnn, false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isNtnSlice(tc.slice, tc.dnn); got != tc.want {
				t.Errorf("isNtnSlice(%+v, %q) = %v, want %v", tc.slice, tc.dnn, got, tc.want)
			}
		})
	}
}

func TestNeedsNtnDefault5Qi(t *testing.T) {
	ntnSlice := &models.Snssai{Sst: ntnSliceSst, Sd: ntnSliceSd}
	otherSlice := &models.Snssai{Sst: 1}

	testCases := []struct {
		name     string
		slice    *models.Snssai
		dnn      string
		backhaul models.SatelliteBackhaulCategory
		want     bool
	}{
		{"geo backhaul on a regular slice", otherSlice, "internet", models.SatelliteBackhaulCategory_GEO, true},
		{"geo backhaul without slice info", nil, "", models.SatelliteBackhaulCategory_GEO, true},
		{"ntn slice without backhaul info", ntnSlice, ntnSliceDnn, "", true},
		{"ntn slice on non-satellite backhaul", ntnSlice, ntnSliceDnn, models.SatelliteBackhaulCategory_NON_SATELLITE, true},
		{"leo backhaul keeps the subscribed default", otherSlice, "internet", models.SatelliteBackhaulCategory_LEO, false},
		{"meo backhaul keeps the subscribed default", otherSlice, "internet", models.SatelliteBackhaulCategory_MEO, false},
		{"other satellite keeps the subscribed default", otherSlice, "internet", models.SatelliteBackhaulCategory_OTHER_SAT, false},
		{"non-satellite backhaul on a regular slice", otherSlice, "internet", models.SatelliteBackhaulCategory_NON_SATELLITE, false},
		{"nothing reported", otherSlice, "internet", "", false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			if got := needsNtnDefault5Qi(tc.slice, tc.dnn, tc.backhaul); got != tc.want {
				t.Errorf("needsNtnDefault5Qi(%+v, %q, %q) = %v, want %v", tc.slice, tc.dnn, tc.backhaul, got, tc.want)
			}
		})
	}
}
