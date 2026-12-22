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
