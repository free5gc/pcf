package processor

import (
	"net/http"
	"testing"

	"github.com/free5gc/openapi/models"
	pcf_context "github.com/free5gc/pcf/internal/context"
	"github.com/free5gc/pcf/internal/util"
)

func TestModifyRemainBitRateCappedULWithExplicitDL(t *testing.T) {
	// Two bps rounds down to 0.001953 Kbps in the formatted QoS field.
	const initialUL = 2.0 / 1024
	for _, tc := range []struct {
		name           string
		gbrDL          string
		denied         bool
		wantUL, wantDL float64
	}{
		{name: "DL failure restores exact UL", gbrDL: "3 Kbps", denied: true, wantUL: initialUL, wantDL: 2},
		{name: "DL success keeps both deductions", gbrDL: "1 Kbps", wantUL: 0, wantDL: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ul, dl := initialUL, 2.0
			policy := &pcf_context.UeSmPolicyData{RemainGbrUL: &ul, RemainGbrDL: &dl}
			qos := &models.Pcf_SMPolCtrl_QosData{MaxbrUl: "1 Kbps", GbrDl: tc.gbrDL}

			problem := modifyRemainBitRate(policy, qos, true, true)
			if tc.denied {
				if problem == nil || problem.Status != http.StatusForbidden ||
					problem.Cause != util.REQUESTED_SERVICE_NOT_AUTHORIZED {
					t.Fatalf("expected requested service denial (403), got %+v", problem)
				}
			} else if problem != nil {
				t.Fatalf("unexpected denial: %+v", problem)
			}
			if ul != tc.wantUL || dl != tc.wantDL {
				t.Errorf("remaining GBR (UL, DL) = (%g, %g), want (%g, %g) Kbps", ul, dl, tc.wantUL, tc.wantDL)
			}
		})
	}
}
