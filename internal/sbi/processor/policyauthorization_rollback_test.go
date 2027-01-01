package processor

import (
	"net/http"
	"testing"

	"github.com/free5gc/openapi/models"
	pcf_context "github.com/free5gc/pcf/internal/context"
	"github.com/free5gc/pcf/internal/util"
)

func TestModifyRemainBitRateDLFailure(t *testing.T) {
	for _, tc := range []struct {
		name    string
		ulExist bool
		gbrUL   string
		maxbrUL string
	}{
		{name: "DL only with stale UL GBR", gbrUL: "10 Mbps"},
		{name: "explicit UL GBR", ulExist: true, gbrUL: "10 Kbps"},
		{name: "UL GBR from MBR", ulExist: true, maxbrUL: "20 Kbps"},
		{name: "UL MBR capped at remaining budget", ulExist: true, maxbrUL: "150 Kbps"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ul, dl := 100.0, 1.0
			policy := &pcf_context.UeSmPolicyData{RemainGbrUL: &ul, RemainGbrDL: &dl}
			qos := &models.Pcf_SMPolCtrl_QosData{
				GbrUl:   tc.gbrUL,
				MaxbrUl: tc.maxbrUL,
				GbrDl:   "5 Mbps",
			}

			problem := modifyRemainBitRate(policy, qos, tc.ulExist, true)
			if problem == nil || problem.Status != http.StatusForbidden ||
				problem.Cause != util.REQUESTED_SERVICE_NOT_AUTHORIZED {
				t.Fatalf("expected requested service denial (403), got %+v", problem)
			}
			if ul != 100 || dl != 1 {
				t.Errorf("remaining GBR (UL, DL) = (%g, %g), want (100, 1) Kbps", ul, dl)
			}
		})
	}
}
