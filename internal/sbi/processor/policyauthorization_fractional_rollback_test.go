package processor

import (
	"net/http"
	"testing"

	"github.com/free5gc/openapi/models"
	pcf_context "github.com/free5gc/pcf/internal/context"
	"github.com/free5gc/pcf/internal/util"
)

func TestModifyRemainBitRateDLFailureRestoresFractionalUL(t *testing.T) {
	const oneBpsKbps = 1.0 / 1024
	ul, dl := oneBpsKbps, 1.0
	policy := &pcf_context.UeSmPolicyData{RemainGbrUL: &ul, RemainGbrDL: &dl}
	qos := &models.Pcf_SMPolCtrl_QosData{MaxbrUl: "1 Kbps", GbrDl: "5 Mbps"}

	problem := modifyRemainBitRate(policy, qos, true, true)
	if problem == nil || problem.Status != http.StatusForbidden ||
		problem.Cause != util.REQUESTED_SERVICE_NOT_AUTHORIZED {
		t.Fatalf("expected requested service denial (403), got %+v", problem)
	}
	if ul != oneBpsKbps || dl != 1 {
		t.Errorf("remaining GBR (UL, DL) = (%g, %g), want (%g, 1) Kbps", ul, dl, oneBpsKbps)
	}
}

func TestModifyRemainBitRateDLFailureWithoutULBalance(t *testing.T) {
	dl := 1.0
	policy := &pcf_context.UeSmPolicyData{RemainGbrDL: &dl}
	qos := &models.Pcf_SMPolCtrl_QosData{GbrUl: "1 Kbps", GbrDl: "5 Mbps"}

	problem := modifyRemainBitRate(policy, qos, true, true)
	if problem == nil || problem.Status != http.StatusForbidden ||
		problem.Cause != util.REQUESTED_SERVICE_NOT_AUTHORIZED {
		t.Fatalf("expected requested service denial (403), got %+v", problem)
	}
	if policy.RemainGbrUL != nil || dl != 1 {
		t.Errorf("remaining GBR (UL, DL) = (%v, %g), want (nil, 1)", policy.RemainGbrUL, dl)
	}
}
