package context

import (
	"testing"

	"github.com/free5gc/openapi/models"
)

func TestDecreaseRemainGBRRejectedRequest(t *testing.T) {
	for _, tc := range []struct {
		name, dlRate, ulRate, wantDL string
	}{
		{"UL exceeds budget", "10 Kbps", "100 Kbps", "10 Kbps"},
		{"invalid UL", "10 Kbps", "invalid", "10 Kbps"},
		{"DL exceeds budget", "21 Kbps", "1 Kbps", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dl, ul := 100.0, 50.0
			policy := UeSmPolicyData{RemainGbrDL: &dl, RemainGbrUL: &ul}
			req := &models.Pcf_SMPolCtrl_RequestedQos{Var5qi: 1, GbrDl: "80 Kbps", GbrUl: "10 Kbps"}
			gotDL, gotUL, err := policy.DecreaseRemainGBR(req)
			if err != nil || gotDL != req.GbrDl || gotUL != req.GbrUl || dl != 20 || ul != 40 {
				t.Fatalf("initial request returned (%q, %q, %v), remaining DL=%v UL=%v", gotDL, gotUL, err, dl, ul)
			}

			req = &models.Pcf_SMPolCtrl_RequestedQos{Var5qi: 1, GbrDl: tc.dlRate, GbrUl: tc.ulRate}
			gotDL, gotUL, err = policy.DecreaseRemainGBR(req)
			if err == nil || gotDL != tc.wantDL || gotUL != "" {
				t.Errorf("got (%q, %q, %v), want (%q, empty UL, error)", gotDL, gotUL, err, tc.wantDL)
			}
			if policy.RemainGbrDL != &dl || policy.RemainGbrUL != &ul || dl != 20 || ul != 40 {
				t.Errorf("expected original budget pointers and balances DL=20 UL=40, got DL=%v UL=%v", dl, ul)
			}
		})
	}
}

func TestDecreaseRemainGBRWithoutDLBudget(t *testing.T) {
	ul := 5.0
	policy := UeSmPolicyData{RemainGbrUL: &ul}
	req := &models.Pcf_SMPolCtrl_RequestedQos{Var5qi: 4, GbrDl: "10 Kbps", GbrUl: "6 Kbps"}
	gotDL, gotUL, err := policy.DecreaseRemainGBR(req)
	if err == nil || gotDL != req.GbrDl || gotUL != "" || policy.RemainGbrDL != nil || ul != 5 {
		t.Fatalf("got (%q, %q, %v), remaining DL=%v UL=%v", gotDL, gotUL, err, policy.RemainGbrDL, ul)
	}
}
