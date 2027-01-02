package processor

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/openapi/models"
	pcf_context "github.com/free5gc/pcf/internal/context"
)

func routingTestPolicy(tcID1, tcID2 string) *pcf_context.UeSmPolicyData {
	decision := &models.Pcf_SMPolCtrl_SmPolicyDecision{
		PccRules: map[string]*models.Pcf_SMPolCtrl_PccRule{
			"PccRuleId-1": {PccRuleId: "PccRuleId-1", AppId: "app-1", RefTcData: []string{tcID1}},
			"PccRuleId-2": {PccRuleId: "PccRuleId-2", AppId: "app-2", RefTcData: []string{tcID2}},
		},
		TraffContDecs: map[string]*models.Pcf_SMPolCtrl_TrafficControlData{},
	}
	for _, tcID := range []string{tcID1, tcID2} {
		decision.TraffContDecs[tcID] = &models.Pcf_SMPolCtrl_TrafficControlData{
			TcId:        tcID,
			FlowStatus:  models.Pcf_PolAuth_FlowStatus_ENABLED,
			RouteToLocs: []models.RouteToLocation{{Dnai: "old"}},
		}
	}
	return &pcf_context.UeSmPolicyData{PolicyDecision: decision, PccRuleIdGenerator: 3}
}

func routeTo(dnai string) *models.Pcf_PolAuth_AfRoutingRequirement {
	return &models.Pcf_PolAuth_AfRoutingRequirement{RouteToLocs: []models.RouteToLocation{{Dnai: dnai}}}
}

// Routing requirements for one AF application must not change the other PCC rules that refer to the
// same traffic control data, whichever rule the shared id was named after.
func TestProvisioningOfTrafficRoutingInfoSharedTcData(t *testing.T) {
	for _, shared := range []string{"TcId-1", "TcId-2", "shared"} {
		t.Run(shared, func(t *testing.T) {
			policy := routingTestPolicy(shared, shared)
			decision := policy.PolicyDecision

			rule := provisioningOfTrafficRoutingInfo(policy, "app-1", routeTo("new"), "", nil)

			require.Equal(t, "PccRuleId-1", rule.PccRuleId)
			require.Len(t, rule.RefTcData, 1)
			newID := rule.RefTcData[0]
			require.NotEqual(t, shared, newID)
			require.Equal(t, newID, decision.TraffContDecs[newID].TcId)
			require.Equal(t, models.Pcf_PolAuth_FlowStatus_ENABLED, decision.TraffContDecs[newID].FlowStatus)
			require.Equal(t, "new", decision.TraffContDecs[newID].RouteToLocs[0].Dnai)
			require.Equal(t, []string{shared}, decision.PccRules["PccRuleId-2"].RefTcData)
			require.Equal(t, shared, decision.TraffContDecs[shared].TcId)
			require.Equal(t, "old", decision.TraffContDecs[shared].RouteToLocs[0].Dnai)

			// The data is no longer shared: the next update keeps the reference.
			rule = provisioningOfTrafficRoutingInfo(policy, "app-1", routeTo("newer"), "", nil)
			require.Equal(t, []string{newID}, rule.RefTcData)
			require.Len(t, decision.TraffContDecs, 2)
			require.Equal(t, "newer", decision.TraffContDecs[newID].RouteToLocs[0].Dnai)
		})
	}
}

// Traffic control data of a single PCC rule keeps its id, and the stored object is not written to.
func TestProvisioningOfTrafficRoutingInfoOwnTcData(t *testing.T) {
	policy := routingTestPolicy("TcId-1", "TcId-2")
	before := policy.PolicyDecision.TraffContDecs["TcId-1"]

	rule := provisioningOfTrafficRoutingInfo(policy, "app-1", routeTo("new"), "", nil)

	require.Equal(t, []string{"TcId-1"}, rule.RefTcData)
	require.Len(t, policy.PolicyDecision.TraffContDecs, 2)
	require.Equal(t, "new", policy.PolicyDecision.TraffContDecs["TcId-1"].RouteToLocs[0].Dnai)
	require.Equal(t, "old", before.RouteToLocs[0].Dnai)
	require.Equal(t, "old", policy.PolicyDecision.TraffContDecs["TcId-2"].RouteToLocs[0].Dnai)
}

// The original route saved while traffic influence overrides a PCC rule still belongs to that rule.
func TestProvisioningOfTrafficRoutingInfoSavedOriginalRoute(t *testing.T) {
	policy := routingTestPolicy("shared", "TI-PccRuleId-2-x")
	policy.TrafficInfluence = &pcf_context.TrafficInfluenceState{
		OriginalRoutes: map[string][]string{"PccRuleId-2": {"shared"}},
	}

	rule := provisioningOfTrafficRoutingInfo(policy, "app-1", routeTo("new"), "", nil)

	require.NotEqual(t, []string{"shared"}, rule.RefTcData)
	require.Equal(t, "old", policy.PolicyDecision.TraffContDecs["shared"].RouteToLocs[0].Dnai)
}
