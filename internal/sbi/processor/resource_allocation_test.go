package processor

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/openapi/models"
	pcf_context "github.com/free5gc/pcf/internal/context"
)

func TestRequestRuleAllocationReports(t *testing.T) {
	event := models.Pcf_PolAuth_AfEvent_SUCCESSFUL_RESOURCES_ALLOCATION
	decision := &models.Pcf_SMPolCtrl_SmPolicyDecision{
		PccRules: map[string]*models.Pcf_SMPolCtrl_PccRule{
			"other": {}, "two": {}, "one": {}, "deleted": nil,
		},
	}
	session := &pcf_context.AppSessionData{
		PccRuleIdMapToCompId: map[string]string{"two": "1-2", "one": "1-1", "deleted": "1-3"},
	}
	require.Same(t, decision, requestRuleAllocationReports(decision, session))
	session.Events = map[models.Pcf_PolAuth_AfEvent]models.Pcf_PolAuth_AfNotifMethod{event: ""}
	update := requestRuleAllocationReports(decision, session)
	require.Empty(t, decision.LastReqRuleData)
	require.Equal(t, []models.Pcf_SMPolCtrl_RequestedRuleData{{
		RefPccRuleIds: []string{"one", "two"},
		ReqData:       []models.Pcf_SMPolCtrl_RequestedRuleDataType{models.Pcf_SMPolCtrl_RequestedRuleDataType_SUCC_RES_ALLO},
	}}, update.LastReqRuleData)
}

func TestRequestRuleAllocationReportsPreservesAccessNetworkInfo(t *testing.T) {
	ani := models.Pcf_SMPolCtrl_RequestedRuleData{
		RefPccRuleIds: []string{"location-rule"},
		ReqData: []models.Pcf_SMPolCtrl_RequestedRuleDataType{
			models.Pcf_SMPolCtrl_RequestedRuleDataType_USER_LOC_INFO,
		},
	}
	decision := &models.Pcf_SMPolCtrl_SmPolicyDecision{
		PccRules:        map[string]*models.Pcf_SMPolCtrl_PccRule{"qos-rule": {}},
		LastReqRuleData: []models.Pcf_SMPolCtrl_RequestedRuleData{ani},
	}
	session := &pcf_context.AppSessionData{
		PccRuleIdMapToCompId: map[string]string{"qos-rule": "1-7"},
		Events: map[models.Pcf_PolAuth_AfEvent]models.Pcf_PolAuth_AfNotifMethod{
			models.Pcf_PolAuth_AfEvent_SUCCESSFUL_RESOURCES_ALLOCATION: "",
		},
	}
	update := requestRuleAllocationReports(decision, session)
	require.Equal(t, []models.Pcf_SMPolCtrl_RequestedRuleData{
		ani,
		{
			RefPccRuleIds: []string{"qos-rule"},
			ReqData: []models.Pcf_SMPolCtrl_RequestedRuleDataType{
				models.Pcf_SMPolCtrl_RequestedRuleDataType_SUCC_RES_ALLO,
			},
		},
	}, update.LastReqRuleData)
	decision.LastReqRuleData[0].RefPccRuleIds[0] = "other"
	decision.LastReqRuleData[0].ReqData[0] = models.Pcf_SMPolCtrl_RequestedRuleDataType_MS_TIME_ZONE
	require.Equal(t, []string{"location-rule"}, update.LastReqRuleData[0].RefPccRuleIds)
	require.Equal(t, []models.Pcf_SMPolCtrl_RequestedRuleDataType{
		models.Pcf_SMPolCtrl_RequestedRuleDataType_USER_LOC_INFO,
	}, update.LastReqRuleData[0].ReqData)
}
