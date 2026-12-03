package processor

import (
	"slices"

	"github.com/free5gc/openapi/models"
	pcf_context "github.com/free5gc/pcf/internal/context"
)

// TS 29.512 §4.2.6.5.5 associates this report request with the PCC rules
// in the current policy update. Keep it out of the stored session decision.
func requestRuleAllocationReports(
	decision *models.Pcf_SMPolCtrl_SmPolicyDecision, session *pcf_context.AppSessionData,
) *models.Pcf_SMPolCtrl_SmPolicyDecision {
	if _, subscribed := session.Events[models.Pcf_PolAuth_AfEvent_SUCCESSFUL_RESOURCES_ALLOCATION]; !subscribed {
		return decision
	}

	var ruleIDs []string
	for id := range session.PccRuleIdMapToCompId {
		if decision.PccRules[id] != nil {
			ruleIDs = append(ruleIDs, id)
		}
	}
	if len(ruleIDs) == 0 {
		return decision
	}
	slices.Sort(ruleIDs)

	update := *decision
	update.LastReqRuleData = make([]models.Pcf_SMPolCtrl_RequestedRuleData, 0, len(decision.LastReqRuleData)+1)
	for _, request := range decision.LastReqRuleData {
		update.LastReqRuleData = append(update.LastReqRuleData, models.Pcf_SMPolCtrl_RequestedRuleData{
			RefPccRuleIds: slices.Clone(request.RefPccRuleIds),
			ReqData:       slices.Clone(request.ReqData),
		})
	}
	update.LastReqRuleData = append(update.LastReqRuleData, models.Pcf_SMPolCtrl_RequestedRuleData{
		RefPccRuleIds: ruleIDs,
		ReqData:       []models.Pcf_SMPolCtrl_RequestedRuleDataType{models.Pcf_SMPolCtrl_RequestedRuleDataType_SUCC_RES_ALLO},
	})
	return &update
}
