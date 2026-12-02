package processor

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/h2non/gock"
	"github.com/stretchr/testify/require"

	"github.com/free5gc/openapi"
	"github.com/free5gc/openapi/models"
)

func TestUpdatedSmPolicyDecision(t *testing.T) {
	decision := &models.Pcf_SMPolCtrl_SmPolicyDecision{
		PccRules: map[string]*models.Pcf_SMPolCtrl_PccRule{
			"kept":     {PccRuleId: "kept", Precedence: 10},
			"modified": {PccRuleId: "modified", Precedence: 20},
			"removed":  {PccRuleId: "removed", Precedence: 30},
		},
		QosDecs: map[string]*models.Pcf_SMPolCtrl_QosData{
			"qos-removed": {QosId: "qos-removed", Var5qi: 9},
		},
		PolicyCtrlReqTriggers: []models.Pcf_SMPolCtrl_PolicyControlRequestTrigger{
			models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_PLMN_CH,
		},
		SuppFeat: "2F",
	}
	before, err := snapshotSmPolicyDecision(decision)
	require.NoError(t, err)

	decision.PccRules["modified"].Precedence = 21 // changed in place
	delete(decision.PccRules, "removed")
	decision.PccRules["added"] = &models.Pcf_SMPolCtrl_PccRule{PccRuleId: "added", Precedence: 40}
	decision.QosDecs = nil
	decision.PolicyCtrlReqTriggers = append(decision.PolicyCtrlReqTriggers,
		models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_AN_INFO)

	updated, err := updatedSmPolicyDecision(before, decision)
	require.NoError(t, err)
	// The removed entries are set to null (TS 29.512 clause 4.2.6).
	require.JSONEq(t, `{
		"pccRules": {
			"modified": {"pccRuleId": "modified", "precedence": 21},
			"removed": null,
			"added": {"pccRuleId": "added", "precedence": 40}
		},
		"qosDecs": {"qos-removed": null},
		"policyCtrlReqTriggers": ["PLMN_CH", "AN_INFO"]
	}`, string(updated))
}

// All the policy control request triggers withdrawn: "policyCtrlReqTriggers" is set to null
// (TS 29.512 clause 4.2.6.4).
func TestUpdatedSmPolicyDecisionTriggersWithdrawn(t *testing.T) {
	decision := &models.Pcf_SMPolCtrl_SmPolicyDecision{
		PolicyCtrlReqTriggers: []models.Pcf_SMPolCtrl_PolicyControlRequestTrigger{
			models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_AN_INFO,
		},
		LastReqRuleData: []models.Pcf_SMPolCtrl_RequestedRuleData{{
			RefPccRuleIds: []string{"rule"},
			ReqData: []models.Pcf_SMPolCtrl_RequestedRuleDataType{
				models.Pcf_SMPolCtrl_RequestedRuleDataType_USER_LOC_INFO,
			},
		}},
		SuppFeat: "2F",
	}
	before, err := snapshotSmPolicyDecision(decision)
	require.NoError(t, err)

	decision.PolicyCtrlReqTriggers = decision.PolicyCtrlReqTriggers[:0] // empty: left out when encoded
	decision.LastReqRuleData = nil

	updated, err := updatedSmPolicyDecision(before, decision)
	require.NoError(t, err)
	// lastReqRuleData is not nullable: it is left out.
	require.JSONEq(t, `{"policyCtrlReqTriggers": null}`, string(updated))
}

// Without any change, the decision is empty (TS 29.512 clause 4.2.4.2, NOTE 5).
func TestUpdatedSmPolicyDecisionUnchanged(t *testing.T) {
	decision := &models.Pcf_SMPolCtrl_SmPolicyDecision{
		PccRules: map[string]*models.Pcf_SMPolCtrl_PccRule{"rule": {PccRuleId: "rule"}},
		SuppFeat: "2F",
	}
	before, err := snapshotSmPolicyDecision(decision)
	require.NoError(t, err)

	updated, err := updatedSmPolicyDecision(before, decision)
	require.NoError(t, err)
	require.JSONEq(t, `{}`, string(updated))
}

func updateSmPolicyWithRuleReport(t *testing.T, p *Processor, report models.Pcf_SMPolCtrl_RuleReport) string {
	t.Helper()
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	p.HandleUpdateSmPolicyContextRequest(c, ruleReportPolicyID, models.Pcf_SMPolCtrl_SmPolicyUpdateContextData{
		RuleReports: []models.Pcf_SMPolCtrl_RuleReport{report},
	})
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	return w.Body.String()
}

// The PCC rules the PCF removes for a PCC rule report are provided removed in the response, and
// the PCC rules it keeps are not provided again (TS 29.512 clauses 4.2.4.2 and 4.2.4.15).
func TestSMPolicyUpdateRuleReportReturnsUpdatedPolicies(t *testing.T) {
	openapi.InterceptInnerHttp2Client(t, false)
	gock.Flush()
	t.Cleanup(gock.Off)
	p, _, _ := newRuleReportTestPCF(t, ruleReportPccRule, "PccRuleId-kept")
	interceptAfRequests(t)

	body := updateSmPolicyWithRuleReport(t, p, inactiveRuleReport(ruleReportPccRule))

	require.JSONEq(t, `{"pccRules":{"`+ruleReportPccRule+`":null}}`, body)
}

// A failed modification of a PCC rule the PCF keeps does not update the policies: the response
// carries an empty decision.
func TestSMPolicyUpdateRuleReportKeptReturnsEmptyDecision(t *testing.T) {
	openapi.InterceptInnerHttp2Client(t, false)
	gock.Flush()
	t.Cleanup(gock.Off)
	p, _, _ := newRuleReportTestPCF(t)
	interceptAfRequests(t)
	activeReport := inactiveRuleReport(ruleReportPccRule)
	activeReport.RuleStatus = models.Pcf_SMPolCtrl_RuleStatus_ACTIVE

	body := updateSmPolicyWithRuleReport(t, p, activeReport)

	require.JSONEq(t, `{}`, body)
}
