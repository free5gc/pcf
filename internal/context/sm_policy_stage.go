package context

import (
	"github.com/mohae/deepcopy"

	"github.com/free5gc/openapi/models"
)

// StageUpdate returns a working copy of the state of the SM policy that an SM policy update
// request may change: its policy context, policy decision, packet filters, PCC rule and packet
// filter identifiers, remaining GBR and traffic influence state. The policy control request
// triggers of the request are handled on the copy, which CommitUpdate applies to the SM policy
// once the whole request is accepted, so that a rejected request leaves the SM policy unchanged
// (TS 29.512 clause 4.2.4.2).
//
// The copy is not related to the AF sessions of the SM policy: a PCC rule removed from it keeps
// the references of the AF sessions until CommitUpdate.
func (policy *UeSmPolicyData) StageUpdate() *UeSmPolicyData {
	staged := &UeSmPolicyData{
		PackFiltIdGenerator: policy.PackFiltIdGenerator,
		PccRuleIdGenerator:  policy.PccRuleIdGenerator,
		ChargingIdGenerator: policy.ChargingIdGenerator,
		RemainGbrUL:         copyBitRate(policy.RemainGbrUL),
		RemainGbrDL:         copyBitRate(policy.RemainGbrDL),
		SmPolicyData:        policy.SmPolicyData,
		PcfUe:               policy.PcfUe,
		SubscriptionID:      policy.SubscriptionID,
		bsfBinding:          policy.LoadBsfBinding(),
	}
	if policy.PackFiltMapToPccRuleId != nil {
		staged.PackFiltMapToPccRuleId = deepcopy.Copy(policy.PackFiltMapToPccRuleId).(map[string]string)
	}
	if policy.PolicyContext != nil {
		staged.PolicyContext = deepcopy.Copy(policy.PolicyContext).(*models.Pcf_SMPolCtrl_SmPolicyContextData)
	}
	if policy.PolicyDecision != nil {
		staged.PolicyDecision = deepcopy.Copy(policy.PolicyDecision).(*models.Pcf_SMPolCtrl_SmPolicyDecision)
	}
	if policy.TrafficInfluence != nil {
		staged.TrafficInfluence = deepcopy.Copy(policy.TrafficInfluence).(*TrafficInfluenceState)
	}
	return staged
}

// CommitUpdate applies to the SM policy the copy staged by StageUpdate. The policy context is
// updated in place, as it is referred to elsewhere.
//
// The rest is applied only when the update changed the policy decision (decisionChanged), which
// the PCC rules, packet filters, remaining GBR and traffic influence state change with: the policy
// decision is updated in place, the references of the AF sessions to the PCC rules removed from
// the copy are removed, and the identifier generators never go back, as other procedures allocate
// identifiers from them too.
func (policy *UeSmPolicyData) CommitUpdate(staged *UeSmPolicyData, decisionChanged bool) {
	if policy.PolicyContext != nil && staged.PolicyContext != nil {
		*policy.PolicyContext = *staged.PolicyContext
	}
	if !decisionChanged {
		return
	}
	if policy.PolicyDecision != nil && staged.PolicyDecision != nil {
		for pccRuleId := range policy.PolicyDecision.PccRules {
			if _, kept := staged.PolicyDecision.PccRules[pccRuleId]; !kept {
				policy.removeAppSessionPccRuleRefs(pccRuleId)
			}
		}
		*policy.PolicyDecision = *staged.PolicyDecision
	}
	policy.PackFiltIdGenerator = max(policy.PackFiltIdGenerator, staged.PackFiltIdGenerator)
	policy.PccRuleIdGenerator = max(policy.PccRuleIdGenerator, staged.PccRuleIdGenerator)
	policy.ChargingIdGenerator = max(policy.ChargingIdGenerator, staged.ChargingIdGenerator)
	policy.PackFiltMapToPccRuleId = staged.PackFiltMapToPccRuleId
	policy.RemainGbrUL = staged.RemainGbrUL
	policy.RemainGbrDL = staged.RemainGbrDL
	policy.TrafficInfluence = staged.TrafficInfluence
}

func copyBitRate(bitRate *float64) *float64 {
	if bitRate == nil {
		return nil
	}
	copied := *bitRate
	return &copied
}
