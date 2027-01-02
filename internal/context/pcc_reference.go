package context

// Shared policy data must survive until the last referencing rule is removed.
func (policy *UeSmPolicyData) qosReferencedByOtherRule(ruleID, dataID string) bool {
	return policy.dataReferencedByOtherRule(ruleID, dataID, "Qos")
}

// TcDataReferencedByOtherRule reports whether a PCC rule other than ruleID refers to the traffic control data.
func (policy *UeSmPolicyData) TcDataReferencedByOtherRule(ruleID, tcID string) bool {
	return policy.dataReferencedByOtherRule(ruleID, tcID, "Tc")
}

func (policy *UeSmPolicyData) dataReferencedByOtherRule(ruleID, dataID, kind string) bool {
	// Routing references saved for TI withdrawal still own their original data.
	if kind == "Tc" && policy.TrafficInfluence != nil {
		for owner, refs := range policy.TrafficInfluence.OriginalRoutes {
			if owner == ruleID || policy.PolicyDecision.PccRules[owner] == nil {
				continue
			}
			for _, ref := range refs {
				if ref == dataID {
					return true
				}
			}
		}
	}
	for id, rule := range policy.PolicyDecision.PccRules {
		if id == ruleID || rule == nil {
			continue
		}
		var refs []string
		switch kind {
		case "Qos":
			refs = rule.RefQosData
		case "Chg":
			refs = rule.RefChgData
		case "Tc":
			refs = rule.RefTcData
		case "Um":
			refs = rule.RefUmData
		case "Cond":
			refs = []string{rule.RefCondData}
		}
		for _, ref := range refs {
			if ref == dataID {
				return true
			}
		}
	}
	return false
}
