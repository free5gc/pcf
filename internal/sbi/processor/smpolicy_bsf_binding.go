package processor

import (
	"github.com/free5gc/openapi/models"
	pcf_context "github.com/free5gc/pcf/internal/context"
	"github.com/free5gc/pcf/internal/logger"
)

// pcfBindingAddressPatch returns the PcfBindingPatch updating the UE address information of the
// PCF binding in the BSF for the change of the SM policy context from before to after (TS 29.521
// clause 4.2.5.2): only the changed attributes, set to nil (null) for a removed address, with the
// IPv4 address domain removed along with the IPv4 address. released tells that the UE address
// information was all released: the binding is then removed instead (TS 29.521 clause 4.1.3).
func pcfBindingAddressPatch(before, after *models.Pcf_SMPolCtrl_SmPolicyContextData,
) (patch map[string]any, released bool) {
	if before == nil || after == nil {
		return nil, false
	}
	if (before.Ipv4Address != "" || before.Ipv6AddressPrefix != "") &&
		after.Ipv4Address == "" && after.Ipv6AddressPrefix == "" {
		return nil, true
	}
	patch = map[string]any{}
	patchAddress(patch, "ipv4Addr", before.Ipv4Address, after.Ipv4Address)
	patchAddress(patch, "ipv6Prefix", before.Ipv6AddressPrefix, after.Ipv6AddressPrefix)
	if after.Ipv4Address == "" {
		if before.Ipv4Address != "" && before.IpDomain != "" {
			// The IPv4 address domain goes with the IPv4 address (TS 29.521 table 5.6.2.3-1 NOTE 1)
			patch["ipDomain"] = nil
		}
	} else {
		patchAddress(patch, "ipDomain", before.IpDomain, after.IpDomain)
	}
	return patch, false
}

// patchAddress sets the attribute name of patch if the address changed from before to after:
// to after, or to nil (null) if the address was removed.
func patchAddress(patch map[string]any, name, before, after string) {
	switch {
	case after == before:
	case after == "":
		patch[name] = nil
	default:
		patch[name] = after
	}
}

// pcfBindingUpdate is the update of the PCF binding in the BSF for the UE address information
// changed by an SM policy update (TS 29.521 clause 4.1.3).
type pcfBindingUpdate struct {
	// bindingId is the PCF binding of the SM policy, if registered
	bindingId string
	// patch and released are those of pcfBindingAddressPatch
	patch    map[string]any
	released bool
	// register is the SM policy to register a PCF binding for, when the UE was allocated an address
	// while the SM policy has no PCF binding: only its policy context, a copy
	register *pcf_context.UeSmPolicyData
}

// pcfBindingUpdateOf returns the update of the PCF binding of smPolicy for the SM policy update
// staged. It is called before the update is committed, under ReportsMu.
func pcfBindingUpdateOf(smPolicy, staged *pcf_context.UeSmPolicyData) pcfBindingUpdate {
	update := pcfBindingUpdate{bindingId: smPolicy.BsfBindingId}
	update.patch, update.released = pcfBindingAddressPatch(smPolicy.PolicyContext, staged.PolicyContext)
	if update.bindingId == "" && !update.released && len(update.patch) != 0 &&
		(staged.PolicyContext.Ipv4Address != "" || staged.PolicyContext.Ipv6AddressPrefix != "") {
		policyContext := *staged.PolicyContext
		update.register = &pcf_context.UeSmPolicyData{PolicyContext: &policyContext}
	}
	return update
}

// updatePCFBinding updates the PCF binding of smPolicy in the BSF with the UE address information
// changed by an SM policy update (TS 29.521 clause 4.1.3): registered once the UE is allocated an
// address, patched while it changes, removed once it is all released.
func (p *Processor) updatePCFBinding(smPolicy *pcf_context.UeSmPolicyData, update pcfBindingUpdate) {
	switch {
	case update.register != nil:
		bindingId, err := p.Consumer().RegisterPCFBinding(update.register)
		if err != nil {
			logger.SmPolicyLog.Warnf("Failed to register PCF binding in BSF: %v", err)
			return
		}
		if bindingId == "" {
			return
		}
		smPolicy.ReportsMu.Lock()
		registered := smPolicy.BsfBindingId == ""
		if registered {
			smPolicy.BsfBindingId = bindingId
		}
		smPolicy.ReportsMu.Unlock()
		if !registered {
			// Registered meanwhile by a concurrent update: this binding is not kept
			if err = p.Consumer().DeletePCFBinding(bindingId); err != nil {
				logger.SmPolicyLog.Warnf("Failed to delete PCF binding %s from BSF: %v", bindingId, err)
			}
			return
		}
		logger.SmPolicyLog.Infof("UE address information allocated, registered PCF binding in BSF: %s", bindingId)
	case update.bindingId == "":
		// No PCF binding to update
	case update.released:
		if err := p.Consumer().DeletePCFBinding(update.bindingId); err != nil {
			logger.SmPolicyLog.Warnf("Failed to delete PCF binding %s from BSF: %v", update.bindingId, err)
			return
		}
		smPolicy.ReportsMu.Lock()
		if smPolicy.BsfBindingId == update.bindingId {
			smPolicy.BsfBindingId = ""
		}
		smPolicy.ReportsMu.Unlock()
		logger.SmPolicyLog.Infof("UE address information released, deleted PCF binding from BSF: %s",
			update.bindingId)
	case len(update.patch) != 0:
		if err := p.Consumer().UpdatePCFBinding(update.bindingId, update.patch); err != nil {
			// Continue with policy update even if BSF update fails
			logger.SmPolicyLog.Warnf("Failed to update PCF binding in BSF: %v", err)
			return
		}
		logger.SmPolicyLog.Infof("Successfully updated PCF binding in BSF: %s", update.bindingId)
	}
}
