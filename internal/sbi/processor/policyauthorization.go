package processor

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/cydev/zero"
	"github.com/gin-gonic/gin"
	"github.com/mohae/deepcopy"

	"github.com/free5gc/openapi"
	"github.com/free5gc/openapi/models"
	"github.com/free5gc/openapi/pcf/PolAuth"
	pcf_context "github.com/free5gc/pcf/internal/context"
	"github.com/free5gc/pcf/internal/logger"
	"github.com/free5gc/pcf/internal/util"
	"github.com/free5gc/util/flowdesc"
	"github.com/free5gc/util/metrics/sbi"
)

const (
	Precedence_Initial      int32 = 22
	Precedence_Maximum      int32 = 254
	Precedence_Default_path int32 = 255
)

func transferAfRoutReqRmToAfRoutReq(
	AfRoutReqRm *models.Pcf_PolAuth_AfRoutingRequirementRm,
) *models.Pcf_PolAuth_AfRoutingRequirement {
	if AfRoutReqRm == nil || AfRoutReqRm.SpVal == nil {
		return nil
	}
	spVal := models.Pcf_PolAuth_SpatialValidity{
		PresenceInfoList: AfRoutReqRm.SpVal.PresenceInfoList,
	}
	afRoutReq := models.Pcf_PolAuth_AfRoutingRequirement{
		AppReloc:     AfRoutReqRm.AppReloc,
		RouteToLocs:  AfRoutReqRm.RouteToLocs,
		SpVal:        &spVal,
		TempVals:     AfRoutReqRm.TempVals,
		UpPathChgSub: AfRoutReqRm.UpPathChgSub,
	}
	return &afRoutReq
}

func transferMedCompRmToMedComp(medCompRm *models.Pcf_PolAuth_MediaComponentRm) *models.Pcf_PolAuth_MediaComponent {
	// A null entry means removal; the caller treats the nil result as zero.
	if medCompRm == nil {
		return nil
	}
	medSubComps := make(map[string]models.Pcf_PolAuth_MediaSubComponent)
	for id, medSubCompRm := range medCompRm.MedSubComps {
		if medSubCompRm == nil {
			continue
		}
		medSubComps[id] = models.Pcf_PolAuth_MediaSubComponent(*medSubCompRm)
	}
	medComp := models.Pcf_PolAuth_MediaComponent{
		AfAppId:     medCompRm.AfAppId,
		AfRoutReq:   transferAfRoutReqRmToAfRoutReq(medCompRm.AfRoutReq),
		ContVer:     medCompRm.ContVer,
		Codecs:      medCompRm.Codecs,
		FStatus:     medCompRm.FStatus,
		MarBwDl:     medCompRm.MarBwDl,
		MarBwUl:     medCompRm.MarBwUl,
		MedCompN:    medCompRm.MedCompN,
		MedSubComps: medSubComps,
		MedType:     medCompRm.MedType,
		MirBwDl:     medCompRm.MirBwDl,
		MirBwUl:     medCompRm.MirBwUl,
		ResPrio:     medCompRm.ResPrio,
	}
	return &medComp
}

// Handle Create/ Modify  Media SubComponent
// createdRuleIds, when not nil, collects ids of rules newly created here for caller rollback.
func handleMediaSubComponent(smPolicy *pcf_context.UeSmPolicyData, medComp *models.Pcf_PolAuth_MediaComponent,
	medSubComp *models.Pcf_PolAuth_MediaSubComponent, var5qi int32, createdRuleIds *[]string,
) (*models.Pcf_SMPolCtrl_PccRule, *models.ProblemDetails) {
	var flowInfos []models.Pcf_SMPolCtrl_FlowInformation
	if tempFlowInfos, err := getFlowInfos(medSubComp); err != nil {
		problemDetail := util.GetProblemDetail(err.Error(), util.REQUESTED_SERVICE_NOT_AUTHORIZED)
		return nil, &problemDetail
	} else {
		flowInfos = tempFlowInfos
	}
	pccRule := util.GetPccRuleByFlowInfos(smPolicy.PolicyDecision.PccRules, flowInfos)
	if pccRule == nil {
		precedence, pd := getAvailablePrecedence(smPolicy.PolicyDecision.PccRules)
		if pd != nil {
			return nil, pd
		}
		pccRule = util.CreatePccRule(smPolicy.PccRuleIdGenerator, precedence, nil, "")
		// Set QoS Data
		// TODO: use real arp
		qosData := util.CreateQosData(smPolicy.PccRuleIdGenerator, var5qi, 8)
		if var5qi <= 4 {
			// update Qos Data according to request BitRate
			var ul, dl bool

			qosData, ul, dl = updateQosInMedSubComp(&qosData, medComp, medSubComp)
			if problemDetails := modifyRemainBitRate(smPolicy, &qosData, ul, dl); problemDetails != nil {
				return nil, problemDetails
			}
		}
		// Set PackfiltId
		for i := range flowInfos {
			flowInfos[i].PackFiltId = util.GetPackFiltId(smPolicy.PackFiltIdGenerator)
			smPolicy.PackFiltMapToPccRuleId[flowInfos[i].PackFiltId] = pccRule.PccRuleId
			smPolicy.PackFiltIdGenerator++
		}
		// Set flowsInfo in Pcc Rule
		pccRule.FlowInfos = flowInfos
		// Set Traffic Control Data
		tcData := util.CreateTcData(smPolicy.PccRuleIdGenerator, "", medSubComp.FStatus)
		util.SetPccRuleRelatedData(smPolicy.PolicyDecision, pccRule, tcData, &qosData, nil, nil)
		smPolicy.PccRuleIdGenerator++
		if createdRuleIds != nil {
			*createdRuleIds = append(*createdRuleIds, pccRule.PccRuleId)
		}
	} else {
		// update qos
		var qosData models.Pcf_SMPolCtrl_QosData
		for _, qosID := range pccRule.RefQosData {
			qosData = *smPolicy.PolicyDecision.QosDecs[qosID]
			if qosData.Var5qi == var5qi && qosData.Var5qi <= 4 {
				var ul, dl bool
				qosData, ul, dl = updateQosInMedSubComp(smPolicy.PolicyDecision.QosDecs[qosID], medComp, medSubComp)
				if problemDetails := modifyRemainBitRate(smPolicy, &qosData, ul, dl); problemDetails != nil {
					logger.PolicyAuthLog.Error(problemDetails.Detail)
					return nil, problemDetails
				}
				smPolicy.PolicyDecision.QosDecs[qosData.QosId] = &qosData
			}
		}
	}
	smPolicy.PolicyDecision.PccRules[pccRule.PccRuleId] = pccRule
	return pccRule, nil
}

// policyAuthSnapshot captures what a policy-auth request may extend in the stored decision —
// trigger count and both id generators — so a rejected request can undo it (#1181/#1184/#1185).
type policyAuthSnapshot struct {
	triggers      int
	pccRuleIDGen  int32
	packFiltIDGen int32
}

func snapshotPolicyAuth(smPolicy *pcf_context.UeSmPolicyData) policyAuthSnapshot {
	snap := policyAuthSnapshot{
		pccRuleIDGen:  smPolicy.PccRuleIdGenerator,
		packFiltIDGen: smPolicy.PackFiltIdGenerator,
	}
	if decision := smPolicy.PolicyDecision; decision != nil {
		snap.triggers = len(decision.PolicyCtrlReqTriggers)
	}
	return snap
}

// rollbackPolicyAuth undoes a rejected request: releases exactly the rules it created via
// RemovePccRule, truncates PolicyCtrlReqTriggers, rewinds the id generators. Ids come from the
// request, not a rule-set diff — handlers run unlocked, so a diff could delete a peer's rules.
func rollbackPolicyAuth(smPolicy *pcf_context.UeSmPolicyData, snap policyAuthSnapshot, createdRuleIds []string) {
	decision := smPolicy.PolicyDecision
	if decision == nil {
		return
	}
	for _, pccRuleID := range createdRuleIds {
		if _, exist := decision.PccRules[pccRuleID]; !exist {
			continue
		}
		if err := smPolicy.RemovePccRule(pccRuleID, nil); err != nil {
			logger.PolicyAuthLog.Warnf("Roll back PCC rule[%s] added by the rejected request failed: %s",
				pccRuleID, err.Error())
			continue
		}
		logger.PolicyAuthLog.Infof("Roll back PCC rule[%s] added by the rejected request", pccRuleID)
	}
	if len(decision.PolicyCtrlReqTriggers) > snap.triggers {
		decision.PolicyCtrlReqTriggers = decision.PolicyCtrlReqTriggers[:snap.triggers]
	}
	// Never rewind below a still-live id: unlocked peers may own ids above the snapshot.
	if ceiling := livePccRuleIdCeiling(decision); ceiling > snap.pccRuleIDGen {
		smPolicy.PccRuleIdGenerator = ceiling
	} else {
		smPolicy.PccRuleIdGenerator = snap.pccRuleIDGen
	}
	if ceiling := livePackFiltIdCeiling(smPolicy); ceiling > snap.packFiltIDGen {
		smPolicy.PackFiltIdGenerator = ceiling
	} else {
		smPolicy.PackFiltIdGenerator = snap.packFiltIDGen
	}
}

// livePccRuleIdCeiling returns one above the highest "PccRuleId-<n>" still in the decision.
func livePccRuleIdCeiling(decision *models.Pcf_SMPolCtrl_SmPolicyDecision) int32 {
	var highest int32 = -1
	for ruleId := range decision.PccRules {
		if n, err := strconv.Atoi(strings.TrimPrefix(ruleId, "PccRuleId-")); err == nil && int32(n) > highest {
			highest = int32(n)
		}
	}
	return highest + 1
}

// livePackFiltIdCeiling is the PackFiltId counterpart: every allocated id is a PackFiltMapToPccRuleId key.
func livePackFiltIdCeiling(smPolicy *pcf_context.UeSmPolicyData) int32 {
	var highest int32 = -1
	for packFiltId := range smPolicy.PackFiltMapToPccRuleId {
		if n, err := strconv.Atoi(strings.TrimPrefix(packFiltId, "PackFiltId-")); err == nil && int32(n) > highest {
			highest = int32(n)
		}
	}
	return highest + 1
}

// HandlePostAppSessionsContext - Creates a new Individual Application Session Context resource
// Initial provisioning of service information (DONE)
// Gate control (DONE)
// Initial provisioning of sponsored connectivity information (DONE)
// Subscriptions to Service Data Flow QoS notification control (DONE)
// Subscription to Service Data Flow Deactivation (DONE)
// Initial provisioning of traffic routing information (DONE)
// Subscription to resources allocation outcome (DONE)
// Invocation of Multimedia Priority Services (TODO)
// Support of content versioning (TODO)
func (p *Processor) HandlePostAppSessionsContext(
	c *gin.Context,
	appSessionContext models.Pcf_PolAuth_AppSessionContext,
) {
	logger.PolicyAuthLog.Traceln("Handle Create AppSessions")

	response, locationHeader, problemDetails := p.postAppSessCtxProcedure(&appSessionContext)

	if response != nil {
		c.Header("Location", locationHeader)
		c.JSON(http.StatusCreated, response)
		return
	} else if problemDetails != nil {
		c.Set(sbi.IN_PB_DETAILS_CTX_STR, problemDetails.Cause)
		c.JSON(int(problemDetails.Status), problemDetails)
		return
	}
	problemDetails = &models.ProblemDetails{
		Status: http.StatusForbidden,
		Cause:  "UNSPECIFIED",
	}
	c.Set(sbi.IN_PB_DETAILS_CTX_STR, problemDetails.Cause)
	c.JSON(http.StatusForbidden, problemDetails)
}

func (p *Processor) postAppSessCtxProcedure(appSessCtx *models.Pcf_PolAuth_AppSessionContext) (*models.Pcf_PolAuth_AppSessionContext, //nolint:lll
	string, *models.ProblemDetails,
) {
	ascReqData := appSessCtx.AscReqData
	pcfSelf := p.Context()

	// Initial BDT policy indication(the only one which is not related to session)
	if ascReqData.BdtRefId != "" {
		if pd := p.handleBDTPolicyInd(pcfSelf, appSessCtx); pd != nil {
			return nil, "", pd
		}
		appSessID := fmt.Sprintf("BdtRefId-%s", ascReqData.BdtRefId)
		data := pcf_context.AppSessionData{
			AppSessionId:      appSessID,
			AppSessionContext: appSessCtx,
		}
		pcfSelf.AppSessionPool.Store(appSessID, &data)
		locationHeader := util.GetResourceUri(models.Nrf_NFMgmt_ServiceName_NPCF_POLICYAUTHORIZATION, appSessID)
		logger.PolicyAuthLog.Tracef("App Session Id[%s] Create", appSessID)
		return appSessCtx, locationHeader, nil
	}
	if ascReqData.UeIpv4 == "" && ascReqData.UeIpv6 == "" && ascReqData.UeMac == "" {
		problemDetail := util.GetProblemDetail("Ue UeIpv4 and UeIpv6 and UeMac are all empty", util.ERROR_REQUEST_PARAMETERS)
		return nil, "", &problemDetail
	}
	if ascReqData.AfRoutReq != nil && ascReqData.Dnn == "" {
		problemDetail := util.GetProblemDetail("DNN shall be present", util.ERROR_REQUEST_PARAMETERS)
		return nil, "", &problemDetail
	}
	var smPolicy *pcf_context.UeSmPolicyData
	if tempSmPolicy, err := pcfSelf.SessionBinding(ascReqData); err != nil {
		problemDetail := util.GetProblemDetail(fmt.Sprintf("Session Binding failed[%s]",
			err.Error()), util.PDU_SESSION_NOT_AVAILABLE)
		return nil, "", &problemDetail
	} else {
		smPolicy = tempSmPolicy
	}
	logger.PolicyAuthLog.Infof("Session Binding Success - UeIpv4[%s], UeIpv6[%s], UeMac[%s]",
		ascReqData.UeIpv4, ascReqData.UeIpv6, ascReqData.UeMac)
	ue := smPolicy.PcfUe
	updateSMpolicy := false

	smPolicy.ReportsMu.Lock()
	defer smPolicy.ReportsMu.Unlock()
	// Roll back the rules installed below if the request is rejected before the app session owns them.
	policyAuthSnap := snapshotPolicyAuth(smPolicy)
	var createdRuleIds []string
	committed := false
	defer func() {
		if !committed {
			rollbackPolicyAuth(smPolicy, policyAuthSnap, createdRuleIds)
		}
	}()

	var requestSuppFeat openapi.SupportedFeature
	if tempRequestSuppFeat, err := openapi.NewSupportedFeature(ascReqData.SuppFeat); err != nil {
		logger.PolicyAuthLog.Error(err.Error())
	} else {
		requestSuppFeat = tempRequestSuppFeat
	}

	nSuppFeat := pcfSelf.PcfSuppFeats[models.Nrf_NFMgmt_ServiceName_NPCF_POLICYAUTHORIZATION].NegotiateWith(requestSuppFeat).String() //nolint:lll
	// InfluenceOnTrafficRouting = 1 in 29514 &  Traffic Steering Control support = 1 in 29512
	traffRoutSupp := util.CheckSuppFeat(nSuppFeat, 1) && util.CheckSuppFeat(smPolicy.PolicyDecision.SuppFeat, 1)
	relatedPccRuleIds := make(map[string]string)

	if ascReqData.MedComponents != nil {
		// Handle Pcc rules
		// A later allocation can fail after an earlier component updated a reused rule.
		live := &pcf_context.AppSessionData{SmPolicyData: smPolicy, AppSessionContext: appSessCtx}
		smPolicy := live.SmPolicyData
		var staged *pcf_context.AppSessionData
		if mediaMayExhaustPrecedence(smPolicy, ascReqData.MedComponents) {
			staged = stageMediaUpdate(live)
			smPolicy = staged.SmPolicyData
		}
		for _, medComp := range ascReqData.MedComponents {
			var pccRule *models.Pcf_SMPolCtrl_PccRule
			var appID string
			var routeReq *models.Pcf_PolAuth_AfRoutingRequirement
			// TODO: use specific algorithm instead of default, details in subsclause 7.3.3 of TS 29513
			var var5qi int32 = 9
			if medComp.MedType != "" {
				var5qi = util.MediaTypeTo5qiMap[medComp.MedType]
			}

			if medComp.MedSubComps != nil {
				for _, medSubComp := range medComp.MedSubComps {
					if tempPccRule, problemDetail := handleMediaSubComponent(smPolicy,
						&medComp, &medSubComp, var5qi, &createdRuleIds); problemDetail != nil {
						return nil, "", problemDetail
					} else {
						pccRule = tempPccRule
					}
					// Staged rules are published by ownership key. Never overwrite a different rule.
					key := fmt.Sprintf("%d-%d", medComp.MedCompN, medSubComp.FNum)
					if previous, exists := relatedPccRuleIds[key]; staged != nil && exists && previous != pccRule.PccRuleId {
						pd := util.GetProblemDetail("Conflicting media component identifiers", util.ERROR_REQUEST_PARAMETERS)
						return nil, "", &pd
					}
					relatedPccRuleIds[key] = pccRule.PccRuleId
					updateSMpolicy = true
				}
				continue
			} else if medComp.AfAppId != "" {
				appID = medComp.AfAppId
				routeReq = medComp.AfRoutReq
			} else if ascReqData.AfAppId != "" {
				appID = ascReqData.AfAppId
				routeReq = ascReqData.AfRoutReq
			} else {
				problemDetail := util.GetProblemDetail("Media Component needs flows of subComp or afAppId",
					util.REQUESTED_SERVICE_NOT_AUTHORIZED)
				return nil, "", &problemDetail
			}

			// Find pccRule by AfAppId, otherwise create a new pcc rule
			pccRule = util.GetPccRuleByAfAppId(smPolicy.PolicyDecision.PccRules, appID)
			if pccRule == nil {
				precedence, pd := getAvailablePrecedence(smPolicy.PolicyDecision.PccRules)
				if pd != nil {
					return nil, "", pd
				}
				pccRule = util.CreatePccRule(smPolicy.PccRuleIdGenerator, precedence, nil, appID)
				// Set QoS Data
				// TODO: use real arp
				qosData := util.CreateQosData(smPolicy.PccRuleIdGenerator, var5qi, 8)
				if var5qi <= 4 {
					// update Qos Data according to request BitRate
					var ul, dl bool
					qosData, ul, dl = updateQosInMedComp(qosData, &medComp)
					if problemDetails := modifyRemainBitRate(smPolicy, &qosData, ul, dl); problemDetails != nil {
						return nil, "", problemDetails
					}
				}
				util.SetPccRuleRelatedData(smPolicy.PolicyDecision, pccRule, nil, &qosData, nil, nil)
				createdRuleIds = append(createdRuleIds, pccRule.PccRuleId)
				smPolicy.PccRuleIdGenerator++
			} else {
				// update pccRule's qos
				var qosData models.Pcf_SMPolCtrl_QosData
				for _, qosID := range pccRule.RefQosData {
					qosData = *smPolicy.PolicyDecision.QosDecs[qosID]
					if qosData.Var5qi == var5qi && qosData.Var5qi <= 4 {
						var ul, dl bool
						qosData, ul, dl = updateQosInMedComp(*smPolicy.PolicyDecision.QosDecs[qosID], &medComp)
						if problemDetails := modifyRemainBitRate(smPolicy, &qosData, ul, dl); problemDetails != nil {
							return nil, "", problemDetails
						}
						smPolicy.PolicyDecision.QosDecs[qosData.QosId] = &qosData
					}
				}
			}
			// Initial provisioning of traffic routing information
			if traffRoutSupp {
				var pd *models.ProblemDetails
				pccRule, pd = provisioningOfTrafficRoutingInfo(smPolicy, appID, routeReq, medComp.FStatus, &createdRuleIds)
				if pd != nil {
					return nil, "", pd
				}
			}
			key := fmt.Sprintf("%d", medComp.MedCompN)
			if previous, exists := relatedPccRuleIds[key]; staged != nil && exists && previous != pccRule.PccRuleId {
				pd := util.GetProblemDetail("Conflicting media component identifiers", util.ERROR_REQUEST_PARAMETERS)
				return nil, "", &pd
			}
			relatedPccRuleIds[key] = pccRule.PccRuleId
			updateSMpolicy = true
		}
		if staged != nil {
			commitMediaUpdate(live, staged, nil, relatedPccRuleIds, nil)
		}
	} else if ascReqData.AfAppId != "" {
		// Initial provisioning of traffic routing information
		if ascReqData.AfRoutReq != nil && traffRoutSupp {
			logger.PolicyAuthLog.Infof("AF influence on Traffic Routing - AppId[%s]", ascReqData.AfAppId)
			pccRule, pd := provisioningOfTrafficRoutingInfo(smPolicy, ascReqData.AfAppId, ascReqData.AfRoutReq,
				"", &createdRuleIds)
			if pd != nil {
				return nil, "", pd
			}
			key := fmt.Sprintf("appID-%s", ascReqData.AfAppId)
			relatedPccRuleIds[key] = pccRule.PccRuleId
			updateSMpolicy = true
		} else {
			problemDetail := util.GetProblemDetail("Traffic routing not supported", util.REQUESTED_SERVICE_NOT_AUTHORIZED)
			return nil, "", &problemDetail
		}
	} else {
		problemDetail := util.GetProblemDetail("AF Request need AfAppId or Media Component to match Service Data Flow",
			util.ERROR_REQUEST_PARAMETERS)
		return nil, "", &problemDetail
	}

	// Event Subscription
	eventSubs := make(map[models.Pcf_PolAuth_AfEvent]models.Pcf_PolAuth_AfNotifMethod)
	if ascReqData.EvSubsc != nil {
		if pd := validateAniSubscription(ascReqData.EvSubsc.Events, ascReqData.EvSubsc.ReqAnis, nSuppFeat); pd != nil {
			return nil, "", pd
		}
		for _, subs := range ascReqData.EvSubsc.Events {
			if subs.NotifMethod == "" {
				// default value "EVENT_DETECTION"
				subs.NotifMethod = models.Pcf_PolAuth_AfNotifMethod_EVENT_DETECTION
			}
			eventSubs[subs.Event] = subs.NotifMethod
			var trig models.Pcf_SMPolCtrl_PolicyControlRequestTrigger
			switch subs.Event {
			case models.Pcf_PolAuth_AfEvent_ACCESS_TYPE_CHANGE:
				trig = models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_AC_TY_CH
			case models.Pcf_PolAuth_AfEvent_ANI_REPORT:
				// Provisioned after the loop, see handleAniSubscription
				continue
			// case models.Pcf_PolAuth_AfEvent_FAILED_RESOURCES_ALLOCATION:
			// 	// Subscription to Service Data Flow Deactivation
			// 	trig = models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_RES_RELEASE
			case models.Pcf_PolAuth_AfEvent_PLMN_CHG:
				trig = models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_PLMN_CH
			case models.Pcf_PolAuth_AfEvent_QOS_NOTIF:
				// Subscriptions to Service Data Flow QoS notification control
				for _, pccRuleID := range relatedPccRuleIds {
					pccRule := smPolicy.PolicyDecision.PccRules[pccRuleID]
					for _, qosID := range pccRule.RefQosData {
						qosData := smPolicy.PolicyDecision.QosDecs[qosID]
						qosData.Qnc = true
						smPolicy.PolicyDecision.QosDecs[qosID] = qosData
					}
				}
				trig = models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_QOS_NOTIF
			case models.Pcf_PolAuth_AfEvent_SUCCESSFUL_RESOURCES_ALLOCATION:
				// Subscription to resources allocation outcome
				trig = models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_SUCC_RES_ALLO
			case models.Pcf_PolAuth_AfEvent_USAGE_REPORT:
				trig = models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_US_RE
			default:
				logger.PolicyAuthLog.Warn("AF Event is unknown")
				continue
			}
			if !util.CheckPolicyControlReqTrig(smPolicy.PolicyDecision.PolicyCtrlReqTriggers, trig) {
				smPolicy.PolicyDecision.PolicyCtrlReqTriggers = append(smPolicy.PolicyDecision.PolicyCtrlReqTriggers, trig)
				updateSMpolicy = true
			}
		}
	}

	// Initial provisioning of sponsored connectivity information
	if ascReqData.AspId != "" && ascReqData.SponId != "" {
		// SponsoredConnectivity = 2 in 29514 &  SponsoredConnectivity support = 12 in 29512
		supp := util.CheckSuppFeat(nSuppFeat, 2) && util.CheckSuppFeat(smPolicy.PolicyDecision.SuppFeat, 12)
		if !supp {
			problemDetail := util.GetProblemDetail("Sponsored Connectivity not supported", util.REQUESTED_SERVICE_NOT_AUTHORIZED)
			return nil, "", &problemDetail
		}
		if ascReqData.EvSubsc == nil {
			problemDetail := util.GetProblemDetail("Missing evSubsc for sponsored connectivity", util.ERROR_REQUEST_PARAMETERS)
			return nil, "", &problemDetail
		}
		umID := util.GetUmId(ascReqData.AspId, ascReqData.SponId)
		var umData *models.Pcf_SMPolCtrl_UsageMonitoringData
		if tempUmData, err := extractUmData(umID, eventSubs, ascReqData.EvSubsc.UsgThres); err != nil {
			problemDetail := util.GetProblemDetail(err.Error(), util.REQUESTED_SERVICE_NOT_AUTHORIZED)
			return nil, "", &problemDetail
		} else {
			umData = tempUmData
		}
		if err := validateSponsoredUsageMonitoring(smPolicy, ascReqData.SponStatus, umData); err != nil {
			problemDetail := util.GetProblemDetail(err.Error(), util.REQUESTED_SERVICE_NOT_AUTHORIZED)
			return nil, "", &problemDetail
		}
		applySponsoredConnectivityInformation(smPolicy, relatedPccRuleIds, ascReqData.AspId,
			ascReqData.SponId, ascReqData.SponStatus, umData, &updateSMpolicy)
	}

	// Request of access network information
	var reqAnis []models.Pcf_PolAuth_RequiredAccessInfo
	if ascReqData.EvSubsc != nil {
		reqAnis = ascReqData.EvSubsc.ReqAnis
	}
	aniNotSupported := handleAniSubscription(eventSubs, nSuppFeat, smPolicy, reqAnis, relatedPccRuleIds,
		&updateSMpolicy)

	// Allocate App Session Id
	appSessID := ue.AllocUeAppSessionId(pcfSelf)
	appSessCtx.AscRespData = &models.Pcf_PolAuth_AppSessionContextRespData{
		SuppFeat: nSuppFeat,
	}
	// Associate App Session to SMPolicy
	smPolicy.AppSessions[appSessID] = true
	data := pcf_context.AppSessionData{
		AppSessionId:      appSessID,
		AppSessionContext: appSessCtx,
		SmPolicyData:      smPolicy,
	}
	if len(relatedPccRuleIds) > 0 {
		data.RelatedPccRuleIds = relatedPccRuleIds
		data.PccRuleIdMapToCompId = reverseStringMap(relatedPccRuleIds)
	}
	appSessCtx.EvsNotif = &models.Pcf_PolAuth_EventsNotification{}
	// Set Event Subsciption related Data
	if len(eventSubs) > 0 {
		data.Events = eventSubs
		data.EventUri = ascReqData.EvSubsc.NotifUri
		if _, exist := eventSubs[models.Pcf_PolAuth_AfEvent_PLMN_CHG]; exist {
			afNotif := models.Pcf_PolAuth_AfEventNotification{
				Event: models.Pcf_PolAuth_AfEvent_PLMN_CHG,
			}
			appSessCtx.EvsNotif.EvNotifs = append(appSessCtx.EvsNotif.EvNotifs, afNotif)
			plmnID := smPolicy.PolicyContext.ServingNetwork
			if plmnID != nil {
				appSessCtx.EvsNotif.PlmnId = &models.PlmnIdNid{
					Mcc: plmnID.Mcc,
					Mnc: plmnID.Mnc,
				}
			}
		}
		if _, exist := eventSubs[models.Pcf_PolAuth_AfEvent_ACCESS_TYPE_CHANGE]; exist {
			afNotif := models.Pcf_PolAuth_AfEventNotification{
				Event: models.Pcf_PolAuth_AfEvent_ACCESS_TYPE_CHANGE,
			}
			appSessCtx.EvsNotif.EvNotifs = append(appSessCtx.EvsNotif.EvNotifs, afNotif)
			appSessCtx.EvsNotif.AccessType = smPolicy.PolicyContext.AccessType
			appSessCtx.EvsNotif.RatType = smPolicy.PolicyContext.RatType
		}
	}
	if aniNotSupported {
		addAniNotSupported(appSessCtx.EvsNotif)
	}
	if appSessCtx.EvsNotif.EvNotifs == nil {
		appSessCtx.EvsNotif = nil
	}
	pcfSelf.AppSessionPool.Store(appSessID, &data)
	locationHeader := util.GetResourceUri(models.Nrf_NFMgmt_ServiceName_NPCF_POLICYAUTHORIZATION, appSessID)
	logger.PolicyAuthLog.Infof("App Session Id[%s] Create", appSessID)
	// Send Notification to SMF
	allocationDecision := requestRuleAllocationReports(smPolicy.PolicyDecision, &data)
	if updateSMpolicy || allocationDecision != smPolicy.PolicyDecision {
		smPolicyID := fmt.Sprintf("%s-%d", ue.Supi, smPolicy.PolicyContext.PduSessionId)
		notification := models.Pcf_SMPolCtrl_SmPolicyNotification{
			ResourceUri:      util.GetResourceUri(models.Nrf_NFMgmt_ServiceName_NPCF_SMPOLICYCONTROL, smPolicyID),
			SmPolicyDecision: clonePolicyDecision(allocationDecision),
		}
		go p.SendSMPolicyUpdateNotification(smPolicy.PolicyContext.NotificationUri, &notification)
	}
	committed = true
	return appSessCtx, locationHeader, nil
}

// HandleDeleteAppSession - Deletes an existing Individual Application Session Context
func (p *Processor) HandleDeleteAppSessionContext(
	c *gin.Context,
	appSessionId string,
	eventsSubscReqData *models.Pcf_PolAuth_EventsSubscReqData,
) {
	logger.PolicyAuthLog.Infof("Handle Del AppSessions, AppSessionId[%s]", appSessionId)

	pcfSelf := p.Context()
	var appSession *pcf_context.AppSessionData
	if val, ok := pcfSelf.AppSessionPool.Load(appSessionId); ok {
		appSession = val.(*pcf_context.AppSessionData)
	}
	// Deletion requested after the PCF terminated the AF session (subclause 4.2.5.3 in TS29514)
	if appSession != nil && p.deleteTerminatedAppSession(c, appSession, eventsSubscReqData) {
		return
	}
	if appSession == nil || appSession.Deleting() {
		problemDetail := util.GetProblemDetail("can't find app session", util.APPLICATION_SESSION_CONTEXT_NOT_FOUND)
		c.Set(sbi.IN_PB_DETAILS_CTX_STR, problemDetail.Cause)
		c.JSON(int(problemDetail.Status), problemDetail)
		return
	}

	smPolicy := appSession.SmPolicyData
	if smPolicy == nil {
		// BDT-only AppSession / AppSession without SM Policy - nothing to undo on the SM Policy side
		if eventsSubscReqData != nil {
			logger.PolicyAuthLog.Warn("Delete AppSessions does not support with Event Subscription")
		}
		if _, ok := appSession.MarkDeleting(false); !ok {
			problemDetail := util.GetProblemDetail("can't find app session", util.APPLICATION_SESSION_CONTEXT_NOT_FOUND)
			c.Set(sbi.IN_PB_DETAILS_CTX_STR, problemDetail.Cause)
			c.JSON(int(problemDetail.Status), problemDetail)
			return
		}
		pcfSelf.AppSessionPool.Delete(appSessionId)
		logger.PolicyAuthLog.Infof("App Session Id[%s] Del", appSessionId)
		c.Status(http.StatusNoContent)
		return
	}

	// Request and report of access network information (subclause 4.2.4.6 in TS29514)
	evsNotif, waitAni, pd := aniAtDeletion(eventsSubscReqData, negotiatedSuppFeat(appSession.AppSessionContext),
		smPolicy)
	if pd != nil {
		c.Set(sbi.IN_PB_DETAILS_CTX_STR, pd.Cause)
		c.JSON(int(pd.Status), pd)
		return
	}
	aniReport, ok := appSession.MarkDeleting(waitAni)
	if !ok {
		problemDetail := util.GetProblemDetail("can't find app session", util.APPLICATION_SESSION_CONTEXT_NOT_FOUND)
		c.Set(sbi.IN_PB_DETAILS_CTX_STR, problemDetail.Cause)
		c.JSON(int(problemDetail.Status), problemDetail)
		return
	}
	if waitAni {
		evsNotif = p.waitAccessNetworkInfo(appSession, eventsSubscReqData.ReqAnis, aniReport)
	}

	smPolicy.ReportsMu.Lock()
	defer smPolicy.ReportsMu.Unlock()
	// Remove related pcc rule resource
	deletedSmPolicyDec := models.Pcf_SMPolCtrl_SmPolicyDecision{}
	for _, pccRuleID := range appSession.RelatedPccRuleIds {
		if err := smPolicy.RemovePccRule(pccRuleID, &deletedSmPolicyDec); err != nil {
			logger.PolicyAuthLog.Warn(err.Error())
		}
	}

	delete(smPolicy.AppSessions, appSessionId)

	logger.PolicyAuthLog.Infof("App Session Id[%s] Del", appSessionId)

	// TODO: AccUsageReport
	// if appSession.AccUsage != nil {

	// 	resp := models.Pcf_PolAuth_AppSessionContext{
	// 		EvsNotif: &models.Pcf_PolAuth_EventsNotification{
	// 			UsgRep: appSession.AccUsage,
	// 		},
	// 	}
	// 	message.SendHttpResponseMessage(httpChannel, nil, http.StatusOK, resp)
	// } else {
	// }

	pcfSelf.AppSessionPool.Delete(appSessionId)

	smPolicy.ArrangeExistEventSubscription()

	// Notify SMF About Pcc Rule moval
	smPolicyID := fmt.Sprintf("%s-%d", smPolicy.PcfUe.Supi, smPolicy.PolicyContext.PduSessionId)
	notification := models.Pcf_SMPolCtrl_SmPolicyNotification{
		ResourceUri:      util.GetResourceUri(models.Nrf_NFMgmt_ServiceName_NPCF_SMPOLICYCONTROL, smPolicyID),
		SmPolicyDecision: &deletedSmPolicyDec,
	}
	go p.SendSMPolicyUpdateNotification(smPolicy.PolicyContext.NotificationUri, &notification)
	logger.PolicyAuthLog.Tracef("Send SM Policy[%s] Update Notification", smPolicyID)
	if evsNotif != nil {
		evsNotif.EvSubsUri = fmt.Sprintf("%s/events-subscription",
			util.GetResourceUri(models.Nrf_NFMgmt_ServiceName_NPCF_POLICYAUTHORIZATION, appSessionId))
		c.JSON(http.StatusOK, models.Pcf_PolAuth_AppSessionContext{EvsNotif: evsNotif})
		return
	}
	c.Status(http.StatusNoContent)
}

// HandleGetAppSession - Reads an existing Individual Application Session Context
func (p *Processor) HandleGetAppSessionContext(
	c *gin.Context,
	appSessionId string,
) {
	logger.PolicyAuthLog.Infof("Handle Get AppSessions, AppSessionId[%s]", appSessionId)

	pcfSelf := p.Context()

	var appSession *pcf_context.AppSessionData
	if val, ok := pcfSelf.AppSessionPool.Load(appSessionId); ok {
		appSession = val.(*pcf_context.AppSessionData)
	}
	if appSession != nil && appSession.SmPolicyData != nil {
		appSession.SmPolicyData.ReportsMu.Lock()
		defer appSession.SmPolicyData.ReportsMu.Unlock()
	}
	if appSession == nil || appSession.Deleting() {
		problemDetail := util.GetProblemDetail("can't find app session", util.APPLICATION_SESSION_CONTEXT_NOT_FOUND)
		c.Set(sbi.IN_PB_DETAILS_CTX_STR, problemDetail.Cause)
		c.JSON(int(problemDetail.Status), problemDetail)
		return
	}
	logger.PolicyAuthLog.Tracef("App Session Id[%s] Get", appSessionId)
	c.JSON(http.StatusOK, appSession.AppSessionContext)
}

// Clone under ReportsMu so an asynchronous N7 sender never walks maps
// that a subsequent media update can change.
func clonePolicyDecision(decision *models.Pcf_SMPolCtrl_SmPolicyDecision) *models.Pcf_SMPolCtrl_SmPolicyDecision {
	return deepcopy.Copy(decision).(*models.Pcf_SMPolCtrl_SmPolicyDecision)
}

// Stage media changes with the previous rules removed so their flow matches,
// precedence and guaranteed bandwidth can be reused by the replacement.
// Leave AppSessions unset: RemovePccRule must not prune live ownership before
// the entire PATCH is accepted (RFC 5789 §2, TS 29.514 §4.2.3.2).
func stageMediaUpdate(session *pcf_context.AppSessionData) *pcf_context.AppSessionData {
	policy := session.SmPolicyData
	ctx := *session.AppSessionContext
	req := *ctx.AscReqData
	req.MedComponents = maps.Clone(req.MedComponents)
	ctx.AscReqData = &req
	return &pcf_context.AppSessionData{
		AppSessionContext:    &ctx,
		RelatedPccRuleIds:    maps.Clone(session.RelatedPccRuleIds),
		PccRuleIdMapToCompId: maps.Clone(session.PccRuleIdMapToCompId),
		SmPolicyData: &pcf_context.UeSmPolicyData{
			PolicyContext:          policy.PolicyContext,
			PolicyDecision:         clonePolicyDecision(policy.PolicyDecision),
			TrafficInfluence:       deepcopy.Copy(policy.TrafficInfluence).(*pcf_context.TrafficInfluenceState),
			PackFiltMapToPccRuleId: maps.Clone(policy.PackFiltMapToPccRuleId),
			PccRuleIdGenerator:     policy.PccRuleIdGenerator,
			PackFiltIdGenerator:    policy.PackFiltIdGenerator,
			RemainGbrUL:            deepcopy.Copy(policy.RemainGbrUL).(*float64),
			RemainGbrDL:            deepcopy.Copy(policy.RemainGbrDL).(*float64),
		},
	}
}

func commitMediaUpdate(session, staged *pcf_context.AppSessionData,
	updated map[string]*models.Pcf_PolAuth_MediaComponent, replacements map[string]string,
	deleted *models.Pcf_SMPolCtrl_SmPolicyDecision,
) {
	policy, next := session.SmPolicyData, staged.SmPolicyData
	// Apply normal cleanup (including peer ownership and derived TI rules)
	// only now. Never replace the whole decision or peer-owned maps.
	for compN := range updated {
		removeMediaComp(session, compN, deleted)
	}
	for _, id := range replacements {
		rule := next.PolicyDecision.PccRules[id]
		util.SetPccRuleRelatedData(policy.PolicyDecision, rule, nil, nil, nil, nil)
		for _, qosID := range rule.RefQosData {
			qos := next.PolicyDecision.QosDecs[qosID]
			if qos == nil {
				continue
			}
			if policy.PolicyDecision.QosDecs == nil {
				policy.PolicyDecision.QosDecs = make(map[string]*models.Pcf_SMPolCtrl_QosData)
			}
			policy.PolicyDecision.QosDecs[qosID] = qos
		}
		for _, tcID := range rule.RefTcData {
			tc := next.PolicyDecision.TraffContDecs[tcID]
			if tc == nil {
				continue
			}
			if policy.PolicyDecision.TraffContDecs == nil {
				policy.PolicyDecision.TraffContDecs = make(map[string]*models.Pcf_SMPolCtrl_TrafficControlData)
			}
			policy.PolicyDecision.TraffContDecs[tcID] = tc
		}
		for _, flow := range rule.FlowInfos {
			if next.PackFiltMapToPccRuleId[flow.PackFiltId] == id {
				policy.PackFiltMapToPccRuleId[flow.PackFiltId] = id
			}
		}
	}
	policy.PccRuleIdGenerator = next.PccRuleIdGenerator
	policy.PackFiltIdGenerator = next.PackFiltIdGenerator
	if policy.RemainGbrUL != nil {
		*policy.RemainGbrUL = *next.RemainGbrUL
	}
	if policy.RemainGbrDL != nil {
		*policy.RemainGbrDL = *next.RemainGbrDL
	}
}

// HandleModAppSession - Modifies an existing Individual Application Session Context
func (p *Processor) HandleModAppSessionContext(
	c *gin.Context,
	appSessionId string,
	appSessionContextUpdateData models.Pcf_PolAuth_AppSessionContextUpdateData,
) {
	logger.PolicyAuthLog.Infof("Handle Modify AppSessions, AppSessionId[%s]", appSessionId)

	pcfSelf := p.Context()
	var appSession *pcf_context.AppSessionData
	if val, ok := pcfSelf.AppSessionPool.Load(appSessionId); ok {
		appSession = val.(*pcf_context.AppSessionData)
	}
	if appSession != nil && appSession.SmPolicyData != nil && appSessionContextUpdateData.BdtRefId == "" {
		appSession.SmPolicyData.ReportsMu.Lock()
		defer appSession.SmPolicyData.ReportsMu.Unlock()
	}
	if appSession == nil || appSession.Deleting() {
		problemDetail := util.GetProblemDetail("can't find app session", util.APPLICATION_SESSION_CONTEXT_NOT_FOUND)
		c.Set(sbi.IN_PB_DETAILS_CTX_STR, problemDetail.Cause)
		c.JSON((int)(problemDetail.Status), problemDetail)
		return
	}
	appSessCtx := appSession.AppSessionContext
	if appSessionContextUpdateData.BdtRefId != "" {
		appSessCtx.AscReqData.BdtRefId = appSessionContextUpdateData.BdtRefId
		if pd := p.handleBDTPolicyInd(pcfSelf, appSessCtx); pd != nil {
			c.Set(sbi.IN_PB_DETAILS_CTX_STR, pd.Cause)
			c.JSON(int(pd.Status), pd)
			return
		}
		logger.PolicyAuthLog.Tracef("App Session Id[%s] Updated", appSessionId)
		c.JSON(http.StatusOK, appSessCtx)
		return
	}
	smPolicy := appSession.SmPolicyData
	if smPolicy == nil {
		problemDetail := util.GetProblemDetail("Can't find related PDU Session", util.REQUESTED_SERVICE_NOT_AUTHORIZED)
		c.Set(sbi.IN_PB_DETAILS_CTX_STR, problemDetail.Cause)
		c.JSON(int(problemDetail.Status), problemDetail)
		return
	}
	// Validate sponsored connectivity before media processing mutates shared policy state.
	// A rejected update must not leave rules without app-session ownership (issue #1185).
	var umData *models.Pcf_SMPolCtrl_UsageMonitoringData
	if appSessionContextUpdateData.AspId != "" && appSessionContextUpdateData.SponId != "" {
		if appSessionContextUpdateData.EvSubsc == nil {
			problemDetail := util.GetProblemDetail("Missing evSubsc for sponsored connectivity", util.ERROR_REQUEST_PARAMETERS)
			c.Set(sbi.IN_PB_DETAILS_CTX_STR, problemDetail.Cause)
			c.JSON(int(problemDetail.Status), problemDetail)
			return
		}
		sponsoredEvents := make(map[models.Pcf_PolAuth_AfEvent]models.Pcf_PolAuth_AfNotifMethod)
		for _, subscription := range appSessionContextUpdateData.EvSubsc.Events {
			sponsoredEvents[subscription.Event] = subscription.NotifMethod
		}
		umID := util.GetUmId(appSessionContextUpdateData.AspId, appSessionContextUpdateData.SponId)
		if tempUmData, err := extractUmData(umID, sponsoredEvents,
			threshRmToThresh(appSessionContextUpdateData.EvSubsc.UsgThres)); err != nil {
			problemDetail := util.GetProblemDetail(err.Error(), util.REQUESTED_SERVICE_NOT_AUTHORIZED)
			c.Set(sbi.IN_PB_DETAILS_CTX_STR, problemDetail.Cause)
			c.JSON(int(problemDetail.Status), problemDetail)
			return
		} else {
			umData = tempUmData
		}
		if err := validateSponsoredUsageMonitoring(smPolicy, appSessionContextUpdateData.SponStatus, umData); err != nil {
			problemDetail := util.GetProblemDetail(err.Error(), util.REQUESTED_SERVICE_NOT_AUTHORIZED)
			c.Set(sbi.IN_PB_DETAILS_CTX_STR, problemDetail.Cause)
			c.JSON(int(problemDetail.Status), problemDetail)
			return
		}
	}
	// InfluenceOnTrafficRouting = 1 in 29514 &  Traffic Steering Control support = 1 in 29512
	traffRoutSupp := util.CheckSuppFeat(appSessCtx.AscRespData.SuppFeat,
		1) && util.CheckSuppFeat(smPolicy.PolicyDecision.SuppFeat, 1)
	relatedPccRuleIds := make(map[string]string)
	// Event Subscription
	eventSubs := make(map[models.Pcf_PolAuth_AfEvent]models.Pcf_PolAuth_AfNotifMethod)
	updateSMpolicy := false
	deletedMediaRules := models.Pcf_SMPolCtrl_SmPolicyDecision{}
	updatedMedia := make(map[string]*models.Pcf_PolAuth_MediaComponent)

	// Check the remaining rejection paths before publishing any media change.
	if appSessionContextUpdateData.AfRoutReq != nil && traffRoutSupp {
		if appSessionContextUpdateData.AfRoutReq.SpVal == nil {
			problemDetail := util.GetProblemDetail("Field afRoutReq.spVal is nil", util.ERROR_REQUEST_PARAMETERS)
			c.Set(sbi.IN_PB_DETAILS_CTX_STR, problemDetail.Cause)
			c.JSON(int(problemDetail.Status), problemDetail)
			return
		}
	}
	if appSessionContextUpdateData.EvSubsc != nil {
		if pd := validateAniSubscription(appSessionContextUpdateData.EvSubsc.Events,
			appSessionContextUpdateData.EvSubsc.ReqAnis, negotiatedSuppFeat(appSessCtx)); pd != nil {
			c.Set(sbi.IN_PB_DETAILS_CTX_STR, pd.Cause)
			c.JSON(int(pd.Status), pd)
			return
		}
	}

	var staged *pcf_context.AppSessionData
	if len(appSessionContextUpdateData.MedComponents) > 0 {
		staged = stageMediaUpdate(appSession)
		smPolicy := staged.SmPolicyData
		// Remove all superseded flows first; a new flow must not bind to
		// another component's old rule based on map iteration order.
		for compN := range appSessionContextUpdateData.MedComponents {
			removeMediaComp(staged, compN, nil)
		}
		for compN, medCompRm := range appSessionContextUpdateData.MedComponents {
			if medCompRm != nil && medCompRm.AfRoutReq != nil && medCompRm.AfRoutReq.SpVal == nil {
				problemDetail := util.GetProblemDetail("Field afRoutReq.spVal is nil", util.ERROR_REQUEST_PARAMETERS)
				c.Set(sbi.IN_PB_DETAILS_CTX_STR, problemDetail.Cause)
				c.JSON(int(problemDetail.Status), problemDetail)
				return
			}
			medComp := transferMedCompRmToMedComp(medCompRm)
			updatedMedia[compN] = medComp
			if zero.IsZero(medComp) {
				// remove MediaComp(media Comp is null)
				continue
			}
			// modify MediaComp(remove and reinstall again)
			var pccRule *models.Pcf_SMPolCtrl_PccRule
			var appID string
			var routeReq *models.Pcf_PolAuth_AfRoutingRequirement
			// TODO: use specific algorithm instead of default, details in subsclause 7.3.3 of TS 29513
			var var5qi int32 = 9
			if medComp.MedType != "" {
				var5qi = util.MediaTypeTo5qiMap[medComp.MedType]
			}
			if medComp.MedSubComps != nil {
				for _, medSubComp := range medComp.MedSubComps {
					if tempPccRule, problemDetail := handleMediaSubComponent(smPolicy, medComp,
						&medSubComp, var5qi, nil); problemDetail != nil {
						c.Set(sbi.IN_PB_DETAILS_CTX_STR, problemDetail.Cause)
						c.JSON(int(problemDetail.Status), problemDetail)
						return
					} else {
						pccRule = tempPccRule
					}
					key := fmt.Sprintf("%d-%d", medComp.MedCompN, medSubComp.FNum)
					relatedPccRuleIds[key] = pccRule.PccRuleId
					updateSMpolicy = true
				}
				continue
			} else if medComp.AfAppId != "" {
				// if medComp.AfAppId has value -> find pccRule by reqData.AfAppId, otherwise create a new pcc rule
				appID = medComp.AfAppId
				routeReq = medComp.AfRoutReq
			} else if appSessionContextUpdateData.AfAppId != "" {
				appID = appSessionContextUpdateData.AfAppId
				routeReq = medComp.AfRoutReq
			} else {
				problemDetail := util.GetProblemDetail("Media Component needs flows of subComp or afAppId",
					util.REQUESTED_SERVICE_NOT_AUTHORIZED)
				c.Set(sbi.IN_PB_DETAILS_CTX_STR, problemDetail.Cause)
				c.JSON(int(problemDetail.Status), problemDetail)
				return
			}

			pccRule = util.GetPccRuleByAfAppId(smPolicy.PolicyDecision.PccRules, appID)
			if pccRule == nil { // create new pcc rule
				precedence, pd := getAvailablePrecedence(smPolicy.PolicyDecision.PccRules)
				if pd != nil {
					c.Set(sbi.IN_PB_DETAILS_CTX_STR, pd.Cause)
					c.JSON(int(pd.Status), pd)
					return
				}
				pccRule = util.CreatePccRule(smPolicy.PccRuleIdGenerator, precedence, nil, appID)
				// Set QoS Data
				// TODO: use real arp
				qosData := util.CreateQosData(smPolicy.PccRuleIdGenerator, var5qi, 8)
				if var5qi <= 4 {
					// update Qos Data according to request BitRate
					var ul, dl bool
					qosData, ul, dl = updateQosInMedComp(qosData, medComp)
					if problemDetail := modifyRemainBitRate(smPolicy, &qosData, ul, dl); problemDetail != nil {
						c.Set(sbi.IN_PB_DETAILS_CTX_STR, problemDetail.Cause)
						c.JSON(int(problemDetail.Status), problemDetail)
						return
					}
				}
				util.SetPccRuleRelatedData(smPolicy.PolicyDecision, pccRule, nil, &qosData, nil, nil)
				smPolicy.PccRuleIdGenerator++
			} else {
				// update qos
				var qosData models.Pcf_SMPolCtrl_QosData
				for _, qosID := range pccRule.RefQosData {
					qosData = *smPolicy.PolicyDecision.QosDecs[qosID]
					if qosData.Var5qi == var5qi && qosData.Var5qi <= 4 {
						var ul, dl bool
						qosData, ul, dl = updateQosInMedComp(*smPolicy.PolicyDecision.QosDecs[qosID], medComp)
						if problemDetail := modifyRemainBitRate(smPolicy, &qosData, ul, dl); problemDetail != nil {
							c.Set(sbi.IN_PB_DETAILS_CTX_STR, problemDetail.Cause)
							c.JSON(int(problemDetail.Status), problemDetail)
							return
						}
						smPolicy.PolicyDecision.QosDecs[qosData.QosId] = &qosData
					}
				}
			}
			// Modify provisioning of traffic routing information
			if traffRoutSupp {
				var pd *models.ProblemDetails
				pccRule, pd = provisioningOfTrafficRoutingInfo(smPolicy, appID, routeReq, medComp.FStatus, nil)
				if pd != nil {
					c.Set(sbi.IN_PB_DETAILS_CTX_STR, pd.Cause)
					c.JSON(int(pd.Status), pd)
					return
				}
			}
			key := fmt.Sprintf("%d", medComp.MedCompN)
			relatedPccRuleIds[key] = pccRule.PccRuleId
			updateSMpolicy = true
		}
	}

	// Update of traffic routing information
	// TODO: check ascUpdateData.AfAppId with appSessCtx.AscReqData.AfAppId (now ascUpdateData.AfAppId is empty)
	if appSessionContextUpdateData.AfRoutReq != nil && traffRoutSupp {
		logger.PolicyAuthLog.Infof("Update Traffic Routing info - [%+v]", appSessionContextUpdateData.AfRoutReq)
		routeReq := transferAfRoutReqRmToAfRoutReq(appSessionContextUpdateData.AfRoutReq)
		target := smPolicy
		if staged != nil {
			target = staged.SmPolicyData
		}
		pccRule, pd := provisioningOfTrafficRoutingInfo(target, appSessCtx.AscReqData.AfAppId, routeReq, "", nil)
		if pd != nil {
			c.Set(sbi.IN_PB_DETAILS_CTX_STR, pd.Cause)
			c.JSON(int(pd.Status), pd)
			return
		}
		appSessCtx.AscReqData.AfRoutReq = routeReq
		key := fmt.Sprintf("appID-%s", appSessCtx.AscReqData.AfAppId)
		relatedPccRuleIds[key] = pccRule.PccRuleId
		updateSMpolicy = true
	}
	if staged != nil {
		commitMediaUpdate(appSession, staged, updatedMedia, relatedPccRuleIds, &deletedMediaRules)
	}

	// Merge Original PccRuleId and new
	for key, pccRuleID := range appSession.RelatedPccRuleIds {
		relatedPccRuleIds[key] = pccRuleID
	}

	if appSessionContextUpdateData.EvSubsc != nil {
		for _, subs := range appSessionContextUpdateData.EvSubsc.Events {
			if subs.NotifMethod == "" {
				// default value "EVENT_DETECTION"
				subs.NotifMethod = models.Pcf_PolAuth_AfNotifMethod_EVENT_DETECTION
			}
			eventSubs[subs.Event] = subs.NotifMethod
			var trig models.Pcf_SMPolCtrl_PolicyControlRequestTrigger
			switch subs.Event {
			case models.Pcf_PolAuth_AfEvent_ACCESS_TYPE_CHANGE:
				trig = models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_AC_TY_CH
			case models.Pcf_PolAuth_AfEvent_ANI_REPORT:
				// Provisioned after the loop, see handleAniSubscription
				continue
			// case models.Pcf_PolAuth_AfEvent_FAILED_RESOURCES_ALLOCATION:
			// 	// Subscription to Service Data Flow Deactivation
			// 	trig = models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_SUCC_RES_ALLO
			case models.Pcf_PolAuth_AfEvent_PLMN_CHG:
				trig = models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_PLMN_CH
			case models.Pcf_PolAuth_AfEvent_QOS_NOTIF:
				// Subscriptions to Service Data Flow QoS notification control
				for _, pccRuleID := range relatedPccRuleIds {
					pccRule := smPolicy.PolicyDecision.PccRules[pccRuleID]
					for _, qosID := range pccRule.RefQosData {
						qosData := smPolicy.PolicyDecision.QosDecs[qosID]
						qosData.Qnc = true
						smPolicy.PolicyDecision.QosDecs[qosID] = qosData
					}
				}
				trig = models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_QOS_NOTIF
			case models.Pcf_PolAuth_AfEvent_SUCCESSFUL_RESOURCES_ALLOCATION:
				// Subscription to resources allocation outcome
				trig = models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_SUCC_RES_ALLO
			case models.Pcf_PolAuth_AfEvent_USAGE_REPORT:
				trig = models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_US_RE
			default:
				logger.PolicyAuthLog.Warn("AF Event is unknown")
				continue
			}
			if !util.CheckPolicyControlReqTrig(smPolicy.PolicyDecision.PolicyCtrlReqTriggers, trig) {
				smPolicy.PolicyDecision.PolicyCtrlReqTriggers = append(smPolicy.PolicyDecision.PolicyCtrlReqTriggers, trig)
				updateSMpolicy = true
			}
		}
		// update Context
		if appSessCtx.AscReqData.EvSubsc == nil {
			appSessCtx.AscReqData.EvSubsc = new(models.Pcf_PolAuth_EventsSubscReqData)
		}
		appSessCtx.AscReqData.EvSubsc.Events = appSessionContextUpdateData.EvSubsc.Events
		if appSessionContextUpdateData.EvSubsc.NotifUri != "" {
			appSessCtx.AscReqData.EvSubsc.NotifUri = appSessionContextUpdateData.EvSubsc.NotifUri
			appSession.EventUri = appSessionContextUpdateData.EvSubsc.NotifUri
		}
		if appSessionContextUpdateData.EvSubsc.UsgThres != nil {
			appSessCtx.AscReqData.EvSubsc.UsgThres = threshRmToThresh(appSessionContextUpdateData.EvSubsc.UsgThres)
		}
		if appSessionContextUpdateData.EvSubsc.ReqAnis != nil {
			appSessCtx.AscReqData.EvSubsc.ReqAnis = appSessionContextUpdateData.EvSubsc.ReqAnis
		}
	}
	// An omitted evSubsc does not modify the existing subscription (JSON Merge Patch).
	// Keep Events and EventUri too: they drive N7 allocation requests and AF delivery.

	// Modification provisioning of sponsored connectivity information
	if appSessionContextUpdateData.AspId != "" && appSessionContextUpdateData.SponId != "" {
		applySponsoredConnectivityInformation(smPolicy, relatedPccRuleIds, appSessionContextUpdateData.AspId,
			appSessionContextUpdateData.SponId, appSessionContextUpdateData.SponStatus, umData, &updateSMpolicy)
	}

	// Request of access network information
	var reqAnis []models.Pcf_PolAuth_RequiredAccessInfo
	if appSessionContextUpdateData.EvSubsc != nil {
		reqAnis = appSessionContextUpdateData.EvSubsc.ReqAnis
	}
	aniNotSupported := handleAniSubscription(eventSubs, negotiatedSuppFeat(appSessCtx), smPolicy, reqAnis,
		relatedPccRuleIds, &updateSMpolicy)

	if len(relatedPccRuleIds) > 0 {
		appSession.RelatedPccRuleIds = relatedPccRuleIds
		appSession.PccRuleIdMapToCompId = reverseStringMap(relatedPccRuleIds)
	}
	// Keep the replacement so the next update can find and remove its rules too.
	for compN, component := range updatedMedia {
		if component == nil {
			continue
		}
		if appSessCtx.AscReqData.MedComponents == nil {
			appSessCtx.AscReqData.MedComponents = make(map[string]models.Pcf_PolAuth_MediaComponent)
		}
		appSessCtx.AscReqData.MedComponents[compN] = *component
	}
	// Clear only an explicitly null evSubsc, after request validation succeeded.
	if removesEventsSubscription(c) {
		appSession.Events = nil
		appSession.EventUri = ""
		appSessCtx.AscReqData.EvSubsc = nil
	}
	appSessCtx.EvsNotif = &models.Pcf_PolAuth_EventsNotification{}
	// Set Event Subsciption related Data
	if len(eventSubs) > 0 {
		appSession.Events = eventSubs
		if _, exist := eventSubs[models.Pcf_PolAuth_AfEvent_PLMN_CHG]; exist {
			afNotif := models.Pcf_PolAuth_AfEventNotification{
				Event: models.Pcf_PolAuth_AfEvent_PLMN_CHG,
			}
			appSessCtx.EvsNotif.EvNotifs = append(appSessCtx.EvsNotif.EvNotifs, afNotif)
			plmnID := smPolicy.PolicyContext.ServingNetwork
			if plmnID != nil {
				appSessCtx.EvsNotif.PlmnId = &models.PlmnIdNid{
					Mcc: plmnID.Mcc,
					Mnc: plmnID.Mnc,
				}
			}
		}
		if _, exist := eventSubs[models.Pcf_PolAuth_AfEvent_ACCESS_TYPE_CHANGE]; exist {
			afNotif := models.Pcf_PolAuth_AfEventNotification{
				Event: models.Pcf_PolAuth_AfEvent_ACCESS_TYPE_CHANGE,
			}
			appSessCtx.EvsNotif.EvNotifs = append(appSessCtx.EvsNotif.EvNotifs, afNotif)
			appSessCtx.EvsNotif.AccessType = smPolicy.PolicyContext.AccessType
			appSessCtx.EvsNotif.RatType = smPolicy.PolicyContext.RatType
		}
	}
	if aniNotSupported {
		addAniNotSupported(appSessCtx.EvsNotif)
	}
	if appSessCtx.EvsNotif.EvNotifs == nil {
		appSessCtx.EvsNotif = nil
	}

	// TODO: MPS Service
	logger.PolicyAuthLog.Tracef("App Session Id[%s] Updated", appSessionId)

	updateSMpolicy = smPolicy.ArrangeExistEventSubscription() || updateSMpolicy

	// Send Notification to SMF
	allocationDecision := requestRuleAllocationReports(smPolicy.PolicyDecision, appSession)
	if len(deletedMediaRules.PccRules) != 0 {
		// N7 omissions retain existing rules; explicit null entries remove them.
		// Keep those tombstones out of the stored, current policy decision.
		update := *allocationDecision
		update.PccRules = withDeletedPolicyEntries(update.PccRules, deletedMediaRules.PccRules)
		update.Conds = withDeletedPolicyEntries(update.Conds, deletedMediaRules.Conds)
		update.ChgDecs = withDeletedPolicyEntries(update.ChgDecs, deletedMediaRules.ChgDecs)
		update.TraffContDecs = withDeletedPolicyEntries(update.TraffContDecs, deletedMediaRules.TraffContDecs)
		update.UmDecs = withDeletedPolicyEntries(update.UmDecs, deletedMediaRules.UmDecs)
		allocationDecision = &update
		updateSMpolicy = true
	}
	if updateSMpolicy || allocationDecision != smPolicy.PolicyDecision {
		smPolicyID := fmt.Sprintf("%s-%d", smPolicy.PcfUe.Supi, smPolicy.PolicyContext.PduSessionId)
		notification := models.Pcf_SMPolCtrl_SmPolicyNotification{
			ResourceUri:      util.GetResourceUri(models.Nrf_NFMgmt_ServiceName_NPCF_SMPOLICYCONTROL, smPolicyID),
			SmPolicyDecision: clonePolicyDecision(allocationDecision),
		}
		go p.SendSMPolicyUpdateNotification(smPolicy.PolicyContext.NotificationUri, &notification)
		logger.PolicyAuthLog.Tracef("Send SM Policy[%s] Update Notification", smPolicyID)
	}
	c.JSON(http.StatusOK, appSessCtx)
}

// Raw JSON is cached at the HTTP boundary before the generated model loses null presence.
// Accept both the standard ascReqData envelope and the legacy unwrapped parser.
func removesEventsSubscription(c *gin.Context) bool {
	cached, _ := c.Get(gin.BodyBytesKey)
	raw, ok := cached.([]byte)
	if !ok {
		return false
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return false
	}
	if request, wrapped := fields["ascReqData"]; wrapped {
		fields = nil
		if err := json.Unmarshal(request, &fields); err != nil {
			return false
		}
	}
	return bytes.Equal(bytes.TrimSpace(fields["evSubsc"]), []byte("null"))
}

// HandleDeleteEventsSubsc - deletes the Events Subscription subresource
func (p *Processor) HandleDeleteEventsSubscContext(
	c *gin.Context,
	appSessionId string,
) {
	logger.PolicyAuthLog.Tracef("Handle Del AppSessions Events Subsc, AppSessionId[%s]", appSessionId)

	pcfSelf := p.Context()
	var appSession *pcf_context.AppSessionData
	if val, ok := pcfSelf.AppSessionPool.Load(appSessionId); ok {
		appSession = val.(*pcf_context.AppSessionData)
	}
	if appSession != nil && appSession.SmPolicyData != nil {
		appSession.SmPolicyData.ReportsMu.Lock()
		defer appSession.SmPolicyData.ReportsMu.Unlock()
	}
	if appSession == nil || appSession.Deleting() {
		problemDetail := util.GetProblemDetail("can't find app session", util.APPLICATION_SESSION_CONTEXT_NOT_FOUND)
		c.Set(sbi.IN_PB_DETAILS_CTX_STR, problemDetail.Cause)
		c.JSON(int(problemDetail.Status), problemDetail)
		return
	}

	smPolicy := appSession.SmPolicyData
	if smPolicy == nil {
		problemDetail := util.GetProblemDetail("Can't find related PDU Session", util.REQUESTED_SERVICE_NOT_AUTHORIZED)
		c.Set(sbi.IN_PB_DETAILS_CTX_STR, problemDetail.Cause)
		c.JSON(int(problemDetail.Status), problemDetail)
		return
	}

	appSession.Events = nil
	appSession.EventUri = ""
	appSession.AppSessionContext.EvsNotif = nil
	appSession.AppSessionContext.AscReqData.EvSubsc = nil

	logger.PolicyAuthLog.Tracef("App Session Id[%s] Del Events Subsc success", appSessionId)

	// Send Notification to SMF
	if changed := appSession.SmPolicyData.ArrangeExistEventSubscription(); changed {
		smPolicyID := fmt.Sprintf("%s-%d", smPolicy.PcfUe.Supi, smPolicy.PolicyContext.PduSessionId)
		notification := models.Pcf_SMPolCtrl_SmPolicyNotification{
			ResourceUri:      util.GetResourceUri(models.Nrf_NFMgmt_ServiceName_NPCF_SMPOLICYCONTROL, smPolicyID),
			SmPolicyDecision: clonePolicyDecision(smPolicy.PolicyDecision),
		}
		go p.SendSMPolicyUpdateNotification(smPolicy.PolicyContext.NotificationUri, &notification)
		logger.PolicyAuthLog.Tracef("Send SM Policy[%s] Update Notification", smPolicyID)
	}
	c.Status(http.StatusNoContent)
}

// HandleUpdateEventsSubsc - creates or modifies an Events Subscription subresource
func (p *Processor) HandleUpdateEventsSubscContext(
	c *gin.Context,
	appSessionId string,
	eventsSubscReqData models.Pcf_PolAuth_EventsSubscReqData,
) {
	logger.PolicyAuthLog.Tracef("Handle Put AppSessions Events Subsc, AppSessionId[%s]", appSessionId)

	pcfSelf := p.Context()

	var appSession *pcf_context.AppSessionData
	if val, ok := pcfSelf.AppSessionPool.Load(appSessionId); ok {
		appSession = val.(*pcf_context.AppSessionData)
	}
	if appSession != nil && appSession.SmPolicyData != nil {
		appSession.SmPolicyData.ReportsMu.Lock()
		defer appSession.SmPolicyData.ReportsMu.Unlock()
	}
	if appSession == nil || appSession.Deleting() {
		problemDetail := util.GetProblemDetail("can't find app session", util.APPLICATION_SESSION_CONTEXT_NOT_FOUND)
		c.Set(sbi.IN_PB_DETAILS_CTX_STR, problemDetail.Cause)
		c.JSON(int(problemDetail.Status), problemDetail)
		return
	}
	smPolicy := appSession.SmPolicyData
	if smPolicy == nil {
		problemDetail := util.GetProblemDetail("Can't find related PDU Session", util.REQUESTED_SERVICE_NOT_AUTHORIZED)
		c.Set(sbi.IN_PB_DETAILS_CTX_STR, problemDetail.Cause)
		c.JSON(int(problemDetail.Status), problemDetail)
		return
	}
	appSessCtx := appSession.AppSessionContext
	nSuppFeat := negotiatedSuppFeat(appSessCtx)
	if pd := validateAniSubscription(eventsSubscReqData.Events, eventsSubscReqData.ReqAnis, nSuppFeat); pd != nil {
		c.Set(sbi.IN_PB_DETAILS_CTX_STR, pd.Cause)
		c.JSON(int(pd.Status), pd)
		return
	}
	eventSubs := make(map[models.Pcf_PolAuth_AfEvent]models.Pcf_PolAuth_AfNotifMethod)

	updataSmPolicy := false
	created := appSession.Events == nil

	for _, subs := range eventsSubscReqData.Events {
		if subs.NotifMethod == "" {
			// default value "EVENT_DETECTION"
			subs.NotifMethod = models.Pcf_PolAuth_AfNotifMethod_EVENT_DETECTION
		}
		eventSubs[subs.Event] = subs.NotifMethod
		var trig models.Pcf_SMPolCtrl_PolicyControlRequestTrigger
		switch subs.Event {
		case models.Pcf_PolAuth_AfEvent_ACCESS_TYPE_CHANGE:
			trig = models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_AC_TY_CH
		case models.Pcf_PolAuth_AfEvent_ANI_REPORT:
			// Provisioned after the loop, see handleAniSubscription
			continue
		// case models.Pcf_PolAuth_AfEvent_FAILED_RESOURCES_ALLOCATION:
		// 	// Subscription to Service Data Flow Deactivation
		// 	trig = models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_SUCC_RES_ALLO
		case models.Pcf_PolAuth_AfEvent_PLMN_CHG:
			trig = models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_PLMN_CH
		case models.Pcf_PolAuth_AfEvent_QOS_NOTIF:
			// Subscriptions to Service Data Flow QoS notification control
			for _, pccRuleID := range appSession.RelatedPccRuleIds {
				pccRule := smPolicy.PolicyDecision.PccRules[pccRuleID]
				for _, qosID := range pccRule.RefQosData {
					qosData := smPolicy.PolicyDecision.QosDecs[qosID]
					qosData.Qnc = true
					smPolicy.PolicyDecision.QosDecs[qosID] = qosData
				}
			}
			trig = models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_QOS_NOTIF
		case models.Pcf_PolAuth_AfEvent_SUCCESSFUL_RESOURCES_ALLOCATION:
			// Subscription to resources allocation outcome
			trig = models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_SUCC_RES_ALLO
		case models.Pcf_PolAuth_AfEvent_USAGE_REPORT:
			trig = models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_US_RE
		default:
			logger.PolicyAuthLog.Warn("AF Event is unknown")
			continue
		}
		if !util.CheckPolicyControlReqTrig(smPolicy.PolicyDecision.PolicyCtrlReqTriggers, trig) {
			smPolicy.PolicyDecision.PolicyCtrlReqTriggers = append(smPolicy.PolicyDecision.PolicyCtrlReqTriggers, trig)
			updataSmPolicy = true
		}
	}
	aniNotSupported := handleAniSubscription(eventSubs, nSuppFeat, smPolicy, eventsSubscReqData.ReqAnis,
		appSession.RelatedPccRuleIds, &updataSmPolicy)
	// update Context
	if appSessCtx.AscReqData.EvSubsc == nil {
		appSessCtx.AscReqData.EvSubsc = new(models.Pcf_PolAuth_EventsSubscReqData)
	}
	appSessCtx.AscReqData.EvSubsc.Events = eventsSubscReqData.Events
	appSessCtx.AscReqData.EvSubsc.UsgThres = eventsSubscReqData.UsgThres
	appSessCtx.AscReqData.EvSubsc.NotifUri = eventsSubscReqData.NotifUri
	appSessCtx.AscReqData.EvSubsc.ReqAnis = eventsSubscReqData.ReqAnis
	appSessCtx.EvsNotif = nil
	// update app Session
	appSession.EventUri = eventsSubscReqData.NotifUri
	appSession.Events = eventSubs

	appSessCtx.EvsNotif = &models.Pcf_PolAuth_EventsNotification{
		EvSubsUri: eventsSubscReqData.NotifUri,
	}
	// Set Event Subsciption related Data
	if len(eventSubs) > 0 {
		if _, exist := eventSubs[models.Pcf_PolAuth_AfEvent_PLMN_CHG]; exist {
			afNotif := models.Pcf_PolAuth_AfEventNotification{
				Event: models.Pcf_PolAuth_AfEvent_PLMN_CHG,
			}
			appSessCtx.EvsNotif.EvNotifs = append(appSessCtx.EvsNotif.EvNotifs, afNotif)
			plmnID := smPolicy.PolicyContext.ServingNetwork
			if plmnID != nil {
				appSessCtx.EvsNotif.PlmnId = &models.PlmnIdNid{
					Mcc: plmnID.Mcc,
					Mnc: plmnID.Mnc,
				}
			}
		}
		if _, exist := eventSubs[models.Pcf_PolAuth_AfEvent_ACCESS_TYPE_CHANGE]; exist {
			afNotif := models.Pcf_PolAuth_AfEventNotification{
				Event: models.Pcf_PolAuth_AfEvent_ACCESS_TYPE_CHANGE,
			}
			appSessCtx.EvsNotif.EvNotifs = append(appSessCtx.EvsNotif.EvNotifs, afNotif)
			appSessCtx.EvsNotif.AccessType = smPolicy.PolicyContext.AccessType
			appSessCtx.EvsNotif.RatType = smPolicy.PolicyContext.RatType
		}
	}
	if aniNotSupported {
		addAniNotSupported(appSessCtx.EvsNotif)
	}
	if appSessCtx.EvsNotif.EvNotifs == nil {
		appSessCtx.EvsNotif = nil
	}

	resp := models.Pcf_PolAuth_EventsSubscPutData{
		Events:          eventsSubscReqData.Events,
		NotifUri:        eventsSubscReqData.NotifUri,
		ReqQosMonParams: eventsSubscReqData.ReqQosMonParams,
		QosMon:          eventsSubscReqData.QosMon,
		ReqAnis:         eventsSubscReqData.ReqAnis,
		UsgThres:        eventsSubscReqData.UsgThres,
		NotifCorreId:    eventsSubscReqData.NotifCorreId,
		AfAppIds:        eventsSubscReqData.AfAppIds,
		DirectNotifInd:  eventsSubscReqData.DirectNotifInd,
	}
	if appSessCtx.EvsNotif != nil {
		resp.AccessType = appSessCtx.EvsNotif.AccessType
		resp.AnGwAddr = appSessCtx.EvsNotif.AnGwAddr
		resp.EvSubsUri = appSessCtx.EvsNotif.EvSubsUri
		resp.EvNotifs = appSessCtx.EvsNotif.EvNotifs
		resp.FailedResourcAllocReports = appSessCtx.EvsNotif.FailedResourcAllocReports
		resp.NoNetLocSupp = appSessCtx.EvsNotif.NoNetLocSupp
		resp.PlmnId = appSessCtx.EvsNotif.PlmnId
		resp.QncReports = appSessCtx.EvsNotif.QncReports
		resp.RatType = appSessCtx.EvsNotif.RatType
		resp.UsgRep = appSessCtx.EvsNotif.UsgRep
	}

	changed := appSession.SmPolicyData.ArrangeExistEventSubscription()

	// Send Notification to SMF
	allocationDecision := requestRuleAllocationReports(smPolicy.PolicyDecision, appSession)
	if updataSmPolicy || changed || allocationDecision != smPolicy.PolicyDecision {
		smPolicyID := fmt.Sprintf("%s-%d", smPolicy.PcfUe.Supi, smPolicy.PolicyContext.PduSessionId)
		notification := models.Pcf_SMPolCtrl_SmPolicyNotification{
			ResourceUri:      util.GetResourceUri(models.Nrf_NFMgmt_ServiceName_NPCF_SMPOLICYCONTROL, smPolicyID),
			SmPolicyDecision: clonePolicyDecision(allocationDecision),
		}
		go p.SendSMPolicyUpdateNotification(smPolicy.PolicyContext.NotificationUri, &notification)
		logger.PolicyAuthLog.Tracef("Send SM Policy[%s] Update Notification", smPolicyID)
	}
	if created {
		locationHeader := fmt.Sprintf("%s/events-subscription",
			util.GetResourceUri(models.Nrf_NFMgmt_ServiceName_NPCF_POLICYAUTHORIZATION, appSessionId))
		logger.PolicyAuthLog.Tracef("App Session Id[%s] Create Subscription", appSessionId)
		c.Header("Location", locationHeader)
		c.JSON(http.StatusCreated, resp)
	} else if appSessCtx.EvsNotif != nil {
		logger.PolicyAuthLog.Tracef("App Session Id[%s] Modify Subscription", appSessionId)
		c.JSON(http.StatusOK, resp)
	} else {
		logger.PolicyAuthLog.Tracef("App Session Id[%s] Modify Subscription", appSessionId)
		c.Status(http.StatusNoContent)
	}
}

func (p *Processor) SendAppSessionEventNotification(appSession *pcf_context.AppSessionData,
	request models.Pcf_PolAuth_EventsNotification,
) {
	logger.PolicyAuthLog.Tracef("Send App Session Event Notification")
	if appSession == nil {
		logger.PolicyAuthLog.Warnln("Send App Session Event Notification Error[appSession is nil]")
		return
	}
	uri := appSession.EventUri

	if uri != "" {
		request.EvSubsUri = fmt.Sprintf("%s/events-subscription",
			util.GetResourceUri(models.Nrf_NFMgmt_ServiceName_NPCF_POLICYAUTHORIZATION, appSession.AppSessionId))
		client := util.GetNpcfPolicyAuthorizationCallbackClient()
		req := PolAuth.UpdateEventsSubscEventNotificationRequest{
			RequestBody: &request,
		}
		rsp, err := client.EventsSubscriptionDocumentApi.UpdateEventsSubscEventNotification(
			context.Background(), uri, &req)
		if err != nil {
			if rsp == nil {
				logger.PolicyAuthLog.Warnf("Send App Session Event Notification Error")
			} else {
				logger.PolicyAuthLog.Warnf("Send App Session Event Notification Failed[%s]", err.Error())
			}
			return
		} else if rsp == nil {
			logger.PolicyAuthLog.Warnln("Send App Session Event Notification Failed[HTTP Response is nil]")
			return
		}
	}
}

func (p *Processor) SendAppSessionTermination(
	appSession *pcf_context.AppSessionData, request models.Pcf_PolAuth_TerminationInfo,
) {
	logger.PolicyAuthLog.Tracef("Send App Session Termination")
	if appSession == nil {
		logger.PolicyAuthLog.Warnln("Send App Session Termination Error[appSession is nil]")
		return
	}
	if appSession.Deleting() && !appSession.Terminated() {
		// The NF service consumer is already deleting the AF session (TS 29.514 clause 4.2.4).
		logger.PolicyAuthLog.Debugf("App Session Id[%s] is being deleted: no termination requested",
			appSession.AppSessionId)
		return
	}
	uri := appSession.AppSessionContext.AscReqData.NotifUri

	if uri != "" {
		request.ResUri = util.GetResourceUri(models.Nrf_NFMgmt_ServiceName_NPCF_POLICYAUTHORIZATION, appSession.AppSessionId)
		client := util.GetNpcfPolicyAuthorizationCallbackClient()
		req := PolAuth.PostAppSessionsTerminationRequestRequest{
			RequestBody: &request,
		}
		rsp, err := client.ApplicationSessionsCollectionApi.PostAppSessionsTerminationRequest(
			context.Background(), uri, &req)
		if err != nil {
			if rsp != nil {
				logger.PolicyAuthLog.Warnf("Send App Session Termination Error")
			} else {
				logger.PolicyAuthLog.Warnf("Send App Session Termination Failed[%s]", err.Error())
			}
			return
		} else if rsp == nil {
			logger.PolicyAuthLog.Warnln("Send App Session Termination Failed[HTTP Response is nil]")
			return
		}
	}
}

// Handle Create/ Modify Background Data Transfer Policy Indication
func (p *Processor) handleBDTPolicyInd(pcfSelf *pcf_context.PCFContext,
	appSessCtx *models.Pcf_PolAuth_AppSessionContext,
) *models.ProblemDetails {
	req := appSessCtx.AscReqData

	var requestSuppFeat openapi.SupportedFeature
	if tempRequestSuppFeat, err1 := openapi.NewSupportedFeature(req.SuppFeat); err1 != nil {
		logger.PolicyAuthLog.Errorf("Sponsored Connectivity is disabled by AF")
	} else {
		requestSuppFeat = tempRequestSuppFeat
	}
	respData := models.Pcf_PolAuth_AppSessionContextRespData{
		ServAuthInfo: models.Pcf_PolAuth_ServAuthInfo_TP_NOT_KNOWN,
		SuppFeat: pcfSelf.PcfSuppFeats[models.Nrf_NFMgmt_ServiceName_NPCF_POLICYAUTHORIZATION].NegotiateWith(
			requestSuppFeat).String(),
	}

	udrUri := p.getDefaultUdrUri(pcfSelf)
	if udrUri == "" {
		pd := util.GetProblemDetail("can't find any UDR which supported to this PCF", util.ERROR_REQUEST_PARAMETERS)
		return &pd
	}
	resp, pd, err := p.Consumer().GetBdtData(udrUri, req.BdtRefId)
	if err != nil {
		p := util.GetProblemDetail(fmt.Sprintf("UDR Get BdtData error[%s]", err.Error()), util.ERROR_REQUEST_PARAMETERS)
		return &p
	} else if pd != nil {
		if pd.Status == http.StatusNotFound {
			p := util.GetProblemDetail(fmt.Sprintf("UDR Get BdtData fault[%s]", pd.Detail), util.BDT_POLICY_NOT_FOUND)
			return &p
		}
		p := util.GetProblemDetail(fmt.Sprintf("UDR Get BdtData fault[%s]", pd.Detail), util.ERROR_REQUEST_PARAMETERS)
		return &p
	} else if resp == nil {
		p := util.GetProblemDetail("UDR Get BdtData error: returned nil response", util.ERROR_REQUEST_PARAMETERS)
		return &p
	}

	bdtData := resp.Udr_DR_BdtData
	if bdtData.TransPolicy == nil || bdtData.TransPolicy.RecTimeInt == nil {
		errMsg := fmt.Sprintf("UDR BdtData has nil TransPolicy/RecTimeInt for bdtRefId=%s", req.BdtRefId)
		p := util.GetProblemDetail(errMsg, util.ERROR_REQUEST_PARAMETERS)
		return &p
	}

	if bdtData.TransPolicy.RecTimeInt.StartTime.After(time.Now()) {
		respData.ServAuthInfo = models.Pcf_PolAuth_ServAuthInfo_TP_NOT_YET_OCURRED
	} else if bdtData.TransPolicy.RecTimeInt.StopTime.Before(time.Now()) {
		respData.ServAuthInfo = models.Pcf_PolAuth_ServAuthInfo_TP_EXPIRED
	}

	appSessCtx.AscRespData = &respData
	return nil
}

// validateSponsoredUsageMonitoring performs no policy mutations. Disabling sponsorship
// retains the existing behavior of not requiring UMC support.
func validateSponsoredUsageMonitoring(smPolicy *pcf_context.UeSmPolicyData,
	sponStatus models.Pcf_PolAuth_SponsoringStatus, umData *models.Pcf_SMPolCtrl_UsageMonitoringData,
) error {
	if sponStatus != models.Pcf_PolAuth_SponsoringStatus_DISABLED && umData != nil &&
		!util.CheckSuppFeat(smPolicy.PolicyDecision.SuppFeat, 5) { // TS 29.512: UMC, feature 5
		return fmt.Errorf("usage Monitor Control is not supported in SMF")
	}
	return nil
}

// Callers must validateSponsoredUsageMonitoring before applying any changes.
func applySponsoredConnectivityInformation(smPolicy *pcf_context.UeSmPolicyData, relatedPccRuleIds map[string]string,
	aspID, sponID string, sponStatus models.Pcf_PolAuth_SponsoringStatus, umData *models.Pcf_SMPolCtrl_UsageMonitoringData,
	updateSMpolicy *bool,
) {
	if sponStatus == models.Pcf_PolAuth_SponsoringStatus_DISABLED {
		logger.PolicyAuthLog.Debugf("Sponsored Connectivity is disabled by AF")
		umID := util.GetUmId(aspID, sponID)
		for _, pccRuleID := range relatedPccRuleIds {
			pccRule := smPolicy.PolicyDecision.PccRules[pccRuleID]
			for _, chgID := range pccRule.RefChgData {
				// disables sponsoring a service
				chgData := smPolicy.PolicyDecision.ChgDecs[chgID]
				if chgData.AppSvcProvId == aspID && chgData.SponsorId == sponID {
					chgData.SponsorId = ""
					chgData.AppSvcProvId = ""
					chgData.ReportingLevel = models.Pcf_SMPolCtrl_ReportingLevel_SER_ID_LEVEL
					smPolicy.PolicyDecision.ChgDecs[chgID] = chgData
					*updateSMpolicy = true
				}
			}
			if pccRule.RefUmData != nil {
				pccRule.RefUmData = nil
				smPolicy.PolicyDecision.PccRules[pccRuleID] = pccRule
			}
			// disable the usage monitoring
			// TODO: As a result, PCF gets the accumulated usage of the sponsored data connectivity
			delete(smPolicy.PolicyDecision.UmDecs, umID)
		}
	} else {
		chgIDUsed := false
		chgID := util.GetChgId(smPolicy.ChargingIdGenerator)
		for _, pccRuleID := range relatedPccRuleIds {
			pccRule := smPolicy.PolicyDecision.PccRules[pccRuleID]
			chgData := models.Pcf_SMPolCtrl_ChargingData{
				ChgId: chgID,
			}
			if pccRule.RefChgData != nil {
				chgID := pccRule.RefChgData[0]
				chgData = *smPolicy.PolicyDecision.ChgDecs[chgID]
			} else {
				chgIDUsed = true
			}
			// TODO: PCF, based on operator policies, shall check whether it is required to
			// validate the sponsored connectivity data.
			// If it is required, it shall perform the authorizations based on sponsored data connectivity profiles.
			// If the authorization fails, the PCF shall send HTTP "403 Forbidden" with the "cause" attribute set to
			// "UNAUTHORIZED_SPONSORED_DATA_CONNECTIVITY"
			pccRule.RefChgData = []string{chgData.ChgId}
			chgData.ReportingLevel = models.Pcf_SMPolCtrl_ReportingLevel_SPON_CON_LEVEL
			chgData.SponsorId = sponID
			chgData.AppSvcProvId = aspID
			if umData != nil {
				pccRule.RefUmData = []string{umData.UmId}
			}
			util.SetPccRuleRelatedData(smPolicy.PolicyDecision, pccRule, nil, nil, &chgData, umData)
			*updateSMpolicy = true
		}
		if chgIDUsed {
			smPolicy.ChargingIdGenerator++
		}
		// TODO: handling UE is roaming in VPLMN case
	}
}

// Only stage POST batches large enough to risk exhausting the local AF range.
func mediaMayExhaustPrecedence(policy *pcf_context.UeSmPolicyData,
	components map[string]models.Pcf_PolAuth_MediaComponent,
) bool {
	count := 0
	for _, component := range components {
		count += max(1, len(component.MedSubComps))
	}
	return count > 1 && len(policy.PolicyDecision.PccRules)+count > int(Precedence_Maximum-Precedence_Initial)
}

// Append after the highest AF-range value when possible, then reuse gaps.
// The default path (255) and values outside the local pool are never allocated.
func getAvailablePrecedence(rules map[string]*models.Pcf_SMPolCtrl_PccRule) (int32, *models.ProblemDetails) {
	var used [Precedence_Default_path]bool
	highest := Precedence_Initial
	for _, rule := range rules {
		if rule == nil || rule.Precedence <= Precedence_Initial || rule.Precedence > Precedence_Maximum {
			continue
		}
		used[rule.Precedence] = true
		highest = max(highest, rule.Precedence)
	}
	if highest < Precedence_Maximum {
		return highest + 1, nil
	}
	for value := Precedence_Initial + 1; value <= Precedence_Maximum; value++ {
		if !used[value] {
			return value, nil
		}
	}
	pd := util.GetProblemDetail("No available PCC rule precedence", util.REQUESTED_SERVICE_NOT_AUTHORIZED)
	return 0, &pd
}

/*
func getFlowInfos(comp models.Pcf_PolAuth_MediaComponent) (flows []models.Pcf_SMPolCtrl_FlowInformation, err error) {
	for _, subComp := range comp.MedSubComps {
		if subComp.EthfDescs != nil {
			return nil, fmt.Errorf("flow Description with Mac Address does not support")
		}
		fStatus := subComp.FStatus
		if subComp.FlowUsage == models.Pcf_PolAuth_FlowUsage_RTCP {
			fStatus = models.Pcf_PolAuth_FlowStatus_ENABLED
		} else if fStatus == "" {
			fStatus = comp.FStatus
		}
		if fStatus == models.Pcf_PolAuth_FlowStatus_REMOVED {
			continue
		}
		// gate control
		statusUsage := map[models.Pcf_SMPolCtrl_FlowDirection]bool{
			models.Pcf_SMPolCtrl_FlowDirection_UPLINK:   true,
			models.Pcf_SMPolCtrl_FlowDirection_DOWNLINK: true,
		}
		switch fStatus {
		case models.Pcf_PolAuth_FlowStatus_ENABLED_UPLINK:
			statusUsage[models.Pcf_SMPolCtrl_FlowDirection_DOWNLINK] = false
		case models.Pcf_PolAuth_FlowStatus_ENABLED_DOWNLINK:
			statusUsage[models.Pcf_SMPolCtrl_FlowDirection_UPLINK] = false
		case models.Pcf_PolAuth_FlowStatus_DISABLED:
			statusUsage[models.Pcf_SMPolCtrl_FlowDirection_DOWNLINK] = false
			statusUsage[models.Pcf_SMPolCtrl_FlowDirection_UPLINK] = false
		}
		for _, desc := range subComp.FDescs {
			flowDesc, flowDir, err := flowDescFromN5toN7(desc)
			if err != nil {
				return nil, err
			}
			flowInfo := models.Pcf_SMPolCtrl_FlowInformation{
				FlowDescription:   flowDesc,
				FlowDirection:     models.Pcf_SMPolCtrl_FlowDirectionRm(flowDir),
				PacketFilterUsage: statusUsage[flowDir],
				TosTrafficClass:   subComp.TosTrCl,
			}
			flows = append(flows, flowInfo)
		}
	}
	return
}
*/

func getFlowInfos(subComp *models.Pcf_PolAuth_MediaSubComponent) ([]models.Pcf_SMPolCtrl_FlowInformation, error) {
	var flows []models.Pcf_SMPolCtrl_FlowInformation
	if subComp.EthfDescs != nil {
		return nil, fmt.Errorf("flow Description with Mac Address does not support")
	}
	fStatus := subComp.FStatus
	if subComp.FlowUsage == models.Pcf_PolAuth_FlowUsage_RTCP {
		fStatus = models.Pcf_PolAuth_FlowStatus_ENABLED
	}
	if fStatus == models.Pcf_PolAuth_FlowStatus_REMOVED {
		return nil, nil
	}
	// gate control
	statusUsage := map[models.Pcf_SMPolCtrl_FlowDirection]bool{
		models.Pcf_SMPolCtrl_FlowDirection_UPLINK:   true,
		models.Pcf_SMPolCtrl_FlowDirection_DOWNLINK: true,
	}
	switch fStatus {
	case models.Pcf_PolAuth_FlowStatus_ENABLED_UPLINK:
		statusUsage[models.Pcf_SMPolCtrl_FlowDirection_DOWNLINK] = false
	case models.Pcf_PolAuth_FlowStatus_ENABLED_DOWNLINK:
		statusUsage[models.Pcf_SMPolCtrl_FlowDirection_UPLINK] = false
	case models.Pcf_PolAuth_FlowStatus_DISABLED:
		statusUsage[models.Pcf_SMPolCtrl_FlowDirection_DOWNLINK] = false
		statusUsage[models.Pcf_SMPolCtrl_FlowDirection_UPLINK] = false
	}
	for _, desc := range subComp.FDescs {
		flowDesc, flowDir, err := flowDescFromN5toN7(desc)
		if err != nil {
			return nil, err
		}
		flowInfo := models.Pcf_SMPolCtrl_FlowInformation{
			FlowDescription:   flowDesc,
			FlowDirection:     models.Pcf_SMPolCtrl_FlowDirectionRm(flowDir),
			PacketFilterUsage: statusUsage[flowDir],
			TosTrafficClass:   subComp.TosTrCl,
		}
		flows = append(flows, flowInfo)
	}
	return flows, nil
}

func flowDescFromN5toN7(n5Flow string) (string, models.Pcf_SMPolCtrl_FlowDirection, error) {
	fields := strings.Fields(n5Flow)
	if len(fields) < 2 || fields[0] != "permit" {
		return "", "", fmt.Errorf("invalid flow description %q", n5Flow)
	}
	var direction models.Pcf_SMPolCtrl_FlowDirection
	switch fields[1] {
	case "out":
		direction = models.Pcf_SMPolCtrl_FlowDirection_DOWNLINK
	case "in":
		direction = models.Pcf_SMPolCtrl_FlowDirection_UPLINK
	case "inout":
		direction = models.Pcf_SMPolCtrl_FlowDirection_BIDIRECTIONAL
	default:
		return "", "", fmt.Errorf("invalid flow description %q", n5Flow)
	}
	fields[1] = "out"
	rule, err := flowdesc.Decode(strings.Join(fields, " "))
	if err != nil {
		return "", "", err
	}
	// N7 flow descriptions use downlink orientation even for uplink-only
	// filters. The UPF reverses addresses and ports for an ACCESS PDR
	// (TS 29.244 clause 5.2.1A.2A).
	if direction == models.Pcf_SMPolCtrl_FlowDirection_UPLINK {
		rule.Src, rule.Dst = rule.Dst, rule.Src
		rule.SrcPorts, rule.DstPorts = rule.DstPorts, rule.SrcPorts
	}
	n7Flow, err := flowdesc.Encode(rule)
	return n7Flow, direction, err
}

func updateQosInMedComp(qosData models.Pcf_SMPolCtrl_QosData, comp *models.Pcf_PolAuth_MediaComponent) (models.Pcf_SMPolCtrl_QosData, //nolint:lll
	bool, bool,
) {
	var dlExist bool
	var ulExist bool
	updatedQosData := qosData
	if comp.FStatus == models.Pcf_PolAuth_FlowStatus_REMOVED {
		updatedQosData.MaxbrDl = ""
		updatedQosData.MaxbrUl = ""
		return updatedQosData, ulExist, dlExist
	}
	maxBwUl := 0.0
	maxBwDl := 0.0
	minBwUl := 0.0
	minBwDl := 0.0
	for _, subsComp := range comp.MedSubComps {
		for _, flow := range subsComp.FDescs {
			_, dir, err := flowDescFromN5toN7(flow)
			if err != nil {
				logger.PolicyAuthLog.Errorf(
					"flowDescFromN5toN7 error in updateQosInMedComp: %+v", err)
			}
			both := false
			if dir == models.Pcf_SMPolCtrl_FlowDirection_BIDIRECTIONAL {
				both = true
			}
			if subsComp.FlowUsage != models.Pcf_PolAuth_FlowUsage_RTCP {
				// not RTCP
				if both || dir == models.Pcf_SMPolCtrl_FlowDirection_UPLINK {
					ulExist = true
					if comp.MarBwUl != "" {
						bwUl, err := pcf_context.ConvertBitRateToKbps(comp.MarBwUl)
						if err != nil {
							logger.PolicyAuthLog.Errorf(
								"pcf_context ConvertBitRateToKbps error in updateQosInMedComp: %+v", err)
						}
						maxBwUl += bwUl
					}
					if comp.MirBwUl != "" {
						bwUl, err := pcf_context.ConvertBitRateToKbps(comp.MirBwUl)
						if err != nil {
							logger.PolicyAuthLog.Errorf(
								"pcf_context ConvertBitRateToKbps error in updateQosInMedComp: %+v", err)
						}
						minBwUl += bwUl
					}
				}
				if both || dir == models.Pcf_SMPolCtrl_FlowDirection_DOWNLINK {
					dlExist = true
					if comp.MarBwDl != "" {
						bwDl, err := pcf_context.ConvertBitRateToKbps(comp.MarBwDl)
						if err != nil {
							logger.PolicyAuthLog.Errorf(
								"pcf_context ConvertBitRateToKbps error in updateQosInMedComp: %+v", err)
						}
						maxBwDl += bwDl
					}
					if comp.MirBwDl != "" {
						bwDl, err := pcf_context.ConvertBitRateToKbps(comp.MirBwDl)
						if err != nil {
							logger.PolicyAuthLog.Errorf(
								"pcf_context ConvertBitRateToKbps error in updateQosInMedComp: %+v", err)
						}
						minBwDl += bwDl
					}
				}
			} else {
				if both || dir == models.Pcf_SMPolCtrl_FlowDirection_UPLINK {
					ulExist = true
					if subsComp.MarBwUl != "" {
						bwUl, err := pcf_context.ConvertBitRateToKbps(subsComp.MarBwUl)
						if err != nil {
							logger.PolicyAuthLog.Errorf(
								"pcf_context ConvertBitRateToKbps error in updateQosInMedComp: %+v", err)
						}
						maxBwUl += bwUl
					} else if comp.MarBwUl != "" {
						bwUl, err := pcf_context.ConvertBitRateToKbps(comp.MarBwUl)
						if err != nil {
							logger.PolicyAuthLog.Errorf(
								"pcf_context ConvertBitRateToKbps error in updateQosInMedComp: %+v", err)
						}
						maxBwUl += (0.05 * bwUl)
					}
				}
				if both || dir == models.Pcf_SMPolCtrl_FlowDirection_DOWNLINK {
					dlExist = true
					if subsComp.MarBwDl != "" {
						bwDl, err := pcf_context.ConvertBitRateToKbps(subsComp.MarBwDl)
						if err != nil {
							logger.PolicyAuthLog.Errorf(
								"pcf_context ConvertBitRateToKbps error in updateQosInMedComp: %+v", err)
						}
						maxBwDl += bwDl
					} else if comp.MarBwDl != "" {
						bwDl, err := pcf_context.ConvertBitRateToKbps(comp.MarBwDl)
						if err != nil {
							logger.PolicyAuthLog.Errorf(
								"pcf_context ConvertBitRateToKbps error in updateQosInMedComp: %+v", err)
						}
						maxBwDl += (0.05 * bwDl)
					}
				}
			}
		}
	}
	// update Downlink MBR
	if maxBwDl == 0.0 {
		updatedQosData.MaxbrDl = comp.MarBwDl
	} else {
		updatedQosData.MaxbrDl = pcf_context.ConvertBitRateToString(maxBwDl)
	}
	// update Uplink MBR
	if maxBwUl == 0.0 {
		updatedQosData.MaxbrUl = comp.MarBwUl
	} else {
		updatedQosData.MaxbrUl = pcf_context.ConvertBitRateToString(maxBwUl)
	}
	// if gbr == 0 then assign gbr = mbr

	// update Downlink GBR
	if minBwDl != 0.0 {
		updatedQosData.GbrDl = pcf_context.ConvertBitRateToString(minBwDl)
	}
	// update Uplink GBR
	if minBwUl != 0.0 {
		updatedQosData.GbrUl = pcf_context.ConvertBitRateToString(minBwUl)
	}
	return updatedQosData, ulExist, dlExist
}

func updateQosInMedSubComp(qosData *models.Pcf_SMPolCtrl_QosData, comp *models.Pcf_PolAuth_MediaComponent,
	subsComp *models.Pcf_PolAuth_MediaSubComponent,
) (updatedQosData models.Pcf_SMPolCtrl_QosData, ulExist, dlExist bool) {
	updatedQosData = *qosData
	if comp.FStatus == models.Pcf_PolAuth_FlowStatus_REMOVED {
		updatedQosData.MaxbrDl = ""
		updatedQosData.MaxbrUl = ""
		return updatedQosData, ulExist, dlExist
	}
	maxBwUl := 0.0
	maxBwDl := 0.0
	minBwUl := 0.0
	minBwDl := 0.0
	for _, flow := range subsComp.FDescs {
		_, dir, err := flowDescFromN5toN7(flow)
		if err != nil {
			logger.PolicyAuthLog.Errorf(
				"flowDescFromN5toN7 error in updateQosInMedSubComp: %+v", err)
		}
		both := false
		if dir == models.Pcf_SMPolCtrl_FlowDirection_BIDIRECTIONAL {
			both = true
		}
		if subsComp.FlowUsage != models.Pcf_PolAuth_FlowUsage_RTCP {
			// not RTCP
			if both || dir == models.Pcf_SMPolCtrl_FlowDirection_UPLINK {
				ulExist = true
				if comp.MarBwUl != "" {
					bwUl, err := pcf_context.ConvertBitRateToKbps(comp.MarBwUl)
					if err != nil {
						logger.PolicyAuthLog.Errorf(
							"pcf_context ConvertBitRateToKbps error in updateQosInMedSubComp: %+v", err)
					}
					maxBwUl += bwUl
				}
				if comp.MirBwUl != "" {
					bwUl, err := pcf_context.ConvertBitRateToKbps(comp.MirBwUl)
					if err != nil {
						logger.PolicyAuthLog.Errorf(
							"pcf_context ConvertBitRateToKbps error in updateQosInMedSubComp: %+v", err)
					}
					minBwUl += bwUl
				}
			}
			if both || dir == models.Pcf_SMPolCtrl_FlowDirection_DOWNLINK {
				dlExist = true
				if comp.MarBwDl != "" {
					bwDl, err := pcf_context.ConvertBitRateToKbps(comp.MarBwDl)
					if err != nil {
						logger.PolicyAuthLog.Errorf(
							"pcf_context ConvertBitRateToKbps error in updateQosInMedSubComp: %+v", err)
					}
					maxBwDl += bwDl
				}
				if comp.MirBwDl != "" {
					bwDl, err := pcf_context.ConvertBitRateToKbps(comp.MirBwDl)
					if err != nil {
						logger.PolicyAuthLog.Errorf(
							"pcf_context ConvertBitRateToKbps error in updateQosInMedSubComp: %+v", err)
					}
					minBwDl += bwDl
				}
			}
		} else {
			if both || dir == models.Pcf_SMPolCtrl_FlowDirection_UPLINK {
				ulExist = true
				if subsComp.MarBwUl != "" {
					bwUl, err := pcf_context.ConvertBitRateToKbps(subsComp.MarBwUl)
					if err != nil {
						logger.PolicyAuthLog.Errorf(
							"pcf_context ConvertBitRateToKbps error in updateQosInMedSubComp: %+v", err)
					}
					maxBwUl += bwUl
				} else if comp.MarBwUl != "" {
					bwUl, err := pcf_context.ConvertBitRateToKbps(comp.MarBwUl)
					if err != nil {
						logger.PolicyAuthLog.Errorf(
							"pcf_context ConvertBitRateToKbps error in updateQosInMedSubComp: %+v", err)
					}
					maxBwUl += (0.05 * bwUl)
				}
			}
			if both || dir == models.Pcf_SMPolCtrl_FlowDirection_DOWNLINK {
				dlExist = true
				if subsComp.MarBwDl != "" {
					bwDl, err := pcf_context.ConvertBitRateToKbps(subsComp.MarBwDl)
					if err != nil {
						logger.PolicyAuthLog.Errorf(
							"pcf_context ConvertBitRateToKbps error in updateQosInMedSubComp: %+v", err)
					}
					maxBwDl += bwDl
				} else if comp.MarBwDl != "" {
					bwDl, err := pcf_context.ConvertBitRateToKbps(comp.MarBwDl)
					if err != nil {
						logger.PolicyAuthLog.Errorf(
							"pcf_context ConvertBitRateToKbps error in updateQosInMedSubComp: %+v", err)
					}
					maxBwDl += (0.05 * bwDl)
				}
			}
		}
	}

	// update Downlink MBR
	if maxBwDl == 0.0 {
		updatedQosData.MaxbrDl = comp.MarBwDl
	} else {
		updatedQosData.MaxbrDl = pcf_context.ConvertBitRateToString(maxBwDl)
	}
	// update Uplink MBR
	if maxBwUl == 0.0 {
		updatedQosData.MaxbrUl = comp.MarBwUl
	} else {
		updatedQosData.MaxbrUl = pcf_context.ConvertBitRateToString(maxBwUl)
	}
	// if gbr == 0 then assign gbr = mbr
	// update Downlink GBR
	if minBwDl != 0.0 {
		updatedQosData.GbrDl = pcf_context.ConvertBitRateToString(minBwDl)
	}
	// update Uplink GBR
	if minBwUl != 0.0 {
		updatedQosData.GbrUl = pcf_context.ConvertBitRateToString(minBwUl)
	}
	return updatedQosData, ulExist, dlExist
}

func removeMediaComp(appSession *pcf_context.AppSessionData, compN string,
	deleted *models.Pcf_SMPolCtrl_SmPolicyDecision,
) {
	idMaps := appSession.RelatedPccRuleIds
	smPolicy := appSession.SmPolicyData
	if idMaps != nil {
		if appSession.AppSessionContext.AscReqData.MedComponents == nil {
			return
		}
		comp, exist := appSession.AppSessionContext.AscReqData.MedComponents[compN]
		if !exist {
			return
		}
		if comp.MedSubComps != nil {
			for fNum := range comp.MedSubComps {
				key := fmt.Sprintf("%s-%s", compN, fNum)
				pccRuleID := idMaps[key]
				err := smPolicy.RemovePccRule(pccRuleID, deleted)
				if err != nil {
					logger.PolicyAuthLog.Warn(err.Error())
				}
				delete(appSession.RelatedPccRuleIds, key)
				delete(appSession.PccRuleIdMapToCompId, pccRuleID)
			}
		} else {
			pccRuleID := idMaps[compN]
			err := smPolicy.RemovePccRule(pccRuleID, deleted)
			if err != nil {
				logger.PolicyAuthLog.Warn(err.Error())
			}
			delete(appSession.RelatedPccRuleIds, compN)
			delete(appSession.PccRuleIdMapToCompId, pccRuleID)
		}
		delete(appSession.AppSessionContext.AscReqData.MedComponents, compN)
	}
}

// A current entry wins if a removed identifier was reused by the same update.
func withDeletedPolicyEntries[T any](current, deleted map[string]*T) map[string]*T {
	if len(deleted) == 0 {
		return current
	}
	result := make(map[string]*T, len(current)+len(deleted))
	for id, entry := range current {
		result[id] = entry
	}
	for id := range deleted {
		if _, exists := current[id]; !exists {
			result[id] = nil
		}
	}
	return result
}

// func removeMediaSubComp(appSession *pcf_context.AppSessionData, compN, fNum string) {
// 	key := fmt.Sprintf("%s-%s", compN, fNum)
// 	idMaps := appSession.RelatedPccRuleIds
// 	smPolicy := appSession.SmPolicyData
// 	if idMaps != nil {
// 		if appSession.AppSessionContext.AscReqData.MedComponents == nil {
// 			return
// 		}
// 		if comp, exist := appSession.AppSessionContext.AscReqData.MedComponents[compN]; exist {
// 			pccRuleID := idMaps[key]
// 			smPolicy.RemovePccRule(pccRuleID, nil)
// 			delete(appSession.RelatedPccRuleIds, key)
// 			delete(comp.MedSubComps, fNum)
// 			appSession.AppSessionContext.AscReqData.MedComponents[compN] = comp
// 		}
// 	}
// 	return
// }

func threshRmToThresh(threshrm *models.Nef_UsageThresholdRm) *models.Nef_UsageThreshold {
	if threshrm == nil {
		return nil
	}
	return &models.Nef_UsageThreshold{
		Duration:       threshrm.Duration,
		TotalVolume:    threshrm.TotalVolume,
		DownlinkVolume: threshrm.DownlinkVolume,
		UplinkVolume:   threshrm.UplinkVolume,
	}
}

func extractUmData(umID string, eventSubs map[models.Pcf_PolAuth_AfEvent]models.Pcf_PolAuth_AfNotifMethod,
	threshold *models.Nef_UsageThreshold,
) (umData *models.Pcf_SMPolCtrl_UsageMonitoringData, err error) {
	if _, umExist := eventSubs[models.Pcf_PolAuth_AfEvent_USAGE_REPORT]; umExist {
		if threshold == nil {
			return nil, fmt.Errorf("usageThreshold is nil in USAGE REPORT Subscription")
		} else {
			tmp := util.CreateUmData(umID, *threshold)
			umData = &tmp
		}
	}
	return
}

func modifyRemainBitRate(smPolicy *pcf_context.UeSmPolicyData, qosData *models.Pcf_SMPolCtrl_QosData,
	ulExist, dlExist bool,
) *models.ProblemDetails {
	// if request GBR == 0, qos GBR = MBR
	// if request GBR > remain GBR, qos GBR = remain GBR
	if ulExist {
		if qosData.GbrUl == "" {
			// err = pcf_context.DecreaseRamainBitRate(smPolicy.RemainGbrUL, qosData.MaxbrUl)
			if err := pcf_context.DecreaseRamainBitRate(smPolicy.RemainGbrUL, qosData.MaxbrUl); err != nil {
				qosData.GbrUl = pcf_context.DecreaseRamainBitRateToZero(smPolicy.RemainGbrUL)
			} else {
				qosData.GbrUl = qosData.MaxbrUl
			}
		} else {
			// err = pcf_context.DecreaseRamainBitRate(smPolicy.RemainGbrUL, qosData.GbrUl)
			if err := pcf_context.DecreaseRamainBitRate(smPolicy.RemainGbrUL, qosData.GbrUl); err != nil {
				problemDetail := util.GetProblemDetail(err.Error(), util.REQUESTED_SERVICE_NOT_AUTHORIZED)
				// sendProblemDetail(httpChannel, err.Error(), util.REQUESTED_SERVICE_NOT_AUTHORIZED)
				return &problemDetail
			}
		}
	}
	if dlExist {
		if qosData.GbrDl == "" {
			// err = pcf_context.DecreaseRamainBitRate(smPolicy.RemainGbrDL, qosData.MaxbrDl)
			if err := pcf_context.DecreaseRamainBitRate(smPolicy.RemainGbrDL, qosData.MaxbrDl); err != nil {
				qosData.GbrDl = pcf_context.DecreaseRamainBitRateToZero(smPolicy.RemainGbrDL)
			} else {
				qosData.GbrDl = qosData.MaxbrDl
			}
		} else {
			// err = pcf_context.DecreaseRamainBitRate(smPolicy.RemainGbrDL, qosData.GbrDl)
			if err := pcf_context.DecreaseRamainBitRate(smPolicy.RemainGbrDL, qosData.GbrDl); err != nil {
				// if Policy failed, revert remain GBR to original GBR
				pcf_context.IncreaseRamainBitRate(smPolicy.RemainGbrUL, qosData.GbrUl)
				problemDetail := util.GetProblemDetail(err.Error(), util.REQUESTED_SERVICE_NOT_AUTHORIZED)
				// sendProblemDetail(httpChannel, err.Error(), util.REQUESTED_SERVICE_NOT_AUTHORIZED)
				return &problemDetail
			}
		}
	}
	return nil
}

// createdRuleIds: same contract as handleMediaSubComponent.
func provisioningOfTrafficRoutingInfo(smPolicy *pcf_context.UeSmPolicyData, appID string,
	routeReq *models.Pcf_PolAuth_AfRoutingRequirement, fStatus models.Pcf_PolAuth_FlowStatus,
	createdRuleIds *[]string,
) (*models.Pcf_SMPolCtrl_PccRule, *models.ProblemDetails) {
	if routeReq == nil {
		logger.PolicyAuthLog.Warnf("provisioningOfTrafficRoutingInfo: routeReq is nil for appID[%s], skipping", appID)
		return util.GetPccRuleByAfAppId(smPolicy.PolicyDecision.PccRules, appID), nil
	}

	var tcData *models.Pcf_SMPolCtrl_TrafficControlData

	// TODO : handle temporal or spatial validity
	pccRule := util.GetPccRuleByAfAppId(smPolicy.PolicyDecision.PccRules, appID)
	if pccRule != nil {
		// Update TcData
		var tcID string
		if len(pccRule.RefTcData) > 0 {
			// 1 PCC rule only supports 1 TrafficControlData
			// TODO: 1 PCC rule supports multiple TrafficControlData
			// Re-use the original tcID
			tcID = pccRule.RefTcData[0]
			if smPolicy.PolicyDecision.TraffContDecs == nil {
				logger.PolicyAuthLog.Errorf("TraffContDecs is nil, tcID[%s]", tcID)
				tcData = util.CreateTcData(0, tcID, fStatus)
			} else {
				tcData = smPolicy.PolicyDecision.TraffContDecs[tcID]
				if tcData == nil {
					logger.PolicyAuthLog.Errorf("TraffContDecs[%s] not found", tcID)
					tcData = util.CreateTcData(0, tcID, fStatus)
				}
			}
		} else {
			// tcID's number equals to pccRuleID's number
			tcID = strings.ReplaceAll(pccRule.PccRuleId, "PccRule", "Tc")
			tcData = util.CreateTcData(0, tcID, fStatus)
			pccRule.RefTcData = []string{tcID}
		}
		tcData.RouteToLocs = routeReq.RouteToLocs
		tcData.UpPathChgEvent = routeReq.UpPathChgSub
		pccRule.AppReloc = routeReq.AppReloc
		util.SetPccRuleRelatedData(smPolicy.PolicyDecision, pccRule, tcData, nil, nil, nil)
		logger.PolicyAuthLog.Infof("Update Traffic Control Data[%s] in PCC rule[%s]",
			tcID, pccRule.PccRuleId)
	} else {
		// Create a Pcc Rule if afappID dose not match any pcc rule
		precedence, pd := getAvailablePrecedence(smPolicy.PolicyDecision.PccRules)
		if pd != nil {
			return nil, pd
		}
		pccRule = util.CreatePccRule(smPolicy.PccRuleIdGenerator, precedence, nil, appID)
		tcData = util.CreateTcData(smPolicy.PccRuleIdGenerator, "", fStatus)
		tcData.RouteToLocs = routeReq.RouteToLocs
		tcData.UpPathChgEvent = routeReq.UpPathChgSub
		// pccRule.RefTcData = []string{tcData.TcId}
		util.SetPccRuleRelatedData(smPolicy.PolicyDecision, pccRule, tcData, nil, nil, nil)
		smPolicy.PccRuleIdGenerator++
		if createdRuleIds != nil {
			*createdRuleIds = append(*createdRuleIds, pccRule.PccRuleId)
		}
		logger.PolicyAuthLog.Infof("Create PCC rule[%s] with new Traffic Control Data[%s]",
			pccRule.PccRuleId, tcData.TcId)
	}
	return pccRule, nil
}

func reverseStringMap(srcMap map[string]string) map[string]string {
	if srcMap == nil {
		return nil
	}
	reverseMap := make(map[string]string)
	for key, value := range srcMap {
		reverseMap[value] = key
	}
	return reverseMap
}
