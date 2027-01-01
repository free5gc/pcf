package processor

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/gin-gonic/gin"
	"go.mongodb.org/mongo-driver/bson"

	"github.com/free5gc/openapi"
	"github.com/free5gc/openapi/models"
	"github.com/free5gc/openapi/pcf/SMPolCtrl"
	"github.com/free5gc/openapi/udr/DR"
	pcf_context "github.com/free5gc/pcf/internal/context"
	"github.com/free5gc/pcf/internal/logger"
	"github.com/free5gc/pcf/internal/util"
	"github.com/free5gc/util/flowdesc"
	"github.com/free5gc/util/metrics/sbi"
	"github.com/free5gc/util/mongoapi"
)

const (
	flowRuleDataColl = "policyData.ues.flowRule"
	qosFlowDataColl  = "policyData.ues.qosFlow"
	chargingDataColl = "policyData.ues.chargingData"
)

func loadChargingTemplate(filter bson.M, strength int) (map[string]interface{}, bool, error) {
	filter["ratingGroup"] = nil
	data, err := mongoapi.RestfulAPIGetOne(chargingDataColl, filter, strength)
	if err != nil || data == nil {
		return nil, false, err
	}
	method, _ := data["chargingMethod"].(string)
	switch method {
	case "Online":
		return data, true, nil
	case "Offline":
		return data, false, nil
	default:
		return nil, false, fmt.Errorf("invalid chargingMethod %v for charging template %v", data["chargingMethod"], filter)
	}
}

func loadFlowChargingTemplate(
	filter bson.M, flowRule map[string]interface{}, strength int,
) (map[string]interface{}, bool, error) {
	requirement := flowRule["chargingRequired"]
	if requirement == nil {
		return loadChargingTemplate(filter, strength)
	}
	required, ok := requirement.(bool)
	if !ok {
		return nil, false, fmt.Errorf("invalid chargingRequired for flow %q: expected a boolean", filter["filter"])
	}
	if !required {
		return nil, false, nil
	}

	qosRef, _ := flowRule["qosRef"].(float64)
	filter["qosRef"] = qosRef
	if qosRef == 0 {
		filter["qosRef"] = bson.M{"$in": bson.A{nil, 0}}
	}
	data, online, err := loadChargingTemplate(filter, strength)
	if err == nil && data == nil {
		return nil, false, fmt.Errorf("required charging configuration missing for flow %v", filter)
	}
	return data, online, err
}

func sendChargingDataError(c *gin.Context, err error) {
	logger.SmPolicyLog.Errorf("Prepare charging data: %v", err)
	problem := models.ProblemDetails{
		Status: http.StatusInternalServerError,
		Cause:  "SYSTEM_FAILURE",
		Detail: "Unable to prepare charging data",
	}
	c.Set(sbi.IN_PB_DETAILS_CTX_STR, problem.Cause)
	c.Header("Content-Type", "application/problem+json")
	c.JSON(int(problem.Status), problem)
}

func (p *Processor) HandleCreateSmPolicyRequest(
	c *gin.Context,
	request models.Pcf_SMPolCtrl_SmPolicyContextData,
) {
	logger.SmPolicyLog.Infof("Handle CreateSmPolicy")

	var err error
	queryStrength := 2 // 2: case-insensitive, 3: case-sensitive
	logger.SmPolicyLog.Tracef("Handle Create SM Policy Request")

	if request.Supi == "" || request.SliceInfo == nil {
		problemDetail := util.GetProblemDetail("Errorneous/Missing Mandotory IE", util.ERROR_INITIAL_PARAMETERS)
		logger.SmPolicyLog.Warnln("Errorneous/Missing Mandotory IE", util.ERROR_INITIAL_PARAMETERS)
		c.Set(sbi.IN_PB_DETAILS_CTX_STR, problemDetail.Cause)
		c.JSON(int(problemDetail.Status), problemDetail)
		return
	}
	logger.ProcLog.Debugf("Request SUPI:[%s], SNSSAI:[%v]", request.Supi, request.SliceInfo)

	pcfSelf := p.Context()
	var ue *pcf_context.UeContext
	if val, exist := pcfSelf.UePool.Load(request.Supi); exist {
		ue = val.(*pcf_context.UeContext)
	}

	if ue == nil {
		problemDetail := util.GetProblemDetail("Supi is not supported in PCF", util.USER_UNKNOWN)
		logger.SmPolicyLog.Warnf("Supi[%s] is not supported in PCF", request.Supi)
		c.Set(sbi.IN_PB_DETAILS_CTX_STR, problemDetail.Cause)
		c.JSON(int(problemDetail.Status), problemDetail)
		return
	}
	udrUri := p.getUdrUri(ue)
	if udrUri == "" {
		problemDetail := util.GetProblemDetail("Can't find corresponding UDR with UE", util.USER_UNKNOWN)
		logger.SmPolicyLog.Warnf("Can't find corresponding UDR with UE[%s]", ue.Supi)
		c.Set(sbi.IN_PB_DETAILS_CTX_STR, problemDetail.Cause)
		c.JSON(int(problemDetail.Status), problemDetail)
		return
	}
	var smData models.Udr_DR_SmPolicyData
	smPolicyID := fmt.Sprintf("%s-%d", ue.Supi, request.PduSessionId)
	smPolicyData := ue.LoadSmPolicy(smPolicyID)
	if smPolicyData == nil || smPolicyData.SmPolicyData == nil {
		var response *DR.ReadSessionManagementPolicyDataResponse
		response, pd, sessionErr := p.Consumer().GetSessionManagementPolicyData(
			udrUri,
			ue.Supi,
			request.SliceInfo,
			request.Dnn,
		)

		if sessionErr != nil || response == nil {
			problemDetail := util.GetProblemDetail("Can't find UE SM Policy Data in UDR", util.USER_UNKNOWN)
			logger.SmPolicyLog.Warnf("Can't find UE[%s] SM Policy Data in UDR", ue.Supi)
			c.Set(sbi.IN_PB_DETAILS_CTX_STR, problemDetail.Cause)
			c.JSON(int(problemDetail.Status), problemDetail)
			return
		} else if pd != nil {
			c.Set(sbi.IN_PB_DETAILS_CTX_STR, pd.Cause)
			c.JSON(int(pd.Status), pd)
			return
		}
		smData = *response.Udr_DR_SmPolicyData
		// TODO: subscribe to UDR
	} else {
		smData = *smPolicyData.SmPolicyData
	}
	amPolicy := ue.FindAMPolicy(request.AccessType, request.ServingNetwork)
	if amPolicy == nil {
		problemDetail := util.GetProblemDetail("Can't find corresponding AM Policy", util.POLICY_CONTEXT_DENIED)
		logger.SmPolicyLog.Warnf("Can't find corresponding AM Policy")
		c.Set(sbi.IN_PB_DETAILS_CTX_STR, problemDetail.Cause)
		c.JSON(int(problemDetail.Status), problemDetail)
		return
	}
	// TODO: check service restrict
	ue.AMPolicyMu.Lock()
	if ue.Gpsi == "" {
		ue.Gpsi = request.Gpsi
	}
	if ue.Pei == "" {
		ue.Pei = request.Pei
	}
	ue.AMPolicyMu.Unlock()
	creation := newSmPolicyCreation(ue, smPolicyID, pcfSelf.RatingGroupIdGenerator)
	defer creation.rollback()
	smPolicyData = ue.NewUeSmPolicyData(smPolicyID, request, &smData)
	// Policy Decision
	decision := models.Pcf_SMPolCtrl_SmPolicyDecision{
		SessRules:     make(map[string]*models.Pcf_SMPolCtrl_SessionRule),
		PccRules:      make(map[string]*models.Pcf_SMPolCtrl_PccRule),
		TraffContDecs: make(map[string]*models.Pcf_SMPolCtrl_TrafficControlData),
	}
	SessRuleId := fmt.Sprintf("SessRuleId-%d", request.PduSessionId)
	sessRule := models.Pcf_SMPolCtrl_SessionRule{
		AuthSessAmbr: request.SubsSessAmbr,
		SessRuleId:   SessRuleId,
		// RefUmData
		// RefCondData
	}
	defQos := request.SubsDefQos
	if defQos != nil {
		sessRule.AuthDefQos = &models.Pcf_SMPolCtrl_AuthorizedDefaultQos{
			Var5qi:        defQos.Var5qi,
			Arp:           defQos.Arp,
			PriorityLevel: defQos.PriorityLevel,
			// AverWindow
			// MaxDataBurstVol
		}
	}
	decision.SessRules[SessRuleId] = &sessRule
	// TODO: See how UDR used
	dnnData := util.GetSMPolicyDnnData(smData, request.SliceInfo, request.Dnn)
	if dnnData != nil {
		decision.Online = dnnData.Online
		decision.Offline = dnnData.Offline
		decision.Ipv4Index = dnnData.Ipv4Index
		decision.Ipv6Index = dnnData.Ipv6Index
		// Set Aggregate GBR if exist
		if dnnData.GbrDl != "" {
			var gbrDL float64
			gbrDL, err = pcf_context.ConvertBitRateToKbps(dnnData.GbrDl)
			if err != nil {
				logger.SmPolicyLog.Warn(err.Error())
			} else {
				smPolicyData.RemainGbrDL = &gbrDL
				logger.SmPolicyLog.Tracef("SM Policy Dnn[%s] Data Aggregate DL GBR[%.2f Kbps]", request.Dnn, gbrDL)
			}
		}
		if dnnData.GbrUl != "" {
			var gbrUL float64
			gbrUL, err = pcf_context.ConvertBitRateToKbps(dnnData.GbrUl)
			if err != nil {
				logger.SmPolicyLog.Warn(err.Error())
			} else {
				smPolicyData.RemainGbrUL = &gbrUL
				logger.SmPolicyLog.Tracef("SM Policy Dnn[%s] Data Aggregate UL GBR[%.2f Kbps]", request.Dnn, gbrUL)
			}
		}
	} else {
		logger.SmPolicyLog.Warnf(
			"Policy Subscription Info: SMPolicyDnnData is null for dnn[%s] in UE[%s]", request.Dnn, ue.Supi)
		decision.Online = request.Online
		decision.Offline = request.Offline
	}

	filter := bson.M{"ueId": ue.Supi, "snssai": util.SnssaiModelsToHex(*request.SliceInfo), "dnn": request.Dnn}
	qosFlowInterface, err := mongoapi.RestfulAPIGetMany(qosFlowDataColl, filter, queryStrength)
	if err != nil {
		logger.SmPolicyLog.Errorf("createSMPolicyProcedure error: %+v", err)
	}

	// get qos flows from databases
	for _, qosFlow := range qosFlowInterface {
		qosData := newQosDataWithQosFlowMap(qosFlow)
		if decision.QosDecs == nil {
			decision.QosDecs = make(map[string]*models.Pcf_SMPolCtrl_QosData)
		}
		decision.QosDecs[qosData.QosId] = qosData
	}

	// get flow rules from databases
	flowRulesInterface, err := mongoapi.RestfulAPIGetMany(flowRuleDataColl, filter, queryStrength)
	if err != nil {
		logger.SmPolicyLog.Errorf("createSMPolicyProcedure error: %+v", err)
	}

	pcc := util.CreateDefaultPccRules(smPolicyData.PccRuleIdGenerator)
	smPolicyData.PccRuleIdGenerator++

	filterCharging := bson.M{
		"ueId":   ue.Supi,
		"snssai": util.SnssaiModelsToHex(*request.SliceInfo),
		"dnn":    "",
		"filter": "",
	}

	chargingInterface, online, err := loadChargingTemplate(filterCharging, queryStrength)
	if err != nil {
		sendChargingDataError(c, err)
		return
	}
	if chargingInterface != nil {
		rg, err1 := creation.allocateRatingGroup()
		if err1 != nil {
			logger.SmPolicyLog.Error("rating group allocate error")
			problemDetails := util.GetProblemDetail("rating group allocate error", util.INSUFFICIENT_RESOURCES)
			c.Set(sbi.IN_PB_DETAILS_CTX_STR, problemDetails.Cause)
			c.JSON(int(problemDetails.Status), problemDetails)
			return
		}
		chgData := &models.Pcf_SMPolCtrl_ChargingData{
			ChgId:          util.GetChgId(smPolicyData.ChargingIdGenerator),
			RatingGroup:    int32(rg),
			ReportingLevel: models.Pcf_SMPolCtrl_ReportingLevel_RAT_GR_LEVEL,
			MeteringMethod: models.Pcf_SMPolCtrl_MeteringMethod_VOLUME,
			Online:         online,
			Offline:        !online,
		}
		logger.SmPolicyLog.Tracef("put ratingGroup[%+v] for [%+v] to MongoDB", chgData.RatingGroup, ue.Supi)
		if err = creation.putChargingData(chargingInterface, chgData.RatingGroup, queryStrength); err != nil {
			sendChargingDataError(c, err)
			return
		}
		util.SetPccRuleRelatedData(&decision, pcc, nil, nil, chgData, nil)
		if ue.RatingGroupData == nil {
			ue.RatingGroupData = make(map[string][]int32)
		}
		ue.RatingGroupData[smPolicyID] = append(ue.RatingGroupData[smPolicyID], chgData.RatingGroup)

		smPolicyData.ChargingIdGenerator++
	}

	logger.SmPolicyLog.Traceln("FlowRules for ueId:", ue.Supi, "snssai:", util.SnssaiModelsToHex(*request.SliceInfo))
	for i, flowRule := range flowRulesInterface {
		direction, directionErr := util.ConfiguredFlowDirection(flowRule["flowDirection"])
		if directionErr != nil {
			detail := fmt.Sprintf("flow rule %d: %v", i, directionErr)
			problemDetail := util.GetProblemDetail(detail, util.ERROR_INITIAL_PARAMETERS)
			c.Set(sbi.IN_PB_DETAILS_CTX_STR, problemDetail.Cause)
			c.JSON(int(problemDetail.Status), problemDetail)
			return
		}
		logger.SmPolicyLog.Tracef("flowRule %d: %s\n", i, util.MarshToJsonString(flowRule))
		precedence := int32(flowRule["precedence"].(float64))
		if val, ok := flowRule["filter"].(string); ok {
			tokens := strings.Split(val, " ")

			FlowDescription := flowdesc.NewIPFilterRule()
			FlowDescription.Action = flowdesc.Permit
			FlowDescription.Dir = flowdesc.Out
			FlowDescription.Src = tokens[0]
			FlowDescription.Dst = "assigned" // Hardcode destination (TS 29.212 5.4.2)

			var err1, err2 error
			portLowerBound := 1
			portUpperBound := 65535
			if len(tokens) > 1 {
				portLowerBound, err1 = strconv.Atoi(strings.Split(tokens[1], "-")[0])
				portUpperBound, err2 = strconv.Atoi(strings.Split(tokens[1], "-")[1])
			}

			if err1 != nil || err2 != nil {
				logger.SmPolicyLog.Warnln("Wrong Port format in IP Filter's setting:", tokens[1], ", set to 1-65535")
			}

			if portLowerBound > 1 || portUpperBound < 65535 { // Port range need to be assigned
				FlowDescription.SrcPorts = flowdesc.PortRanges{
					flowdesc.PortRange{
						Start: uint16(portLowerBound),
						End:   uint16(portUpperBound),
					},
				}
			}

			var FlowDescriptionStr string
			FlowDescriptionStr, err = flowdesc.Encode(FlowDescription)
			if err != nil {
				logger.SmPolicyLog.Errorf("Error occurs when encoding flow despcription: %s\n", err)
			}

			pccRule := util.CreatePccRule(smPolicyData.PccRuleIdGenerator, precedence, []models.Pcf_SMPolCtrl_FlowInformation{
				{
					FlowDescription: FlowDescriptionStr,
					FlowDirection:   direction,
				},
			}, "")

			filterCharging := bson.M{
				"ueId":   ue.Supi,
				"snssai": util.SnssaiModelsToHex(*request.SliceInfo),
				"dnn":    request.Dnn,
				"filter": val,
			}
			chargingInterface, online, err := loadFlowChargingTemplate(filterCharging, flowRule, queryStrength)
			if err != nil {
				sendChargingDataError(c, err)
				return
			}
			if chargingInterface == nil {
				util.SetPccRuleRelatedData(&decision, pccRule, nil, nil, nil, nil)
			} else {
				rg, err1 := creation.allocateRatingGroup()
				if err1 != nil {
					logger.SmPolicyLog.Error("rating group allocate error")
					problemDetails := util.GetProblemDetail("rating group allocate error", util.INSUFFICIENT_RESOURCES)
					c.Set(sbi.IN_PB_DETAILS_CTX_STR, problemDetails.Cause)
					c.JSON(int(problemDetails.Status), problemDetails)
					return
				}
				chgData := &models.Pcf_SMPolCtrl_ChargingData{
					ChgId:          util.GetChgId(smPolicyData.ChargingIdGenerator),
					RatingGroup:    int32(rg),
					ReportingLevel: models.Pcf_SMPolCtrl_ReportingLevel_RAT_GR_LEVEL,
					MeteringMethod: models.Pcf_SMPolCtrl_MeteringMethod_VOLUME,
					Online:         online,
					Offline:        !online,
				}

				logger.SmPolicyLog.Tracef("put ratingGroup[%+v] for [%+v] to MongoDB", chgData.RatingGroup, ue.Supi)
				if err = creation.putChargingData(chargingInterface, chgData.RatingGroup, queryStrength); err != nil {
					sendChargingDataError(c, err)
					return
				}
				util.SetPccRuleRelatedData(&decision, pccRule, nil, nil, chgData, nil)
				smPolicyData.ChargingIdGenerator++
				if ue.RatingGroupData == nil {
					ue.RatingGroupData = make(map[string][]int32)
				}
				ue.RatingGroupData[smPolicyID] = append(ue.RatingGroupData[smPolicyID], chgData.RatingGroup)
			}
			if qosRef, ok := flowRule["qosRef"].(float64); ok {
				util.SetPccRuleRelatedByQosRef(&decision, pccRule, strconv.Itoa(int(qosRef)))
			}
			smPolicyData.PccRuleIdGenerator++
		}
	}

	requestSuppFeat, err := openapi.NewSupportedFeature(request.SuppFeat)
	if err != nil {
		logger.SmPolicyLog.Errorf("openapi NewSupportedFeature error: %+v", err)
	}
	decision.SuppFeat = pcfSelf.PcfSuppFeats[models.Nrf_NFMgmt_ServiceName_NPCF_SMPOLICYCONTROL].
		NegotiateWith(requestSuppFeat).String()
	decision.QosFlowUsage = request.QosFlowUsage
	// TODO: Trigger about UMC, ADC, NetLoc,...
	decision.PolicyCtrlReqTriggers = util.PolicyControlReqTrigToArray(0x40780f)
	smPolicyData.PolicyDecision = &decision
	// TODO: PCC rule, PraInfo ...
	// Get Application Data Influence Data from UDR
	// r15: ApplicationDataInfluenceDataGetParamOpts
	// r17: CreateOrReplaceIndividualInfluenceDataRequest || ReadInfluenceDataRequest
	reqParam := DR.ReadInfluenceDataRequest{
		Dnns:             []string{request.Dnn},
		Snssais:          []models.Snssai{*request.SliceInfo},
		InternalGroupIds: request.InterGrpIds,
		Supis:            []string{request.Supi},
	}

	ctx, pd, err := p.Context().GetTokenCtx(models.Nrf_NFMgmt_ServiceName_NUDR_DR, models.Nrf_NFMgmt_NFType_UDR)
	if err != nil {
		c.Set(sbi.IN_PB_DETAILS_CTX_STR, pd.Cause)
		c.JSON(int(pd.Status), pd)
		return
	}

	udrClient := util.GetNudrClient(udrUri)
	// var resp *http.Response
	resp, err := udrClient.InfluenceDataStoreApi.
		ReadInfluenceData(ctx, &reqParam)
	trafficInfluDatas := resp.Udr_DR_TrafficInfluData
	if err != nil || resp == nil {
		logger.SmPolicyLog.Warnf("Error response from UDR Application Data Influence Data Get")
	}
	logger.SmPolicyLog.Infof("Matched [%d] trafficInfluDatas from UDR", len(trafficInfluDatas))
	if len(trafficInfluDatas) != 0 {
		// UE identity in UDR appData and apply appData to sm poliocy
		for _, tiData := range trafficInfluDatas {
			var chgData *models.Pcf_SMPolCtrl_ChargingData

			needsDefault, err := util.TrafficInfluenceNeedsDefault(smPolicyData, tiData)
			if err != nil {
				logger.SmPolicyLog.Errorf("Cannot apply initial TI routing policy: %v", err)
				continue
			}
			if needsDefault {
				filterCharging := bson.M{
					"ueId":   ue.Supi,
					"snssai": util.SnssaiModelsToHex(*request.SliceInfo),
					"dnn":    "",
					"filter": "",
				}
				chargingInterface, online, err := loadChargingTemplate(filterCharging, queryStrength)
				if err != nil {
					sendChargingDataError(c, err)
					return
				}
				if chargingInterface != nil {
					rg, err1 := creation.allocateRatingGroup()
					if err1 != nil {
						logger.SmPolicyLog.Error("rating group allocate error")
						problemDetails := util.GetProblemDetail("rating group allocate error", util.INSUFFICIENT_RESOURCES)
						c.Set(sbi.IN_PB_DETAILS_CTX_STR, problemDetails.Cause)
						c.JSON(int(problemDetails.Status), problemDetails)
						return
					}
					chgData = &models.Pcf_SMPolCtrl_ChargingData{
						ChgId:          util.GetChgId(smPolicyData.ChargingIdGenerator),
						RatingGroup:    int32(rg),
						ReportingLevel: models.Pcf_SMPolCtrl_ReportingLevel_RAT_GR_LEVEL,
						MeteringMethod: models.Pcf_SMPolCtrl_MeteringMethod_VOLUME,
						Online:         online,
						Offline:        !online,
					}

					if decision.ChgDecs == nil {
						decision.ChgDecs = make(map[string]*models.Pcf_SMPolCtrl_ChargingData)
					}

					logger.SmPolicyLog.Tracef("put ratingGroup[%+v] for [%+v] to MongoDB", chgData.RatingGroup, ue.Supi)
					if err = creation.putChargingData(chargingInterface, chgData.RatingGroup, queryStrength); err != nil {
						sendChargingDataError(c, err)
						return
					}
					smPolicyData.ChargingIdGenerator++
					if ue.RatingGroupData == nil {
						ue.RatingGroupData = make(map[string][]int32)
					}
					ue.RatingGroupData[smPolicyID] = append(ue.RatingGroupData[smPolicyID], chgData.RatingGroup)
				}
			}

			influenceID := getInfluenceID(tiData.ResUri)
			if influenceID == "" {
				continue
			}
			if _, err := util.SetTrafficInfluencePolicy(smPolicyData, influenceID, tiData, chgData); err != nil {
				logger.SmPolicyLog.Errorf("Cannot apply initial TI routing policy %s: %v", influenceID, err)
			}
		}
	}

	// Subscribe to Traffic Influence Data in UDR
	subscriptionID, problemDetail, err := p.Consumer().CreateInfluenceDataSubscription(ue, request)
	if problemDetail != nil {
		logger.SmPolicyLog.Errorf("Subscribe UDR Influence Data Failed Problem[%+v]", problemDetail)
	} else if err != nil {
		logger.SmPolicyLog.Errorf("Subscribe UDR Influence Data Error[%v]", err.Error())
	}
	smPolicyData.SubscriptionID = subscriptionID

	// Register PCF binding in BSF using the new consumer service
	if bindingId, err := p.Consumer().RegisterPCFBinding(smPolicyData); err != nil {
		logger.SmPolicyLog.Warnf("Failed to register PCF binding in BSF: %v", err)
		// Continue without failing the session - BSF registration is not critical for basic operation
	} else if bindingId != "" {
		// Store binding ID in policy data for future updates/deletion
		smPolicyData.BsfBindingId = bindingId
		logger.SmPolicyLog.Infof("Successfully registered PCF binding in BSF with ID: %s", bindingId)
	}
	locationHeader := util.GetResourceUri(models.Nrf_NFMgmt_ServiceName_NPCF_SMPOLICYCONTROL, smPolicyID)
	c.Header("Location", locationHeader)
	logger.SmPolicyLog.Tracef("SMPolicy PduSessionId[%d] Create", request.PduSessionId)
	creation.commit()
	c.JSON(http.StatusCreated, decision)
}

func newQosDataWithQosFlowMap(qosFlow map[string]interface{}) *models.Pcf_SMPolCtrl_QosData {
	qosData := &models.Pcf_SMPolCtrl_QosData{
		QosId:  strconv.Itoa(int(qosFlow["qosRef"].(float64))),
		Qnc:    false,
		Var5qi: int32(qosFlow["5qi"].(float64)),
	}
	if qosFlow["mbrUL"] != nil {
		qosData.MaxbrUl = qosFlow["mbrUL"].(string)
	}
	if qosFlow["mbrDL"] != nil {
		qosData.MaxbrDl = qosFlow["mbrDL"].(string)
	}
	if qosFlow["gbrUL"] != nil {
		qosData.GbrUl = qosFlow["gbrUL"].(string)
	}
	if qosFlow["gbrDL"] != nil {
		qosData.GbrDl = qosFlow["gbrDL"].(string)
	}

	return qosData
}

// SmPoliciessmPolicyIDDeletePost -
func (p *Processor) HandleDeleteSmPolicyContextRequest(
	c *gin.Context,
	smPolicyId string,
	deleteData *models.Pcf_SMPolCtrl_SmPolicyDeleteData,
) {
	logger.SmPolicyLog.Infof("Handle DeleteSmPolicyContext")

	// handle the message
	logger.AmPolicyLog.Traceln("Handle SM Policy Delete")

	ue := p.Context().PCFUeFindByPolicyId(smPolicyId)
	smPolicy := ue.LoadSmPolicy(smPolicyId)
	if smPolicy == nil {
		problemDetail := util.GetProblemDetail("smPolicyID not found in PCF", util.CONTEXT_NOT_FOUND)
		logger.SmPolicyLog.Warn(problemDetail.Detail)
		c.Set(sbi.IN_PB_DETAILS_CTX_STR, problemDetail.Cause)
		c.JSON(int(problemDetail.Status), problemDetail)
		return
	}

	pcfSelf := p.Context()

	problemDetail, err := p.Consumer().RemoveInfluenceDataSubscription(ue, smPolicy.SubscriptionID)
	if problemDetail != nil {
		logger.SmPolicyLog.Errorf("Remove UDR Influence Data Subscription Failed Problem[%+v]", problemDetail)
	} else if err != nil {
		logger.SmPolicyLog.Errorf("Remove UDR Influence Data Subscription Error[%v]", err.Error())
	}

	// Delete PCF binding from BSF if binding ID exists
	if smPolicy.BsfBindingId != "" {
		if err := p.Consumer().DeletePCFBinding(smPolicy.BsfBindingId); err != nil {
			logger.SmPolicyLog.Warnf("Failed to delete PCF binding from BSF: %v", err)
			// Continue with deletion even if BSF cleanup fails
		} else {
			logger.SmPolicyLog.Infof("Successfully deleted PCF binding from BSF: %s", smPolicy.BsfBindingId)
		}
	}

	// Unsubscrice UDR
	ue.DeleteSmPolicy(smPolicyId)
	logger.SmPolicyLog.Tracef("SMPolicy smPolicyID[%s] DELETE", smPolicyId)

	// Release related App Session (subclause 4.2.5.3 in TS29514)
	p.terminateAppSessions(smPolicy, deleteData)

	for _, ratingGroup := range ue.RatingGroupData[smPolicyId] {
		filterCharging := bson.M{
			"ueId":        ue.Supi,
			"ratingGroup": ratingGroup,
		}
		if err := mongoapi.RestfulAPIDeleteMany(chargingDataColl, filterCharging); err != nil {
			logger.SmPolicyLog.Errorf("Fail to delete charging data, ratingGroup: %+v, err: %+v", ratingGroup, err)
			continue
		}
		pcfSelf.RatingGroupIdGenerator.FreeID(int64(ratingGroup))
	}
	delete(ue.RatingGroupData, smPolicyId)
	c.Status(http.StatusNoContent)
}

func (p *Processor) HandleGetSmPolicyContextRequest(
	c *gin.Context,
	smPolicyId string,
) {
	logger.SmPolicyLog.Infof("Handle GetSmPolicyContext")
	// handle the message
	logger.SmPolicyLog.Traceln("Handle GET SM Policy Request")

	ue := p.Context().PCFUeFindByPolicyId(smPolicyId)
	smPolicyData := ue.LoadSmPolicy(smPolicyId)
	if smPolicyData == nil {
		problemDetail := util.GetProblemDetail("smPolicyID not found in PCF", util.CONTEXT_NOT_FOUND)
		logger.SmPolicyLog.Warn(problemDetail.Detail)
		c.Set(sbi.IN_PB_DETAILS_CTX_STR, problemDetail.Cause)
		c.JSON(int(problemDetail.Status), problemDetail)
		return
	}
	response := &models.Pcf_SMPolCtrl_SmPolicyControl{
		Policy:  smPolicyData.PolicyDecision,
		Context: smPolicyData.PolicyContext,
	}
	logger.SmPolicyLog.Tracef("SMPolicy smPolicyID[%s] GET", smPolicyId)
	c.JSON(http.StatusOK, response)
}

func (p *Processor) HandleUpdateSmPolicyContextRequest(
	c *gin.Context,
	smPolicyId string,
	request models.Pcf_SMPolCtrl_SmPolicyUpdateContextData,
) {
	logger.SmPolicyLog.Infof("Handle UpdateSmPolicyContext")

	logger.SmPolicyLog.Traceln("Handle updateSmPolicyContext")

	ue := p.Context().PCFUeFindByPolicyId(smPolicyId)
	smPolicy := ue.LoadSmPolicy(smPolicyId)
	if smPolicy == nil {
		problemDetail := util.GetProblemDetail("smPolicyID not found in PCF", util.CONTEXT_NOT_FOUND)
		logger.SmPolicyLog.Warn(problemDetail.Detail)
		c.Set(sbi.IN_PB_DETAILS_CTX_STR, problemDetail.Cause)
		c.JSON(int(problemDetail.Status), problemDetail)
		return
	}
	// The policy control request triggers are handled on a copy of the SM policy, applied only once
	// the whole request is accepted: a rejected request leaves the SM policy unchanged and notifies
	// no AF of its triggers (subclause 4.2.4.2 in TS29512). ReportsMu keeps the N5 media updates, the
	// influence data notifications and the reports of the SMF from changing the SM policy in the
	// meantime.
	smPolicy.ReportsMu.Lock()
	unlock := sync.OnceFunc(smPolicy.ReportsMu.Unlock)
	defer unlock()
	staged := smPolicy.StageUpdate()
	// reject answers the request with problemDetail, the SM policy unchanged. The PCC rule reports
	// are handled all the same: they report what the SMF enforces, which the rejection does not
	// change (subclause 4.2.4.15 in TS29512).
	reject := func(problemDetail models.ProblemDetails) {
		logger.SmPolicyLog.Warn(problemDetail.Detail)
		// handleRuleReports acquires ReportsMu itself and can notify AFs.
		unlock()
		if len(request.RuleReports) != 0 {
			p.handleRuleReports(smPolicy, models.Pcf_PolAuth_EventsNotification{}, nil, nil, request.RuleReports, false)()
		}
		c.Set(sbi.IN_PB_DETAILS_CTX_STR, problemDetail.Cause)
		c.JSON(int(problemDetail.Status), problemDetail)
	}
	smPolicyDecision := staged.PolicyDecision
	smPolicyContext := staged.PolicyContext
	errCause := ""
	// The response carries only the policies updated by this request (subclause 4.2.4.2 in TS29512)
	decisionBefore, snapshotErr := snapshotSmPolicyDecision(smPolicy.PolicyDecision)
	if snapshotErr != nil {
		logger.SmPolicyLog.Warnf("SM policy decision snapshot failed, the whole decision is returned: %v", snapshotErr)
	}

	// For App Session Notification
	afEventsNotification := models.Pcf_PolAuth_EventsNotification{}
	for _, trigger := range request.RepPolicyCtrlReqTriggers {
		switch trigger {
		case models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_PLMN_CH: // PLMN Change
			if request.ServingNetwork == nil {
				errCause = "Serving Network is nil in Trigger PLMN_CH"
				break
			}
			smPolicyContext.ServingNetwork = request.ServingNetwork
			afEventsNotification.PlmnId = &models.PlmnIdNid{
				Mcc: request.ServingNetwork.Mcc,
				Mnc: request.ServingNetwork.Mnc,
			}
			afNotif := models.Pcf_PolAuth_AfEventNotification{
				Event: models.Pcf_PolAuth_AfEvent_PLMN_CHG,
			}
			afEventsNotification.EvNotifs = append(afEventsNotification.EvNotifs, afNotif)

			logger.SmPolicyLog.Tracef("SM Policy Update(%s) Successfully", trigger)
		case models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_RES_MO_RE:
			// UE intiate resource modification to SMF (subsclause 4.2.4.17 in TS29512)
			req := request.UeInitResReq
			if req == nil {
				errCause = "UeInitResReq is nil in Trigger RES_MO_RE"
				break
			}
			switch req.RuleOp {
			case models.Pcf_SMPolCtrl_RuleOperation_CREATE_PCC_RULE:
				if req.ReqQos == nil || len(req.PackFiltInfo) < 1 {
					errCause = "Parameter Erroneous/Missing in Create Pcc Rule"
					break
				}
				// TODO: Packet Filters are covered by outstanding pcc rule
				id := staged.PccRuleIdGenerator
				infos := util.ConvertPacketInfoToFlowInformation(req.PackFiltInfo)
				// Set PackFiltId
				for i := range infos {
					infos[i].PackFiltId = util.GetPackFiltId(staged.PackFiltIdGenerator)
					staged.PackFiltIdGenerator++
				}
				pccRule := util.CreatePccRule(id, req.Precedence, infos, "")
				// Add Traffic control Data
				tcData := util.CreateTcData(id, "", "")
				// TODO: ARP use real Data
				qosData := util.CreateQosData(id, req.ReqQos.Var5qi, 15)
				// TODO: Set MBR
				var err error
				// Set GBR
				qosData.GbrDl, qosData.GbrUl, err = staged.DecreaseRemainGBR(req.ReqQos)
				if err != nil {
					reject(util.GetProblemDetail(err.Error(), util.ERROR_TRAFFIC_MAPPING_INFO_REJECTED))
					return
				}
				if qosData.GbrDl != "" && staged.RemainGbrDL != nil {
					logger.SmPolicyLog.Tracef("SM Policy Dnn[%s] Data Aggregate decrease %s and then DL GBR remain[%.2f Kbps]",
						smPolicyContext.Dnn, qosData.GbrDl, *staged.RemainGbrDL)
				}
				if qosData.GbrUl != "" && staged.RemainGbrUL != nil {
					logger.SmPolicyLog.Tracef("SM Policy Dnn[%s] Data Aggregate decrease %s and then UL GBR remain[%.2f Kbps]",
						smPolicyContext.Dnn, qosData.GbrUl, *staged.RemainGbrUL)
				}
				util.SetPccRuleRelatedData(smPolicyDecision, pccRule, tcData, &qosData, nil, nil)
				// link Packet filters to PccRule
				for _, info := range infos {
					staged.PackFiltMapToPccRuleId[info.PackFiltId] = pccRule.PccRuleId
				}
				staged.PccRuleIdGenerator++
			case models.Pcf_SMPolCtrl_RuleOperation_DELETE_PCC_RULE:
				if req.PccRuleId == "" {
					errCause = "Parameter Erroneous/Missing in Create Pcc Rule"
					break
				}
				err := staged.RemovePccRule(req.PccRuleId, nil)
				if err != nil {
					errCause = err.Error()
				}
			case models.Pcf_SMPolCtrl_RuleOperation_MODIFY_PCC_RULE_AND_ADD_PACKET_FILTERS,
				models.Pcf_SMPolCtrl_RuleOperation_MODIFY_PCC_RULE_AND_REPLACE_PACKET_FILTERS,
				models.Pcf_SMPolCtrl_RuleOperation_MODIFY_PCC_RULE_AND_DELETE_PACKET_FILTERS,
				models.Pcf_SMPolCtrl_RuleOperation_MODIFY_PCC_RULE_WITHOUT_MODIFY_PACKET_FILTERS:
				if req.PccRuleId == "" ||
					(req.RuleOp != models.Pcf_SMPolCtrl_RuleOperation_MODIFY_PCC_RULE_WITHOUT_MODIFY_PACKET_FILTERS &&
						len(req.PackFiltInfo) < 1) {
					errCause = "Parameter Erroneous/Missing in Modify Pcc Rule"
					break
				}
				if rule, exist := smPolicyDecision.PccRules[req.PccRuleId]; exist {
					// Modify Qos if included
					rule.Precedence = req.Precedence
					if req.ReqQos != nil && len(rule.RefQosData) != 0 {
						qosId := rule.RefQosData[0]
						if qosData, exist := smPolicyDecision.QosDecs[qosId]; exist {
							staged.IncreaseRemainGBR(qosId)
							gbrDl, gbrUl, err := staged.DecreaseRemainGBR(req.ReqQos)
							if err != nil {
								// The staged SM policy is discarded, the remaining GBR included
								reject(util.GetProblemDetail(err.Error(), util.ERROR_TRAFFIC_MAPPING_INFO_REJECTED))
								return
							}
							qosData.Var5qi = req.ReqQos.Var5qi
							qosData.GbrDl = gbrDl
							qosData.GbrUl = gbrUl
							if qosData.GbrDl != "" && staged.RemainGbrDL != nil {
								logger.SmPolicyLog.Tracef("SM Policy Dnn[%s] Data Aggregate decrease %s and then DL GBR remain[%.2f Kbps]",
									smPolicyContext.Dnn, qosData.GbrDl, *staged.RemainGbrDL)
							}
							if qosData.GbrUl != "" && staged.RemainGbrUL != nil {
								logger.SmPolicyLog.Tracef("SM Policy Dnn[%s] Data Aggregate decrease %s and then UL GBR remain[%.2f Kbps]",
									smPolicyContext.Dnn, qosData.GbrUl, *staged.RemainGbrUL)
							}
							smPolicyDecision.QosDecs[qosId] = qosData
						} else {
							errCause = "Parameter Erroneous/Missing in Modify Pcc Rule"
							break
						}
					}
					infos := util.ConvertPacketInfoToFlowInformation(req.PackFiltInfo)
					switch req.RuleOp {
					case models.Pcf_SMPolCtrl_RuleOperation_MODIFY_PCC_RULE_AND_ADD_PACKET_FILTERS:
						// Set PackFiltId
						for i := range infos {
							infos[i].PackFiltId = util.GetPackFiltId(staged.PackFiltIdGenerator)
							staged.PackFiltMapToPccRuleId[infos[i].PackFiltId] = req.PccRuleId
							staged.PackFiltIdGenerator++
						}
						rule.FlowInfos = append(rule.FlowInfos, infos...)
					case models.Pcf_SMPolCtrl_RuleOperation_MODIFY_PCC_RULE_AND_REPLACE_PACKET_FILTERS:
						// Replace all Packet Filters
						for _, info := range rule.FlowInfos {
							delete(staged.PackFiltMapToPccRuleId, info.PackFiltId)
						}
						// Set PackFiltId
						for i := range infos {
							infos[i].PackFiltId = util.GetPackFiltId(staged.PackFiltIdGenerator)
							staged.PackFiltMapToPccRuleId[infos[i].PackFiltId] = req.PccRuleId
							staged.PackFiltIdGenerator++
						}
						rule.FlowInfos = infos
					case models.Pcf_SMPolCtrl_RuleOperation_MODIFY_PCC_RULE_AND_DELETE_PACKET_FILTERS:
						removeId := make(map[string]bool)
						for _, info := range infos {
							delete(staged.PackFiltMapToPccRuleId, info.PackFiltId)
							removeId[info.PackFiltId] = true
						}
						result := []models.Pcf_SMPolCtrl_FlowInformation{}
						for _, info := range rule.FlowInfos {
							if _, exist := removeId[info.PackFiltId]; !exist {
								result = append(result, info)
							}
						}
						rule.FlowInfos = result
					}
					smPolicyDecision.PccRules[req.PccRuleId] = rule
				} else {
					errCause = fmt.Sprintf("Can't find the pccRuleId[%s] in Session[%d]", req.PccRuleId, smPolicyContext.PduSessionId)
				}
			}

		// UE Access Type Change (subsclause 4.2.4.8 in TS29512)
		case models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_AC_TY_CH:
			if request.AccessType == "" {
				errCause = "Access Type is empty in Trigger AC_TY_CH"
				break
			}
			// if request.AccessType == models.AccessType_3_GPP_ACCESS && smPolicyContext.Var3gppPsDataOffStatus {
			// TODO: Handle Data off Status
			// Block Session Service except for Exempt Serice which is described in TS22011, TS 23221
			// }
			smPolicyContext.AccessType = request.AccessType
			afEventsNotification.AccessType = request.AccessType
			if request.RatType != "" {
				smPolicyContext.RatType = request.RatType
				afEventsNotification.RatType = request.RatType
			}
			afNotif := models.Pcf_PolAuth_AfEventNotification{
				Event: models.Pcf_PolAuth_AfEvent_ACCESS_TYPE_CHANGE,
			}
			afEventsNotification.EvNotifs = append(afEventsNotification.EvNotifs, afNotif)
			logger.SmPolicyLog.Tracef("SM Policy Update(%s) Successfully", trigger)
		// SMF notice PCF "ipv4Address" & ipv6AddressPrefix (always)
		case models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_UE_IP_CH:
			// TODO: Decide new Session Rule / Pcc rule
			if request.RelIpv4Address == smPolicyContext.Ipv4Address {
				smPolicyContext.Ipv4Address = ""
			}
			if request.RelIpv6AddressPrefix == smPolicyContext.Ipv6AddressPrefix {
				smPolicyContext.Ipv6AddressPrefix = ""
			}
			if request.Ipv4Address != "" {
				smPolicyContext.Ipv4Address = request.Ipv4Address
			}
			if request.Ipv6AddressPrefix != "" {
				smPolicyContext.Ipv6AddressPrefix = request.Ipv6AddressPrefix
			}
			logger.SmPolicyLog.Tracef("SM Policy Update(%s) Successfully", trigger)
		case models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_UE_MAC_CH: // SMF notice PCF when SMF detect new UE MAC
		case models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_AN_CH_COR:
		// Access Network Charging Correlation Info (subsclause 4.2.6.5.1, 4.2.4.13 in TS29512)
		// request.AccNetChIds
		case models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_US_RE: // UMC (subsclause 4.2.4.10, 5.8 in TS29512)
			afNotif := models.Pcf_PolAuth_AfEventNotification{
				Event: models.Pcf_PolAuth_AfEvent_USAGE_REPORT,
			}
			afEventsNotification.EvNotifs = append(afEventsNotification.EvNotifs, afNotif)
		case models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_APP_STA: // ADC (subsclause 4.2.4.6, 5.8 in TS29512)
			// request.AppDetectionInfos
		case models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_APP_STO: // ADC (subsclause 4.2.4.6, 5.8 in TS29512)
			// request.AppDetectionInfos
		case models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_AN_INFO: // NetLoc (subsclause 4.2.4.9, 5.8 in TS29512)
			if request.UserLocationInfo != nil {
				smPolicyContext.UserLocationInfo = request.UserLocationInfo
			}
			if request.UeTimeZone != "" {
				smPolicyContext.UeTimeZone = request.UeTimeZone
			}
			// Reporting access network information to the AF (subclause 4.2.5.11 in TS29514)
			afEventsNotification.EvNotifs = append(afEventsNotification.EvNotifs, models.Pcf_PolAuth_AfEventNotification{
				Event: models.Pcf_PolAuth_AfEvent_ANI_REPORT,
			})
			afEventsNotification.UeLoc = request.UserLocationInfo
			afEventsNotification.UeLocTime = request.UserLocationInfoTime
			afEventsNotification.UeTimeZone = request.UeTimeZone
			if request.UserLocationInfo == nil && request.ServingNetwork != nil {
				// Location not available: the serving PLMN is reported instead
				afEventsNotification.PlmnId = request.ServingNetwork
			}
			logger.SmPolicyLog.Tracef("SM Policy Update(%s) Successfully", trigger)
		case models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_CM_SES_FAIL: // Credit Management Session Failure
			// request.CreditManageStatus
		case models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_PS_DA_OFF:
			// 3GPP PS Data Off status changed (subsclause 4.2.4.8, 5.8 in TS29512) (always)
			if smPolicyContext.Var3gppPsDataOffStatus != request.Var3gppPsDataOffStatus {
				// TODO: Handle Data off Status
				// if request.Var3gppPsDataOffStatus {
				// Block Session Service except for Exempt Serice which is described in TS22011, TS 23221
				// } else {
				// UnBlock Session Service
				// }
				smPolicyContext.Var3gppPsDataOffStatus = request.Var3gppPsDataOffStatus
			}
		case models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_DEF_QOS_CH:
			// Default QoS Change (subsclause 4.2.4.5 in TS29512) (always)
			if request.SubsDefQos == nil {
				errCause = "SubsDefQos  is nil in Trigger DEF_QOS_CH"
				break
			}
			smPolicyContext.SubsDefQos = request.SubsDefQos
			sessRuleId := fmt.Sprintf("SessRuleId-%d", smPolicyContext.PduSessionId)
			if smPolicyDecision.SessRules[sessRuleId].AuthDefQos == nil {
				tmp := smPolicyDecision.SessRules[sessRuleId]
				tmp.AuthDefQos = new(models.Pcf_SMPolCtrl_AuthorizedDefaultQos)
				smPolicyDecision.SessRules[sessRuleId] = tmp
			}
			authQos := smPolicyDecision.SessRules[sessRuleId].AuthDefQos
			authQos.Var5qi = request.SubsDefQos.Var5qi
			authQos.Arp = request.SubsDefQos.Arp
			authQos.PriorityLevel = request.SubsDefQos.PriorityLevel
			logger.SmPolicyLog.Tracef("SM Policy Update(%s) Successfully", trigger)
		// Session Ambr Change (subsclause 4.2.4.4 in TS29512) (always)
		case models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_SE_AMBR_CH:
			if request.SubsSessAmbr == nil {
				errCause = "SubsSessAmbr  is nil in Trigger SE_AMBR_CH"
				break
			}
			smPolicyContext.SubsSessAmbr = request.SubsSessAmbr
			sessRuleId := fmt.Sprintf("SessRuleId-%d", smPolicyContext.PduSessionId)
			if smPolicyDecision.SessRules[sessRuleId].AuthSessAmbr == nil {
				tmp := smPolicyDecision.SessRules[sessRuleId]
				tmp.AuthSessAmbr = new(models.Ambr)
				smPolicyDecision.SessRules[sessRuleId] = tmp
			}
			*smPolicyDecision.SessRules[sessRuleId].AuthSessAmbr = *request.SubsSessAmbr
			logger.SmPolicyLog.Tracef("SM Policy Update(%s) Successfully", trigger)
		case models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_QOS_NOTIF:
			// SMF notify PCF when receiving from RAN that QoS can/can't be guaranteed (subsclause 4.2.4.20 in TS29512) (always)
			// Resolve PCC rule references separately for each subscribed AF session.
			afNotif := models.Pcf_PolAuth_AfEventNotification{
				Event: models.Pcf_PolAuth_AfEvent_QOS_NOTIF,
			}
			afEventsNotification.EvNotifs = append(afEventsNotification.EvNotifs, afNotif)
		case models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_NO_CREDIT: // Out of Credit
		// Presence Reporting (subsclause 4.2.6.5.6, 4.2.4.16, 5.8 in TS29512)
		case models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_PRA_CH:
			// request.RepPraInfos
		case models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_SAREA_CH: // Change Of Service Area
			if request.UserLocationInfo == nil {
				errCause = "UserLocationInfo  is nil in Trigger SAREA_CH"
				break
			}
			smPolicyContext.UserLocationInfo = request.UserLocationInfo
			logger.SmPolicyLog.Tracef("SM Policy Update(%s) Successfully", trigger)
		case models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_SCNN_CH: // Change of Serving Network Function
			if request.ServNfId == nil {
				errCause = "ServNfId  is nil in Trigger SCNN_CH"
				break
			}
			smPolicyContext.ServNfId = request.ServNfId
			logger.SmPolicyLog.Tracef("SM Policy Update(%s) Successfully", trigger)
		// Revalidation TimeOut (subsclause 4.2.4.13 in TS29512)
		case models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_RE_TIMEOUT:
			// formatTimeStr := time.Now()
			// formatTimeStr = formatTimeStr.Add(time.Second * 60)
			// formatTimeStrAdd := formatTimeStr.Format(pcf_context.GetTimeformat())
			// formatTime, err := time.Parse(pcf_context.GetTimeformat(), formatTimeStrAdd)
			// if err == nil {
			// 	smPolicyDecision.RevalidationTime = &formatTime
			// }
		case models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_RES_RELEASE:
			// Outcome of request Pcc rule removal (subsclause 4.2.6.5.2, 5.8 in TS29512)
		case models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_SUCC_RES_ALLO:
			// Successful resource allocation (subsclause 4.2.6.5.5, 4.2.4.14 in TS29512)
			afNotif := models.Pcf_PolAuth_AfEventNotification{
				Event: models.Pcf_PolAuth_AfEvent_SUCCESSFUL_RESOURCES_ALLOCATION,
			}
			afEventsNotification.EvNotifs = append(afEventsNotification.EvNotifs, afNotif)
		case models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_RAT_TY_CH: // Change of RatType
			if request.RatType == "" {
				errCause = "RatType is empty in Trigger RAT_TY_CH"
				break
			}
			smPolicyContext.RatType = request.RatType
			logger.SmPolicyLog.Tracef("SM Policy Update(%s) Successfully", trigger)
		case models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_REF_QOS_IND_CH: // Change of reflective Qos Indication from UE
			smPolicyContext.RefQosIndication = request.RefQosIndication
			// TODO: modify Decision about RefQos in Pcc rule
			logger.SmPolicyLog.Tracef("SM Policy Update(%s) Successfully", trigger)
		case models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_NUM_OF_PACKET_FILTER: // Interworking Only (always)
		case models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_UE_STATUS_RESUME: // UE State Resume
			// TODO
		case models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_UE_TZ_CH: // UE TimeZome Change
			if request.UeTimeZone == "" {
				errCause = "Ue TimeZone is empty in Trigger UE_TZ_CH"
				break
			}
			smPolicyContext.UeTimeZone = request.UeTimeZone
			logger.SmPolicyLog.Tracef("SM Policy Update(%s) Successfully", trigger)
		}
	}

	// Rejected before any trigger is applied or notified to the AFs
	if errCause != "" {
		reject(util.GetProblemDetail(errCause, util.ERROR_TRIGGER_EVENT))
		return
	}
	// Unless the triggers changed the policy decision, it is left as it is now
	decisionChanged := true
	if snapshotErr == nil {
		if after, err := snapshotSmPolicyDecision(staged.PolicyDecision); err == nil {
			decisionChanged = !decisionBefore.equal(after)
		}
	}
	smPolicy.CommitUpdate(staged, decisionChanged)
	// handleRuleReports acquires ReportsMu itself and can notify AFs.
	unlock()

	// PCC Rule Error Report (subclause 4.2.4.15 in TS29512), notified with the other AF events; an
	// access network information report answers its request (subclause 4.2.4.9 in TS29512).
	resumeDeletions := p.handleRuleReports(smPolicy, afEventsNotification, request.AccuUsageReports, request.QncReports,
		request.RuleReports, slices.Contains(request.RepPolicyCtrlReqTriggers,
			models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_AN_INFO))
	// Resume deletions waiting for access network information once this request is answered,
	// as they go on modifying the SM policy.
	defer resumeDeletions()

	// Update PCF binding in BSF if binding ID exists and context has relevant changes
	if smPolicy.BsfBindingId != "" {
		if err := p.Consumer().UpdatePCFBinding(smPolicy.BsfBindingId, smPolicy); err != nil {
			logger.SmPolicyLog.Warnf("Failed to update PCF binding in BSF: %v", err)
			// Continue with policy update even if BSF update fails
		} else {
			logger.SmPolicyLog.Infof("Successfully updated PCF binding in BSF: %s", smPolicy.BsfBindingId)
		}
	}

	logger.SmPolicyLog.Tracef("SMPolicy smPolicyID[%s] Update", smPolicyId)
	// Encoded under ReportsMu, as N5 or influence data notifications may be changing the policy
	smPolicy.ReportsMu.Lock()
	body, err := encodeUpdatedSmPolicyDecision(decisionBefore, snapshotErr, smPolicy.PolicyDecision)
	smPolicy.ReportsMu.Unlock()
	if err != nil {
		logger.SmPolicyLog.Errorf("SM policy decision encoding failed: %v", err)
		problemDetail := models.ProblemDetails{
			Status: http.StatusInternalServerError, Cause: "SYSTEM_FAILURE", Detail: err.Error(),
		}
		c.Set(sbi.IN_PB_DETAILS_CTX_STR, problemDetail.Cause)
		c.JSON(http.StatusInternalServerError, problemDetail)
		return
	}
	c.Data(http.StatusOK, "application/json", body)
}

// encodeUpdatedSmPolicyDecision returns the policies of decision updated since before was taken
// (subclause 4.2.4.2 in TS29512), or the whole decision if before could not be taken (snapshotErr)
// or compared.
func encodeUpdatedSmPolicyDecision(before smPolicyDecisionSnapshot, snapshotErr error,
	decision *models.Pcf_SMPolCtrl_SmPolicyDecision,
) ([]byte, error) {
	if snapshotErr == nil {
		updated, err := updatedSmPolicyDecision(before, decision)
		if err == nil {
			return updated, nil
		}
		logger.SmPolicyLog.Warnf("SM policy decision update failed, the whole decision is returned: %v", err)
	}
	return json.Marshal(decision)
}

// appSessionNotification is an event notification to send to the AF of an AF session.
type appSessionNotification struct {
	appSession   *pcf_context.AppSessionData
	notification models.Pcf_PolAuth_EventsNotification
}

// sendAppSessionNotifications sends the event notifications to the AFs, without the lock of the
// SM policy held.
func (p *Processor) sendAppSessionNotifications(notifications []appSessionNotification) {
	for _, n := range notifications {
		p.SendAppSessionEventNotification(n.appSession, n.notification)
	}
}

// appSessionQncReports translates N7 PCC rule references (TS 29.512 4.2.4.20) to
// N5 media components and flow numbers (TS 29.514 4.2.5.4) within each report.
func appSessionQncReports(session *pcf_context.AppSessionData,
	reports []models.Pcf_SMPolCtrl_QosNotificationControlInfo,
) []models.Pcf_PolAuth_QosNotificationControlInfo {
	// Multiple AF flows can reuse one PCC rule. The session's reverse map
	// retains only one of those flows.
	keysByRule := make(map[string][]string)
	for key, id := range session.RelatedPccRuleIds {
		keysByRule[id] = append(keysByRule[id], key)
	}
	if session.RelatedPccRuleIds == nil {
		for id, key := range session.PccRuleIdMapToCompId {
			keysByRule[id] = []string{key}
		}
	}
	for _, keys := range keysByRule {
		slices.Sort(keys)
	}

	var result []models.Pcf_PolAuth_QosNotificationControlInfo
	for _, report := range reports {
		var keys []string
		for _, id := range report.RefPccRuleIds {
			keys = append(keys, keysByRule[id]...)
		}
		var flows []models.Pcf_PolAuth_Flows
		indices := make(map[int32]int)
		for _, key := range keys {
			component, sub, hasSub := strings.Cut(key, "-")
			n, err := strconv.ParseUint(component, 10, 31)
			if err != nil {
				continue
			} // Includes application-only keys (appID-...).
			comp := int32(n)
			var num uint64
			if hasSub {
				num, err = strconv.ParseUint(sub, 10, 31)
				if err != nil {
					continue
				}
			}
			i, found := indices[comp]
			if !found {
				i = len(flows)
				indices[comp] = i
				flows = append(flows, models.Pcf_PolAuth_Flows{MedCompN: comp})
			}
			// A whole-component reference covers all its subcomponents.
			if !hasSub {
				flows[i].FNums = nil
			} else if (!found || flows[i].FNums != nil) && !slices.Contains(flows[i].FNums, int32(num)) {
				flows[i].FNums = append(flows[i].FNums, int32(num))
			}
		}
		if len(flows) != 0 {
			result = append(result, models.Pcf_PolAuth_QosNotificationControlInfo{NotifType: report.NotifType, Flows: flows})
		}
	}
	return result
}

// smPolicyRelatedAppSessionNotifications returns the event notifications of the AF sessions of the
// SM policy for the events they subscribed to. The caller holds smPolicy.ReportsMu.
func (p *Processor) smPolicyRelatedAppSessionNotifications(smPolicy *pcf_context.UeSmPolicyData,
	notification models.Pcf_PolAuth_EventsNotification, usageReports []models.Pcf_SMPolCtrl_AccuUsageReport,
	qncReports []models.Pcf_SMPolCtrl_QosNotificationControlInfo,
	successRules, failRules []models.Pcf_SMPolCtrl_RuleReport,
) []appSessionNotification {
	var notifications []appSessionNotification
	for appSessionId := range smPolicy.AppSessions {
		if val, exist := p.Context().AppSessionPool.Load(appSessionId); exist {
			appSession := val.(*pcf_context.AppSessionData)
			if appSession.Deleting() {
				// No more notifications, see acceptAccessNetworkInfoForDeletions
				continue
			}
			if len(appSession.Events) == 0 {
				continue
			}
			sessionNotif := models.Pcf_PolAuth_EventsNotification{}
			for _, notif := range notification.EvNotifs {
				if _, found := appSession.Events[notif.Event]; found {
					switch notif.Event {
					case models.Pcf_PolAuth_AfEvent_ACCESS_TYPE_CHANGE:
						sessionNotif.AccessType = notification.AccessType
						sessionNotif.RatType = notification.RatType
					case models.Pcf_PolAuth_AfEvent_FAILED_RESOURCES_ALLOCATION:
						reports := failedResourcesAllocationReports(appSession, failRules)
						if reports != nil {
							sessionNotif.FailedResourcAllocReports = append(sessionNotif.FailedResourcAllocReports, reports...)
						} else {
							continue
						}
					case models.Pcf_PolAuth_AfEvent_ANI_REPORT:
						reqAnis := appSessionReqAnis(appSession)
						if !aniReportComplete(notification, reqAnis) {
							// Waits for the report answering its request
							continue
						}
						fillAccessNetworkInfo(&sessionNotif, notification, reqAnis)
						// One-time event: the subscription terminates once reported (subclause 4.2.3.14 in TS29514)
						delete(appSession.Events, models.Pcf_PolAuth_AfEvent_ANI_REPORT)
					case models.Pcf_PolAuth_AfEvent_PLMN_CHG:
						sessionNotif.PlmnId = notification.PlmnId
					case models.Pcf_PolAuth_AfEvent_QOS_NOTIF:
						sessionNotif.QncReports = appSessionQncReports(appSession, qncReports)
						if len(sessionNotif.QncReports) == 0 {
							continue
						}
					case models.Pcf_PolAuth_AfEvent_SUCCESSFUL_RESOURCES_ALLOCATION:
						// Subscription to resources allocation outcome
						if successRules == nil {
							continue
						}
						flows := make(map[int32]models.Pcf_PolAuth_Flows)
						for _, report := range successRules {
							for _, pccRuleId := range report.PccRuleIds {
								if key, exist := appSession.PccRuleIdMapToCompId[pccRuleId]; exist {
									items := strings.Split(key, "-")
									if items[0] != "appId" {
										compN, err := strconv.Atoi(items[0])
										if err != nil {
											logger.SmPolicyLog.Errorf("strconv Atoi error %+v", err)
										}
										compN32 := int32(compN)
										if len(items) == 1 {
											// Comp
											flow := models.Pcf_PolAuth_Flows{
												MedCompN: compN32,
											}
											notif.Flows = append(notif.Flows, flow)
										} else if len(items) == 2 {
											// have subComp
											fNum, err := strconv.Atoi(items[1])
											if err != nil {
												logger.SmPolicyLog.Errorf("strconv Atoi error %+v", err)
											}
											fNum32 := int32(fNum)
											flow, exist := flows[compN32]
											if !exist {
												flow = models.Pcf_PolAuth_Flows{
													MedCompN: compN32,
													FNums:    []int32{fNum32},
												}
											} else {
												flow.FNums = append(flow.FNums, fNum32)
											}
											flows[compN32] = flow
										}
									}
								}
							}
						}
						for _, flow := range flows {
							notif.Flows = append(notif.Flows, flow)
						}
						if notif.Flows == nil {
							continue
						}
					case models.Pcf_PolAuth_AfEvent_USAGE_REPORT:
						for _, report := range usageReports {
							for _, pccRuleId := range appSession.RelatedPccRuleIds {
								if pccRule, exist := appSession.SmPolicyData.PolicyDecision.PccRules[pccRuleId]; exist {
									if pccRule.RefUmData != nil && pccRule.RefUmData[0] == report.RefUmIds {
										sessionNotif.UsgRep = &models.Nef_AccumulatedUsage{
											Duration:       report.TimeUsage,
											TotalVolume:    report.VolUsage,
											UplinkVolume:   report.VolUsageUplink,
											DownlinkVolume: report.VolUsageDownlink,
										}
										break
									}
								}
							}
							if sessionNotif.UsgRep != nil {
								sessionNotif.EvNotifs = append(sessionNotif.EvNotifs, notif)
								break
							}
						}
						fallthrough
					default:
						continue
					}
					sessionNotif.EvNotifs = append(sessionNotif.EvNotifs, notif)
				}
			}
			if sessionNotif.EvNotifs != nil {
				notifications = append(notifications, appSessionNotification{appSession, sessionNotif})
			}
		}
	}
	return notifications
}

func (p *Processor) SendSMPolicyUpdateNotification(
	uri string, request *models.Pcf_SMPolCtrl_SmPolicyNotification,
) {
	if uri == "" {
		logger.SmPolicyLog.Warnln("SM Policy Update Notification Error[uri is empty]")
		return
	}

	client := util.GetNpcfSMPolicyCallbackClient()
	logger.SmPolicyLog.Infof("Send SM Policy Update Notification to SMF")
	req := SMPolCtrl.CreateSMPolicySmPolicyUpdateNotificationRequest{
		RequestBody: request,
	}
	rsp, err := client.SMPoliciesCollectionApi.CreateSMPolicySmPolicyUpdateNotification(context.Background(), uri, &req)

	switch err.(type) {
	case openapi.GenericOpenAPIError:
		logger.SmPolicyLog.Warnf("SM Policy Update Notification Error[%s]", err.Error())
		// The SMF could not install the PCC rules (subclause 4.2.3.2 in TS29512)
		if ruleReports := notificationRuleReports(err); len(ruleReports) != 0 {
			p.handleNotificationRuleReports(request.ResourceUri, ruleReports)
		}
	case error:
		logger.SmPolicyLog.Warnf("SM Policy Update Notification Failed[%s]", err.Error())
	case nil:
		logger.SmPolicyLog.Tracef("SM Policy Update Notification Success")
		if rsp == nil || rsp.CreateSMPolicySmPolicyUpdateNotificationResponse200 == nil {
			break
		}
		if reports := rsp.CreateSMPolicySmPolicyUpdateNotificationResponse200.PartialSuccessReports; reports != nil {
			// The SMF could install only some of the PCC rules (subclause 4.2.3.2 in TS29512)
			p.handleNotificationPartialSuccess(request, reports)
		} else {
			// Access network information in the UeCampingRep (subclause 4.2.3.10 in TS29512)
			p.handleNotificationAccessNetworkInfo(request, rsp.CreateSMPolicySmPolicyUpdateNotificationResponse200)
		}
	default:
		logger.SmPolicyLog.Warnf("SM Policy Update Notification Unknown Error %+v", err)
	}
}

func (p *Processor) SendSMPolicyTerminationRequestNotification(
	uri string, request *models.Pcf_SMPolCtrl_TerminationNotification,
) {
	if uri == "" {
		logger.SmPolicyLog.Warnln("SM Policy Termination Request Notification Error[uri is empty]")
		return
	}

	client := util.GetNpcfSMPolicyCallbackClient()
	req := SMPolCtrl.CreateSMPolicySmPolicyControlTerminationRequestNotificationRequest{
		RequestBody: request,
	}
	_, err := client.SMPoliciesCollectionApi.
		CreateSMPolicySmPolicyControlTerminationRequestNotification(context.Background(), uri, &req)

	switch err.(type) {
	case openapi.GenericOpenAPIError:
		logger.SmPolicyLog.Warnf("SM Policy Termination Request Notification Error[%s]", err.Error())
	case error:
		logger.SmPolicyLog.Warnf("SM Policy Termination Request Notification Failed[%s]", err.Error())
	case nil:
		logger.SmPolicyLog.Tracef("SM Policy Termination Request Notification Success")
	default:
		logger.SmPolicyLog.Warnf("SM Policy Termination Request Notification Unknown Error %+v", err)
	}
}
