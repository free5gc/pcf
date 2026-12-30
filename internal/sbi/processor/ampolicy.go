package processor

import (
	"errors"
	"fmt"
	"net/http"
	"reflect"

	"github.com/gin-gonic/gin"
	"github.com/mohae/deepcopy"

	"github.com/free5gc/openapi"
	"github.com/free5gc/openapi/models"
	pcf_context "github.com/free5gc/pcf/internal/context"
	"github.com/free5gc/pcf/internal/logger"
	"github.com/free5gc/pcf/internal/util"
	"github.com/free5gc/util/metrics/sbi"
)

func (p *Processor) HandleDeletePoliciesPolAssoId(
	c *gin.Context,
	polAssoId string,
) {
	logger.AmPolicyLog.Infof("Handle AM Policy Association Delete")

	ue := p.Context().PCFUeFindByPolicyId(polAssoId)
	if ue != nil {
		ue.AMPolicyMu.Lock()
	}
	if ue == nil || ue.AMPolicyData[polAssoId] == nil {
		if ue != nil {
			ue.AMPolicyMu.Unlock()
		}
		problemDetails := util.GetProblemDetail("polAssoId not found in PCF", util.CONTEXT_NOT_FOUND)
		c.Set(sbi.IN_PB_DETAILS_CTX_STR, problemDetails.Cause)
		c.JSON(int(problemDetails.Status), problemDetails)
		return
	}

	delete(ue.AMPolicyData, polAssoId)
	ue.AMPolicyMu.Unlock()
	c.Status(http.StatusNoContent)
}

// PoliciesPolAssoIdGet -
func (p *Processor) HandleGetPoliciesPolAssoId(
	c *gin.Context,
	polAssoId string,
) {
	logger.AmPolicyLog.Infof("Handle AM Policy Association Get")

	ue := p.Context().PCFUeFindByPolicyId(polAssoId)
	if ue != nil {
		ue.AMPolicyMu.RLock()
	}
	if ue == nil || ue.AMPolicyData[polAssoId] == nil {
		if ue != nil {
			ue.AMPolicyMu.RUnlock()
		}
		problemDetails := util.GetProblemDetail("polAssoId not found  in PCF", util.CONTEXT_NOT_FOUND)
		c.Set(sbi.IN_PB_DETAILS_CTX_STR, problemDetails.Cause)
		c.JSON(int(problemDetails.Status), problemDetails)
		return
	}
	amPolicyData := ue.AMPolicyData[polAssoId]
	rsp := models.Pcf_AMPolCtrl_PolicyAssociation{
		SuppFeat: amPolicyData.SuppFeat,
	}
	if amPolicyData.Rfsp != 0 {
		rsp.Rfsp = amPolicyData.Rfsp
	}
	if amPolicyData.ServAreaRes != nil {
		rsp.ServAreaRes = amPolicyData.ServAreaRes
	}
	if amPolicyData.Triggers != nil {
		rsp.Triggers = amPolicyData.Triggers
		for _, trigger := range amPolicyData.Triggers {
			if trigger == models.Pcf_AMPolCtrl_RequestTrigger_PRA_CH {
				rsp.Pras = amPolicyData.Pras
				break
			}
		}
	}
	ue.AMPolicyMu.RUnlock()
	c.JSON(http.StatusOK, rsp)
}

func (p *Processor) HandleUpdatePostPoliciesPolAssoId(
	c *gin.Context,
	polAssoId string,
	policyAssociationUpdateRequest models.Pcf_AMPolCtrl_PolicyAssociationUpdateRequest,
) {
	logger.AmPolicyLog.Infof("Handle AM Policy Association Update")

	response, problemDetails := p.UpdatePostPoliciesPolAssoIdProcedure(polAssoId, policyAssociationUpdateRequest)
	if response != nil {
		c.JSON(http.StatusOK, response)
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
	c.JSON(int(problemDetails.Status), problemDetails)
}

func (p *Processor) UpdatePostPoliciesPolAssoIdProcedure(polAssoId string,
	policyAssociationUpdateRequest models.Pcf_AMPolCtrl_PolicyAssociationUpdateRequest,
) (*models.Pcf_AMPolCtrl_PolicyUpdate, *models.ProblemDetails) {
	ue := p.Context().PCFUeFindByPolicyId(polAssoId)
	if ue != nil {
		ue.AMPolicyMu.Lock()
		defer ue.AMPolicyMu.Unlock()
	}
	if ue == nil || ue.AMPolicyData[polAssoId] == nil {
		problemDetails := util.GetProblemDetail("polAssoId not found  in PCF", util.CONTEXT_NOT_FOUND)
		return nil, &problemDetails
	}

	amPolicyData := ue.AMPolicyData[polAssoId]
	var response models.Pcf_AMPolCtrl_PolicyUpdate
	if policyAssociationUpdateRequest.NotificationUri != "" {
		amPolicyData.NotificationUri = policyAssociationUpdateRequest.NotificationUri
	}
	if policyAssociationUpdateRequest.AltNotifIpv4Addrs != nil {
		amPolicyData.AltNotifIpv4Addrs = policyAssociationUpdateRequest.AltNotifIpv4Addrs
	}
	if policyAssociationUpdateRequest.AltNotifIpv6Addrs != nil {
		amPolicyData.AltNotifIpv6Addrs = policyAssociationUpdateRequest.AltNotifIpv6Addrs
	}
	for _, trigger := range policyAssociationUpdateRequest.Triggers {
		// TODO: Modify the value according to policies
		switch trigger {
		case models.Pcf_AMPolCtrl_RequestTrigger_LOC_CH:
			// TODO: report to AF subscriber
			if policyAssociationUpdateRequest.UserLoc == nil {
				problemDetail := util.GetProblemDetail("UserLoc are nli", util.ERROR_REQUEST_PARAMETERS)
				logger.AmPolicyLog.Warnln(
					"UserLoc doesn't exist in Policy Association Requset Update while Triggers include LOC_CH")
				return nil, &problemDetail
			}
			amPolicyData.UserLoc = policyAssociationUpdateRequest.UserLoc
			logger.AmPolicyLog.Infof("Ue[%s] UserLocation %+v", ue.Supi, amPolicyData.UserLoc)
		case models.Pcf_AMPolCtrl_RequestTrigger_PRA_CH:
			if policyAssociationUpdateRequest.PraStatuses == nil {
				problemDetail := util.GetProblemDetail("PraStatuses are nli", util.ERROR_REQUEST_PARAMETERS)
				logger.AmPolicyLog.Warnln("PraStatuses doesn't exist in Policy Association",
					"Requset Update while Triggers include PRA_CH")
				return nil, &problemDetail
			}
			for praId, praInfo := range policyAssociationUpdateRequest.PraStatuses {
				// TODO: report to AF subscriber
				logger.AmPolicyLog.Infof("Policy Association Presence Id[%s] change state to %s", praId, praInfo.PresenceState)
			}
		case models.Pcf_AMPolCtrl_RequestTrigger_SERV_AREA_CH:
			if policyAssociationUpdateRequest.ServAreaRes == nil {
				problemDetail := util.GetProblemDetail("ServAreaRes are nli", util.ERROR_REQUEST_PARAMETERS)
				logger.AmPolicyLog.Warnln("ServAreaRes doesn't exist in Policy Association",
					"Requset Update while Triggers include SERV_AREA_CH")
				return nil, &problemDetail
			} else {
				amPolicyData.ServAreaRes = policyAssociationUpdateRequest.ServAreaRes
				response.ServAreaRes = policyAssociationUpdateRequest.ServAreaRes
			}
		case models.Pcf_AMPolCtrl_RequestTrigger_RFSP_CH:
			if policyAssociationUpdateRequest.Rfsp == 0 {
				problemDetail := util.GetProblemDetail("Rfsp are nli", util.ERROR_REQUEST_PARAMETERS)
				logger.AmPolicyLog.Warnln("Rfsp doesn't exist in Policy Association Requset Update while Triggers include RFSP_CH")
				return nil, &problemDetail
			} else {
				amPolicyData.Rfsp = policyAssociationUpdateRequest.Rfsp
				response.Rfsp = policyAssociationUpdateRequest.Rfsp
			}
		}
	}
	// TODO: handle TraceReq
	// TODO: Change Request Trigger Policies if needed
	response.Triggers = amPolicyData.Triggers
	// TODO: Change Policies if needed
	// rsp.Pras
	return &response, nil
}

// Create AM Policy
func (p *Processor) HandlePostPolicies(
	c *gin.Context,
	polAssoId string,
	policyAssociationRequest models.Pcf_AMPolCtrl_PolicyAssociationRequest,
) {
	logger.AmPolicyLog.Infof("Handle AM Policy Create Request")

	response, locationHeader, problemDetails := p.PostPoliciesProcedure(polAssoId, policyAssociationRequest)
	if response != nil {
		// TODO: set gin header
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
	c.JSON(int(problemDetails.Status), problemDetails)
}

func (p *Processor) PostPoliciesProcedure(polAssoId string,
	policyAssociationRequest models.Pcf_AMPolCtrl_PolicyAssociationRequest,
) (*models.Pcf_AMPolCtrl_PolicyAssociation, string, *models.ProblemDetails) {
	var response models.Pcf_AMPolCtrl_PolicyAssociation
	pcfSelf := p.Context()
	var ue *pcf_context.UeContext
	if val, ok := pcfSelf.UePool.Load(policyAssociationRequest.Supi); ok {
		ue = val.(*pcf_context.UeContext)
	}
	newUE := ue == nil
	if newUE {
		if newUe, err := pcf_context.NewUeContext(policyAssociationRequest.Supi); err != nil {
			// supi format dose not match "imsi-..."
			problemDetail := util.GetProblemDetail("Supi Format Error", util.ERROR_REQUEST_PARAMETERS)
			logger.AmPolicyLog.Errorln(err.Error())
			return nil, "", &problemDetail
		} else {
			ue = newUe
		}
	}
	// The UDR client only needs the SUPI and URI. Resolve and query it
	// before taking the lock that protects association creation.
	lookup := &pcf_context.UeContext{Supi: ue.Supi, UdrUri: p.getUdrUri(ue)}
	if lookup.UdrUri == "" {
		problemDetail := util.GetProblemDetail("Can't find corresponding UDR with UE", util.SYSTEM_FAILURE)
		logger.AmPolicyLog.Errorf("Can't find corresponding UDR with UE[%s]", ue.Supi)
		return nil, "", &problemDetail
	}

	rsp, problemDetail, err := p.Consumer().GetAccessAndMobilityPolicyData(lookup)
	if err != nil {
		logger.AmPolicyLog.Errorf("Get Access And Mobility Policy Data Error Problem[%+v]", err)
		problemDetail := udrReadProblem("Can't find UE AM Policy Data in UDR", err)
		return nil, "", &problemDetail
	} else if problemDetail != nil {
		logger.AmPolicyLog.Errorf("Get Access And Mobility Policy Data Failed Problem[%+v]", problemDetail)
		problemDetail := udrReadProblem("Can't find UE AM Policy Data in UDR", nil)
		return nil, "", &problemDetail
	}

	if newUE {
		ue.UdrUri = lookup.UdrUri
		actual, _ := pcfSelf.UePool.LoadOrStore(ue.Supi, ue)
		ue = actual.(*pcf_context.UeContext)
	}
	response.Request = deepcopy.Copy(&policyAssociationRequest).(*models.Pcf_AMPolCtrl_PolicyAssociationRequest)
	ue.AMPolicyMu.Lock()
	if ue.UdrUri == "" {
		ue.UdrUri = lookup.UdrUri
	}
	assolId := fmt.Sprintf("%s-%d", ue.Supi, ue.PolAssociationIDGenerator)
	amPolicy := ue.NewUeAMPolicyData(assolId, policyAssociationRequest)
	amPolicy.AmPolicyData = rsp

	// TODO: according to PCF Policy to determine ServAreaRes, Rfsp, SuppFeat
	// amPolicy.ServAreaRes =
	// amPolicy.Rfsp =
	var requestSuppFeat openapi.SupportedFeature
	if suppFeat, err := openapi.NewSupportedFeature(policyAssociationRequest.SuppFeat); err != nil {
		logger.AmPolicyLog.Warnln(err)
	} else {
		requestSuppFeat = suppFeat
	}
	amPolicy.SuppFeat = pcfSelf.PcfSuppFeats[models.
		Nrf_NFMgmt_ServiceName_NPCF_AM_POLICY_CONTROL].NegotiateWith(
		requestSuppFeat).String()
	if amPolicy.Rfsp != 0 {
		response.Rfsp = amPolicy.Rfsp
	}
	response.SuppFeat = amPolicy.SuppFeat
	// TODO: add Reports
	// rsp.Triggers
	// rsp.Pras
	ue.PolAssociationIDGenerator++
	ue.AMPolicyMu.Unlock()
	// Create location header for update, delete, get
	locationHeader := util.GetResourceUri(models.Nrf_NFMgmt_ServiceName_NPCF_AM_POLICY_CONTROL, assolId)
	logger.AmPolicyLog.Tracef("AMPolicy association Id[%s] Create", assolId)

	// if consumer is AMF then subscribe this AMF Status
	if policyAssociationRequest.Guami != nil {
		// if policyAssociationRequest.Guami has been subscribed, then no need to subscribe again
		needSubscribe := true
		pcfSelf.AMFStatusSubsData.Range(func(key, value interface{}) bool {
			data := value.(pcf_context.AMFStatusSubscriptionData)
			for _, guami := range data.GuamiList {
				if reflect.DeepEqual(guami, *policyAssociationRequest.Guami) {
					needSubscribe = false
					break
				}
			}
			// if no need to subscribe => stop iteration
			return needSubscribe
		})

		if needSubscribe {
			logger.AmPolicyLog.Debugf("Subscribe AMF status change[GUAMI: %+v]", *policyAssociationRequest.Guami)
			amfUri := p.Consumer().SendNFInstancesAMF(pcfSelf.NrfUri,
				*policyAssociationRequest.Guami, models.Nrf_NFMgmt_ServiceName_NAMF_COMM)
			if amfUri != "" {
				problemDetails, err := p.Consumer().AmfStatusChangeSubscribe(amfUri,
					[]models.Guami{*policyAssociationRequest.Guami})
				if err != nil {
					logger.AmPolicyLog.Errorf("Subscribe AMF status change error[%+v]", err)
				} else if problemDetails != nil {
					logger.AmPolicyLog.Errorf("Subscribe AMF status change failed[%+v]", problemDetails)
				}
			}
		} else {
			logger.AmPolicyLog.Debugf("AMF status[GUAMI: %+v] has been subscribed", *policyAssociationRequest.Guami)
		}
	}
	return &response, locationHeader, nil
}

// Send AM Policy Update to AMF if policy has been terminated
func (p *Processor) SendAMPolicyTerminationRequestNotification(ue *pcf_context.UeContext,
	PolId string, request models.Pcf_AMPolCtrl_TerminationNotification,
) {
	if ue == nil {
		logger.AmPolicyLog.Warnln("Policy Assocition Termination Request Notification Error[Ue is nil]")
		return
	}
	ue.AMPolicyMu.RLock()
	amPolicyData := ue.AMPolicyData[PolId]
	if amPolicyData == nil {
		ue.AMPolicyMu.RUnlock()
		logger.AmPolicyLog.Warnf(
			"Policy Assocition Termination Request Notification Error[Can't find polAssoId[%s] in UE(%s)]", PolId, ue.Supi)
		return
	}

	uri := amPolicyData.NotificationUri
	ue.AMPolicyMu.RUnlock()

	if uri != "" {
		pd, err := p.Consumer().SendAMPolicyAssociationPolicyAssocitionTerminationRequestNotification(uri, &request)
		if err != nil {
			logger.AmPolicyLog.Warnf("Policy Assocition Termination Request Notification Error[%s]", err.Error())
			return
		} else if pd != nil {
			logger.AmPolicyLog.Warnf("Policy Assocition Termination Request Notification Fault[%s]", pd.Detail)
			return
		}
		return
	}
}

// udrReadProblem returns the problem for policy data that the PCF could not read from the UDR. Only after
// a 404 the PCF knows that the UDR has no such data for the user.
func udrReadProblem(detail string, err error) models.ProblemDetails {
	var apiErr openapi.GenericOpenAPIError
	if errors.As(err, &apiErr) && apiErr.ErrorStatus == http.StatusNotFound {
		return util.GetProblemDetail(detail, util.USER_UNKNOWN)
	}
	return util.GetProblemDetail(detail, util.SYSTEM_FAILURE)
}

// returns UDR Uri of Ue, if ue.UdrUri dose not exist, query NRF to get supported Udr Uri
func (p *Processor) getUdrUri(ue *pcf_context.UeContext) string {
	ue.AMPolicyMu.RLock()
	uri := ue.UdrUri
	ue.AMPolicyMu.RUnlock()
	if uri != "" {
		return uri
	}
	return p.Consumer().SendNFInstancesUDR(p.Context().NrfUri, ue.Supi)
}
