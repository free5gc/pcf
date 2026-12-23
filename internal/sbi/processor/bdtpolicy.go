package processor

import (
	"fmt"
	"hash/crc32"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/mohae/deepcopy"

	"github.com/free5gc/openapi/models"
	"github.com/free5gc/openapi/nrf/NFDisc"
	"github.com/free5gc/openapi/udr/DR"
	pcf_context "github.com/free5gc/pcf/internal/context"
	"github.com/free5gc/pcf/internal/logger"
	"github.com/free5gc/pcf/internal/util"
	"github.com/free5gc/util/metrics/sbi"
)

func (p *Processor) HandleGetBDTPolicyContextRequest(
	c *gin.Context,
	bdtPolicyID string,
) {
	// step 1: log
	logger.BdtPolicyLog.Infof("Handle GetBDTPolicyContext")

	// step 2: handle the message
	logger.BdtPolicyLog.Traceln("Handle BDT Policy GET")
	// check bdtPolicyID from pcfUeContext
	if value, ok := p.Context().BdtPolicyPool.Load(bdtPolicyID); ok {
		bdtPolicy := value.(*models.Pcf_BDTPolCtrl_BdtPolicy)
		c.JSON(http.StatusOK, bdtPolicy)
		return
	} else {
		// not found
		problemDetails := util.GetProblemDetail("Can't find bdtPolicyID related resource", util.CONTEXT_NOT_FOUND)
		logger.BdtPolicyLog.Warn(problemDetails.Detail)
		c.Set(sbi.IN_PB_DETAILS_CTX_STR, problemDetails.Cause)
		c.JSON(int(problemDetails.Status), problemDetails)
		return
	}
}

// UpdateBDTPolicy - Update an Individual BDT policy (choose policy data)
func (p *Processor) HandleUpdateBDTPolicyContextProcedure(
	c *gin.Context,
	bdtPolicyID string,
	bdtPolicyDataPatch models.Pcf_BDTPolCtrl_BdtPolicyDataPatch,
) {
	// step 1: log
	logger.BdtPolicyLog.Infof("Handle UpdateBDTPolicyContext")

	// step 2: handle the message
	logger.BdtPolicyLog.Infoln("Handle BDTPolicyUpdate")
	// check bdtPolicyID from pcfUeContext
	pcfSelf := p.Context()

	// Serialize PATCH from snapshot load through publication, without blocking GET.
	// Fixed stripes bound lock storage even for unknown policy IDs.
	lock := &pcfSelf.BdtWriteLocks[crc32.ChecksumIEEE([]byte(bdtPolicyID))%uint32(len(pcfSelf.BdtWriteLocks))]
	lock.Lock()
	defer lock.Unlock()

	var bdtPolicy *models.Pcf_BDTPolCtrl_BdtPolicy
	if value, ok := pcfSelf.BdtPolicyPool.Load(bdtPolicyID); ok {
		bdtPolicy = value.(*models.Pcf_BDTPolCtrl_BdtPolicy)
	} else {
		// not found
		problemDetail := util.GetProblemDetail("Can't find bdtPolicyID related resource", util.CONTEXT_NOT_FOUND)
		logger.BdtPolicyLog.Warn(problemDetail.Detail)
		c.Set(sbi.IN_PB_DETAILS_CTX_STR, problemDetail.Cause)
		c.JSON(int(problemDetail.Status), problemDetail)
		return
	}

	for _, policy := range bdtPolicy.BdtPolData.TransfPolicies {
		if policy.TransPolicyId == bdtPolicyDataPatch.SelTransPolicyId {
			// Copy both pointer levels. The request and transfer list remain read-only.
			updated := *bdtPolicy
			polData := *bdtPolicy.BdtPolData
			updated.BdtPolData = &polData
			polReq := bdtPolicy.BdtReqData
			polData.SelTransPolicyId = bdtPolicyDataPatch.SelTransPolicyId
			bdtData := models.Udr_DR_BdtData{
				AspId:       polReq.AspId,
				TransPolicy: &policy,
				BdtRefId:    polData.BdtRefId,
			}
			if polReq.NwAreaInfo != nil {
				bdtData.NwAreaInfo = polReq.NwAreaInfo
			}

			udrUri := p.getDefaultUdrUri(pcfSelf)
			if udrUri == "" {
				// Can't find any UDR support this Ue
				pd := &models.ProblemDetails{
					Status: http.StatusServiceUnavailable,
					Detail: "Can't find any UDR which supported to this PCF",
				}
				logger.BdtPolicyLog.Warn(pd.Detail)
				c.Set(sbi.IN_PB_DETAILS_CTX_STR, pd.Detail)
				c.JSON(int(pd.Status), pd)
				return
			}
			pd, err := p.Consumer().CreateBdtData(udrUri, &bdtData)
			if err != nil {
				logger.BdtPolicyLog.Warnf("UDR Put BdtDate error[%s]", err.Error())
				c.Set(sbi.IN_PB_DETAILS_CTX_STR, "UDR Put BdtDate error")
				c.JSON(http.StatusInternalServerError, err.Error())
				return
			} else if pd != nil {
				logger.BdtPolicyLog.Warnf("UDR Put BdtDate fault[%s]", pd.Detail)
				c.Set(sbi.IN_PB_DETAILS_CTX_STR, pd.Cause)
				c.JSON(int(pd.Status), pd)
				return
			}

			pcfSelf.BdtPolicyPool.Store(bdtPolicyID, &updated)
			logger.BdtPolicyLog.Tracef("bdtPolicyID[%s] has Updated with SelTransPolicyId[%d]",
				bdtPolicyID, bdtPolicyDataPatch.SelTransPolicyId)
			c.JSON(http.StatusOK, &updated)
			return
		}
	}
	problemDetail := util.GetProblemDetail(
		fmt.Sprintf("Can't find TransPolicyId[%d] in TransfPolicies with bdtPolicyID[%s]",
			bdtPolicyDataPatch.SelTransPolicyId, bdtPolicyID),
		util.CONTEXT_NOT_FOUND)
	logger.BdtPolicyLog.Warn(problemDetail.Detail)
	c.Set(sbi.IN_PB_DETAILS_CTX_STR, problemDetail.Cause)
	c.JSON(int(problemDetail.Status), problemDetail)
}

// CreateBDTPolicy - Create a new Individual BDT policy
func (p *Processor) HandleCreateBDTPolicyContextRequest(
	c *gin.Context,
	requestMsg models.Pcf_BDTPolCtrl_BdtReqData,
) {
	// step 1: log
	logger.BdtPolicyLog.Infof("Handle CreateBdtPolicyContext")

	var problemDetails *models.ProblemDetails

	// step 2: retrieve request and check mandatory contents
	if requestMsg.AspId == "" || requestMsg.DesTimeInt == nil || requestMsg.NumOfUes == 0 || requestMsg.VolPerUe == nil {
		logger.BdtPolicyLog.Errorf("Required BdtReqData not found: AspId[%+v], DesTimeInt[%+v], NumOfUes[%+v], VolPerUe[%+v]",
			requestMsg.AspId, requestMsg.DesTimeInt, requestMsg.NumOfUes, requestMsg.VolPerUe)
		c.Set(sbi.IN_PB_DETAILS_CTX_STR, http.StatusText(http.StatusNotFound))
		c.JSON(http.StatusNotFound, nil)
		return
	}

	// // step 3: handle the message

	response := &models.Pcf_BDTPolCtrl_BdtPolicy{}
	logger.BdtPolicyLog.Traceln("Handle BDT Policy Create")

	pcfSelf := p.Context()
	udrUri := p.getDefaultUdrUri(pcfSelf)
	if udrUri == "" {
		// Can't find any UDR support this Ue
		problemDetails = &models.ProblemDetails{
			Status: http.StatusServiceUnavailable,
			Detail: "Can't find any UDR which supported to this PCF",
		}
		logger.BdtPolicyLog.Warn(problemDetails.Detail)
		c.Set(sbi.IN_PB_DETAILS_CTX_STR, problemDetails.Detail)
		c.JSON(int(problemDetails.Status), problemDetails)
		return
	}
	pcfSelf.SetDefaultUdrURI(udrUri)

	// Query BDT DATA array from UDR
	req := DR.ReadBdtDataRequest{}
	resp, problemDetails, err := p.Consumer().CreateBdtPolicyContext(udrUri, &req)
	if err != nil {
		problemDetails = &models.ProblemDetails{
			Status: http.StatusServiceUnavailable,
			Detail: "Query to UDR failed",
		}
		logger.BdtPolicyLog.Warn("Query to UDR failed")
		c.Set(sbi.IN_PB_DETAILS_CTX_STR, problemDetails.Detail)
		c.JSON(int(problemDetails.Status), problemDetails)
		return
	} else if problemDetails != nil {
		c.Set(sbi.IN_PB_DETAILS_CTX_STR, problemDetails.Cause)
		c.JSON(int(problemDetails.Status), problemDetails)
		return
	}

	bdtDatas := resp.Udr_DR_BdtData
	// TODO: decide BDT Policy from other bdt policy data
	copiedBdtReqData := deepcopy.Copy(requestMsg).(models.Pcf_BDTPolCtrl_BdtReqData)
	response.BdtReqData = &copiedBdtReqData
	var bdtData *models.Udr_DR_BdtData
	var bdtPolicyData models.Pcf_BDTPolCtrl_BdtPolicyData
	for _, data := range bdtDatas {
		// If ASP has exist, use its background data policy
		if requestMsg.AspId == data.AspId {
			bdtData = &data
			break
		}
	}
	// Only support one bdt policy, TODO: more policy for decision
	if bdtData != nil {
		// found
		// modify policy according to new request
		if bdtData.TransPolicy == nil {
			// The transfer policy is optional in the UDR BDT data, so fall back to
			// the default policy used for new records instead of dereferencing nil.
			bdtData.TransPolicy = getDefaultTransferPolicy(1, *copiedBdtReqData.DesTimeInt)
		}
		bdtData.TransPolicy.RecTimeInt = copiedBdtReqData.DesTimeInt
	} else {
		// use default bdt policy, TODO: decide bdt transfer data policy
		bdtData = &models.Udr_DR_BdtData{
			AspId:       requestMsg.AspId,
			BdtRefId:    uuid.New().String(),
			TransPolicy: getDefaultTransferPolicy(1, *copiedBdtReqData.DesTimeInt),
		}
	}
	if requestMsg.NwAreaInfo != nil {
		bdtData.NwAreaInfo = requestMsg.NwAreaInfo
	}
	bdtPolicyData.SelTransPolicyId = bdtData.TransPolicy.TransPolicyId
	// no support feature in subclause 5.8 of TS29554
	bdtPolicyData.BdtRefId = bdtData.BdtRefId
	bdtPolicyData.TransfPolicies = append(bdtPolicyData.TransfPolicies, *bdtData.TransPolicy)
	response.BdtPolData = &bdtPolicyData
	bdtPolicyID, allocID, err := pcfSelf.AllocBdtPolicyID()
	if err != nil {
		problemDetails = &models.ProblemDetails{
			Status: http.StatusServiceUnavailable,
			Detail: "Allocate bdtPolicyID failed",
		}
		logger.BdtPolicyLog.Warn("Allocate bdtPolicyID failed")
		c.Set(sbi.IN_PB_DETAILS_CTX_STR, problemDetails.Detail)
		c.JSON(int(problemDetails.Status), problemDetails)
		return
	}

	// Update UDR BDT Data(PUT)
	problemDetails, err = p.Consumer().CreateBdtData(udrUri, bdtData)
	if err != nil || problemDetails != nil {
		pcfSelf.BdtPolicyIDGenerator.FreeID(allocID)
	}
	if err != nil {
		logger.BdtPolicyLog.Warnf("UDR Put BdtDate error[%s]", err.Error())
		c.Set(sbi.IN_PB_DETAILS_CTX_STR, "UDR Put BdtDate error")
		c.JSON(http.StatusInternalServerError, err.Error())
		return
	} else if problemDetails != nil {
		logger.BdtPolicyLog.Warnf("UDR Put BdtDate fault[%s]", problemDetails.Detail)
		c.Set(sbi.IN_PB_DETAILS_CTX_STR, problemDetails.Cause)
		c.JSON(int(problemDetails.Status), problemDetails)
		return
	}

	pcfSelf.BdtPolicyPool.Store(bdtPolicyID, response)
	locationHeader := util.GetResourceUri(models.Nrf_NFMgmt_ServiceName_NPCF_BDTPOLICYCONTROL, bdtPolicyID)
	logger.BdtPolicyLog.Tracef("BDT Policy Id[%s] Create", bdtPolicyID)

	c.Header("Location", locationHeader)
	c.JSON(http.StatusCreated, response)
}

func (p *Processor) getDefaultUdrUri(context *pcf_context.PCFContext) string {
	context.DefaultUdrURILock.RLock()
	defer context.DefaultUdrURILock.RUnlock()
	if context.DefaultUdrURI != "" {
		return context.DefaultUdrURI
	}
	param := NFDisc.SearchNFInstancesRequest{
		ServiceNames: []models.Nrf_NFMgmt_ServiceName{models.Nrf_NFMgmt_ServiceName_NUDR_DR},
	}
	resp, err := p.Consumer().SendSearchNFInstances(
		context.NrfUri,
		models.Nrf_NFMgmt_NFType_UDR,
		models.Nrf_NFMgmt_NFType_PCF,
		param,
	)
	if err != nil {
		return ""
	}
	return util.SearchNFServiceUri(resp.NfInstances, models.Nrf_NFMgmt_ServiceName_NUDR_DR)
}

// get default background data transfer policy
func getDefaultTransferPolicy(
	transferPolicyId int32,
	timeWindow models.Nef_TimeWindow,
) *models.Pcf_BDTPolCtrl_TransferPolicy {
	return &models.Pcf_BDTPolCtrl_TransferPolicy{
		TransPolicyId: transferPolicyId,
		RecTimeInt:    &timeWindow,
		RatingGroup:   1,
	}
}
