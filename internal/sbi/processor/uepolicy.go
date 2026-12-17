package processor

import (
	"encoding/base64"
	"net/http"
	"regexp"

	"github.com/gin-gonic/gin"
	"github.com/mohae/deepcopy"

	"github.com/free5gc/nas/ie"
	"github.com/free5gc/openapi/models"
	pcf_context "github.com/free5gc/pcf/internal/context"
	"github.com/free5gc/pcf/internal/logger"
	"github.com/free5gc/pcf/internal/util"
	"github.com/free5gc/util/metrics/sbi"
)

// Phase 1: the slice/DNN a UE Policy steers traffic to is a fixed default, not yet configurable
// via pcfcfg.yaml - see the "Explicitly out of scope" list in the NTN-slice-steering proposal
// (free5gc/pcf#121). The S-NSSAI below is a placeholder, not an assigned operator slice value.
var ntnSliceSNSSAI = ie.SNSSAI{SST: 10, SD: "000001"}

const (
	ntnSliceDNN = "ntn-backhaul"
	// Phase 1 has one static UE policy section and does not track PTI across retransmissions
	// (TS 24.501 clause D.2.1 abnormal cases are out of scope), so both are fixed constants.
	ntnPolicyUPSC = 1
	ntnPolicyPTI  = 1
)

func (p *Processor) HandleDeleteUEPoliciesPolAssoId(c *gin.Context, polAssoId string) {
	logger.UePolicyLog.Infof("Handle UE Policy Association Delete")

	ue := p.Context().PCFUeFindByPolicyId(polAssoId)
	if ue == nil || ue.GetUeUEPolicyData(polAssoId) == nil {
		problemDetails := util.GetProblemDetail("polAssoId not found in PCF", util.CONTEXT_NOT_FOUND)
		c.Set(sbi.IN_PB_DETAILS_CTX_STR, problemDetails.Cause)
		c.JSON(int(problemDetails.Status), problemDetails)
		return
	}

	ue.DeleteUeUEPolicyData(polAssoId)
	c.Status(http.StatusNoContent)
}

func (p *Processor) HandleGetUEPoliciesPolAssoId(c *gin.Context, polAssoId string) {
	logger.UePolicyLog.Infof("Handle UE Policy Association Get")

	ue := p.Context().PCFUeFindByPolicyId(polAssoId)
	if ue == nil {
		problemDetails := util.GetProblemDetail("polAssoId not found in PCF", util.CONTEXT_NOT_FOUND)
		c.Set(sbi.IN_PB_DETAILS_CTX_STR, problemDetails.Cause)
		c.JSON(int(problemDetails.Status), problemDetails)
		return
	}
	data := ue.GetUeUEPolicyData(polAssoId)
	if data == nil {
		problemDetails := util.GetProblemDetail("polAssoId not found in PCF", util.CONTEXT_NOT_FOUND)
		c.Set(sbi.IN_PB_DETAILS_CTX_STR, problemDetails.Cause)
		c.JSON(int(problemDetails.Status), problemDetails)
		return
	}

	rsp := models.Pcf_UEPolCtrl_PolicyAssociation{
		UePolicy: base64.StdEncoding.EncodeToString(data.UePolicy),
	}
	c.JSON(http.StatusOK, rsp)
}

func (p *Processor) HandleUpdatePostUEPoliciesPolAssoId(
	c *gin.Context,
	polAssoId string,
	req models.Pcf_UEPolCtrl_PolicyAssociationUpdateRequest,
) {
	logger.UePolicyLog.Infof("Handle UE Policy Association Update")

	ue := p.Context().PCFUeFindByPolicyId(polAssoId)
	if ue == nil {
		problemDetails := util.GetProblemDetail("polAssoId not found in PCF", util.CONTEXT_NOT_FOUND)
		c.Set(sbi.IN_PB_DETAILS_CTX_STR, problemDetails.Cause)
		c.JSON(int(problemDetails.Status), problemDetails)
		return
	}
	data := ue.GetUeUEPolicyData(polAssoId)
	if data == nil {
		problemDetails := util.GetProblemDetail("polAssoId not found in PCF", util.CONTEXT_NOT_FOUND)
		c.Set(sbi.IN_PB_DETAILS_CTX_STR, problemDetails.Cause)
		c.JSON(int(problemDetails.Status), problemDetails)
		return
	}

	// Phase 1 scope: no dynamic rule re-evaluation on event triggers (LOC_CH/PRA_CH) - only
	// NotificationUri can be updated. The static URSP already delivered does not change.
	if req.NotificationUri != "" {
		ue.UEPolicyMu.Lock()
		data.NotificationUri = req.NotificationUri
		ue.UEPolicyMu.Unlock()
	}

	c.JSON(http.StatusOK, models.Pcf_UEPolCtrl_PolicyUpdate{})
}

func (p *Processor) HandlePostUEPolicies(
	c *gin.Context,
	polAssoId string,
	req models.Pcf_UEPolCtrl_PolicyAssociationRequest,
) {
	logger.UePolicyLog.Infof("Handle UE Policy Create Request")

	response, locationHeader, problemDetails := p.PostUEPoliciesProcedure(polAssoId, req)
	if response != nil {
		c.Header("Location", locationHeader)
		c.JSON(http.StatusCreated, response)
		return
	}
	c.Set(sbi.IN_PB_DETAILS_CTX_STR, problemDetails.Cause)
	c.JSON(int(problemDetails.Status), problemDetails)
}

// mccPattern/mncPattern match the TS 23.003 clause 12.1 digit-string format for MCC (3 digits)
// and MNC (2-3 digits), the same format ie.PlmnId.MarshalBinary requires.
var mccPattern = regexp.MustCompile(`^\d{3}$`)
var mncPattern = regexp.MustCompile(`^\d{2,3}$`)

func (p *Processor) PostUEPoliciesProcedure(polAssoId string,
	req models.Pcf_UEPolCtrl_PolicyAssociationRequest,
) (*models.Pcf_UEPolCtrl_PolicyAssociation, string, *models.ProblemDetails) {
	// Validate before creating any state, so a malformed request never leaves behind an
	// orphaned UeContext (or UEPolicyData entry) that nothing ever cleans up. This also makes
	// the encoder call below effectively infallible for real requests - ntnSliceSNSSAI/DNN are
	// fixed constants, so a validated ServingPlmn is the only variable encoder input.
	if req.ServingPlmn == nil ||
		!mccPattern.MatchString(req.ServingPlmn.Mcc) || !mncPattern.MatchString(req.ServingPlmn.Mnc) {
		problemDetail := util.GetProblemDetail("Missing Mandatory IE", util.ERROR_REQUEST_PARAMETERS)
		return nil, "", &problemDetail
	}

	pcfSelf := p.Context()

	// NewPCFUe is safe to call unconditionally: it returns the existing UeContext via
	// LoadOrStore if one is already in UePool for this Supi, atomically, so there is no
	// check-then-act window between a Load and a would-be Store here.
	ue, err := pcfSelf.NewPCFUe(req.Supi)
	if err != nil {
		problemDetail := util.GetProblemDetail("Supi Format Error", util.ERROR_REQUEST_PARAMETERS)
		return nil, "", &problemDetail
	}

	uePolicy, assolId := ue.NewUeUEPolicyData(req)

	uePolicyBytes, err := pcf_context.BuildStaticSliceSteeringURSPCommand(
		ntnPolicyPTI, ntnPolicyUPSC, req.ServingPlmn.Mcc, req.ServingPlmn.Mnc, ntnSliceSNSSAI, ntnSliceDNN,
	)
	if err != nil {
		ue.DeleteUeUEPolicyData(assolId)
		// CompareAndDelete only removes the pool entry if it is still exactly this ue pointer,
		// so a concurrent request that is legitimately using the same UeContext for other data
		// (e.g. AM Policy) is never torn down here.
		pcfSelf.UePool.CompareAndDelete(ue.Supi, ue)
		problemDetail := util.GetProblemDetail("Failed to build UE Policy", util.USER_UNKNOWN)
		logger.UePolicyLog.Errorf("BuildStaticSliceSteeringURSP error[%+v]", err)
		return nil, "", &problemDetail
	}
	uePolicy.UePolicy = uePolicyBytes

	response := &models.Pcf_UEPolCtrl_PolicyAssociation{
		Request:  deepcopy.Copy(&req).(*models.Pcf_UEPolCtrl_PolicyAssociationRequest),
		UePolicy: base64.StdEncoding.EncodeToString(uePolicyBytes),
	}
	locationHeader := util.GetResourceUri(models.Nrf_NFMgmt_ServiceName_NPCF_UE_POLICY_CONTROL, assolId)
	logger.UePolicyLog.Tracef("UEPolicy association Id[%s] Create", assolId)
	return response, locationHeader, nil
}
