package consumer

import (
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/free5gc/openapi"
	"github.com/free5gc/openapi/models"
	"github.com/free5gc/openapi/udr/DR"
	pcf_context "github.com/free5gc/pcf/internal/context"
	"github.com/free5gc/pcf/internal/logger"
	"github.com/free5gc/pcf/internal/util"
	sbi_metrics "github.com/free5gc/util/metrics/sbi"
)

type nudrService struct {
	consumer *Consumer

	nfDataSubMu sync.RWMutex

	nfDataSubClients map[string]*DR.APIClient
}

func (s *nudrService) getDataSubscription(uri string) *DR.APIClient {
	if uri == "" {
		return nil
	}
	s.nfDataSubMu.RLock()
	client, ok := s.nfDataSubClients[uri]
	if ok {
		defer s.nfDataSubMu.RUnlock()
		return client
	}

	configuration := DR.NewConfiguration()
	configuration.SetBasePath(uri)
	configuration.SetMetrics(sbi_metrics.SbiMetricHook)
	client = DR.NewAPIClient(configuration)

	s.nfDataSubMu.RUnlock()
	s.nfDataSubMu.Lock()
	defer s.nfDataSubMu.Unlock()
	s.nfDataSubClients[uri] = client
	return client
}

func (s *nudrService) GetSessionManagementPolicyData(uri string,
	ueId string, sliceInfo *models.Snssai, dnn string) (
	resp *DR.ReadSessionManagementPolicyDataResponse,
	problemDetails *models.ProblemDetails, err error,
) {
	if uri == "" {
		problemDetail := util.GetProblemDetail("Can't find any UDR which supported to this PCF",
			"GetSessionManagementPolicyData Can't find UDR URI")
		return nil, &problemDetail, nil
	}

	if ueId == "" {
		problemDetail := util.GetProblemDetail("Can't find any UDR which supported to this PCF",
			"GetSessionManagementPolicyData Can't find UE ID")
		return nil, &problemDetail, nil
	}

	if sliceInfo == nil {
		problemDetails := util.GetProblemDetail("Can't find any UDR which supported to this PCF",
			"GetSessionManagementPolicyData Can't find Slice Info")
		return nil, &problemDetails, nil
	}

	if dnn == "" {
		problemDetails := util.GetProblemDetail("Can't find any UDR which supported to this PCF",
			"GetSessionManagementPolicyData Can't find DNN")
		return nil, &problemDetails, nil
	}

	ctx, pd, err := s.consumer.Context().GetTokenCtx(models.Nrf_NFMgmt_ServiceName_NUDR_DR, models.Nrf_NFMgmt_NFType_UDR)
	if err != nil {
		return nil, nil, err
	} else if pd != nil {
		return nil, pd, nil
	}

	client := s.getDataSubscription(uri)
	param := DR.ReadSessionManagementPolicyDataRequest{
		UeId:   &ueId,
		Snssai: sliceInfo,
		Dnn:    &dnn,
	}
	resp, localErr := client.SessionManagementPolicyDataDocumentApi.ReadSessionManagementPolicyData(ctx, &param)
	if localErr == nil {
		return resp, nil, nil
	}
	if genericErr, ok := localErr.(openapi.GenericOpenAPIError); ok {
		if problemDetails, ok := genericErr.Model().(models.ProblemDetails); ok {
			return nil, &problemDetails, nil
		}

		logger.ConsumerLog.Errorf("openapi error: %+v", localErr)
		return nil, nil, localErr
	}

	return nil, nil, localErr
}

func (s *nudrService) CreateBdtData(uri string, bdtData *models.Udr_DR_BdtData) (
	problemDetails *models.ProblemDetails, err error,
) {
	if uri == "" {
		problemDetail := util.GetProblemDetail("Can't find any UDR which supported to this PCF",
			"CreateBdtData Can't find UDR URI")
		return &problemDetail, nil
	}

	ctx, pd, err := s.consumer.Context().GetTokenCtx(models.Nrf_NFMgmt_ServiceName_NUDR_DR, models.Nrf_NFMgmt_NFType_UDR)
	if err != nil {
		return nil, err
	} else if pd != nil {
		return pd, nil
	}

	client := s.getDataSubscription(uri)
	param := DR.CreateIndividualBdtDataRequest{
		RequestBody:    bdtData,
		BdtReferenceId: &bdtData.BdtRefId,
	}
	_, localErr := client.IndividualBdtDataDocumentApi.CreateIndividualBdtData(ctx, &param)
	if localErr == nil {
		return nil, nil
	}
	if genericErr, ok := localErr.(openapi.GenericOpenAPIError); ok {
		if problemDetails, ok := genericErr.Model().(models.ProblemDetails); ok {
			return &problemDetails, nil
		}

		logger.ConsumerLog.Errorf("openapi error: %+v", localErr)
		return nil, localErr
	}

	return nil, localErr
}

func (s *nudrService) CreateBdtPolicyContext(uri string, req *DR.ReadBdtDataRequest) (
	resp *DR.ReadBdtDataResponse, problemDetails *models.ProblemDetails, err error,
) {
	if uri == "" {
		problemDetail := util.GetProblemDetail("Can't find any UDR which supported to this PCF",
			"CreateBdtData Can't find UDR URI")
		return nil, &problemDetail, nil
	}
	ctx, pd, err := s.consumer.Context().GetTokenCtx(models.Nrf_NFMgmt_ServiceName_NUDR_DR, models.Nrf_NFMgmt_NFType_UDR)
	if err != nil {
		return nil, nil, err
	} else if pd != nil {
		return nil, pd, nil
	}

	client := s.getDataSubscription(uri)
	resp, localErr := client.BdtDataStoreApi.ReadBdtData(ctx, req)
	if localErr == nil {
		return resp, nil, nil
	}
	if genericErr, ok := localErr.(openapi.GenericOpenAPIError); ok {
		if problemDetails, ok := genericErr.Model().(models.ProblemDetails); ok {
			return nil, &problemDetails, nil
		}

		logger.ConsumerLog.Errorf("openapi error: %+v", localErr)
		return nil, nil, localErr
	}

	return nil, nil, localErr
}

func (s *nudrService) GetBdtData(uri string, bdtRefId string) (
	resp *DR.ReadIndividualBdtDataResponse, problemDetails *models.ProblemDetails, err error,
) {
	if uri == "" {
		problemDetail := util.GetProblemDetail("Can't find any UDR which supported to this PCF",
			"GetBdtData Can't find UDR URI")
		return nil, &problemDetail, nil
	}

	if bdtRefId == "" {
		problemDetail := util.GetProblemDetail("Can't find any UDR which supported to this PCF",
			"GetBdtData Can't find BdtRefId")
		return nil, &problemDetail, nil
	}

	ctx, pd, err := s.consumer.Context().GetTokenCtx(models.Nrf_NFMgmt_ServiceName_NUDR_DR, models.Nrf_NFMgmt_NFType_UDR)
	if err != nil {
		return nil, nil, err
	} else if pd != nil {
		return nil, pd, nil
	}

	readBdtDataReq := DR.ReadIndividualBdtDataRequest{
		BdtReferenceId: &bdtRefId,
	}

	client := s.getDataSubscription(uri)
	resp, localErr := client.IndividualBdtDataDocumentApi.ReadIndividualBdtData(ctx, &readBdtDataReq)
	if localErr == nil {
		return resp, nil, nil
	}

	if genericErr, ok := localErr.(openapi.GenericOpenAPIError); ok {
		if problemDetails, ok := genericErr.Model().(models.ProblemDetails); ok {
			return nil, &problemDetails, nil
		}

		logger.ConsumerLog.Errorf("openapi error: %+v", localErr)
		return nil, nil, localErr
	}

	return nil, nil, localErr
}

func (s *nudrService) GetAccessAndMobilityPolicyData(ue *pcf_context.UeContext) (
	amPolicyData *models.Udr_DR_AmPolicyData,
	problemDetails *models.ProblemDetails, err error,
) {
	if ue.Supi == "" {
		problemDetail := util.GetProblemDetail("Can't find corresponding SUPI with UE", util.USER_UNKNOWN)
		logger.ConsumerLog.Warn("Can't find corresponding SUPI with UE")
		return nil, &problemDetail, nil
	}

	ue.AMPolicyMu.RLock()
	udrUri := ue.UdrUri
	ue.AMPolicyMu.RUnlock()
	if udrUri == "" {
		problemDetail := util.GetProblemDetail("Can't find corresponding UDR with UE", util.USER_UNKNOWN)
		logger.ConsumerLog.Warnf("Can't find corresponding UDR with UE[%s]", ue.Supi)
		return nil, &problemDetail, nil
	}

	ctx, pd, err := s.consumer.Context().GetTokenCtx(models.Nrf_NFMgmt_ServiceName_NUDR_DR, models.Nrf_NFMgmt_NFType_UDR)
	if err != nil {
		return nil, nil, err
	} else if pd != nil {
		return nil, pd, nil
	}

	client := s.getDataSubscription(udrUri)
	param := DR.ReadAccessAndMobilityPolicyDataRequest{
		UeId: &ue.Supi,
	}
	resp, localErr := client.AccessAndMobilityPolicyDataDocumentApi.ReadAccessAndMobilityPolicyData(ctx, &param)
	if localErr == nil {
		return resp.Udr_DR_AmPolicyData, nil, nil
	}
	if genericErr, ok := localErr.(openapi.GenericOpenAPIError); ok {
		if problemDetails, ok := genericErr.Model().(models.ProblemDetails); ok {
			return nil, &problemDetails, nil
		}

		logger.ConsumerLog.Errorf("openapi error: %+v", localErr)
		return nil, nil, localErr
	}

	return nil, nil, localErr
}

func (s *nudrService) CreateInfluenceDataSubscription(
	ue *pcf_context.UeContext, request models.Pcf_SMPolCtrl_SmPolicyContextData,
) (
	subscriptionID string, problemDetails *models.ProblemDetails, err error,
) {
	ue.AMPolicyMu.RLock()
	udrUri := ue.UdrUri
	ue.AMPolicyMu.RUnlock()
	if udrUri == "" {
		problemDetail := util.GetProblemDetail("Can't find corresponding UDR with UE", util.USER_UNKNOWN)
		logger.ConsumerLog.Warnf("Can't find corresponding UDR with UE[%s]", ue.Supi)
		return "", &problemDetail, nil
	}
	ctx, pd, err := s.consumer.Context().GetTokenCtx(models.Nrf_NFMgmt_ServiceName_NUDR_DR, models.Nrf_NFMgmt_NFType_UDR)
	if err != nil {
		return "", pd, err
	}
	client := s.getDataSubscription(udrUri)
	trafficInfluSub := s.buildTrafficInfluSub(request)
	individualInfluenceDataSubscReq := DR.CreateIndividualInfluenceDataSubscriptionRequest{
		RequestBody: &trafficInfluSub,
	}
	httpResp, localErr := client.InfluenceDataSubscriptionsCollectionApi.
		CreateIndividualInfluenceDataSubscription(ctx, &individualInfluenceDataSubscReq)
	if localErr == nil {
		locationHeader := httpResp.Location
		subscriptionID = locationHeader[strings.LastIndex(locationHeader, "/")+1:]
		logger.ConsumerLog.Debugf("Influence Data Subscription ID: %s", subscriptionID)
		return subscriptionID, nil, nil
	}
	if genericErr, ok := localErr.(openapi.GenericOpenAPIError); ok {
		if problemDetails, ok := genericErr.Model().(models.ProblemDetails); ok {
			return "", &problemDetails, nil
		}

		logger.ConsumerLog.Errorf("openapi error: %+v", localErr)
		return "", nil, err
	}

	return "", nil, localErr
}

func (
	s *nudrService) buildTrafficInfluSub(request models.Pcf_SMPolCtrl_SmPolicyContextData,
) models.Udr_DR_TrafficInfluSub {
	// TS 29.519 Table 6.4.2.4-1, Note 2: explicitly subscribe to traffic
	// influence data for any UE on this DNN and S-NSSAI.
	groupIDs := slices.Clone(request.InterGrpIds)
	if !slices.Contains(groupIDs, "AnyUE") {
		groupIDs = append(groupIDs, "AnyUE")
	}

	trafficInfluSub := models.Udr_DR_TrafficInfluSub{
		Dnns:             []string{request.Dnn},
		Snssais:          []models.Snssai{*request.SliceInfo},
		InternalGroupIds: groupIDs,
		Supis:            []string{request.Supi},
		NotificationUri: s.consumer.Context().GetIPv4Uri() +
			pcf_context.InfluenceDataUpdateNotifyUri + "/" +
			request.Supi + "/" + strconv.Itoa(int(request.PduSessionId)),
		// TODO: support expiry time and resend subscription when expired
	}
	return trafficInfluSub
}

func (s *nudrService) RemoveInfluenceDataSubscription(ue *pcf_context.UeContext, subscriptionID string) (
	problemDetails *models.ProblemDetails, err error,
) {
	ue.AMPolicyMu.RLock()
	udrUri := ue.UdrUri
	ue.AMPolicyMu.RUnlock()
	if udrUri == "" {
		problemDetail := util.GetProblemDetail("Can't find corresponding UDR with UE", util.USER_UNKNOWN)
		logger.ConsumerLog.Warnf("Can't find corresponding UDR with UE[%s]", ue.Supi)
		return &problemDetail, nil
	}
	ctx, pd, err := s.consumer.Context().GetTokenCtx(models.Nrf_NFMgmt_ServiceName_NUDR_DR, models.Nrf_NFMgmt_NFType_UDR)
	if err != nil {
		return pd, err
	}
	client := s.getDataSubscription(udrUri)
	deleteIndividualInfluenceDataSubscriptionReq := DR.DeleteIndividualInfluenceDataSubscriptionRequest{
		SubscriptionId: &subscriptionID,
	}
	_, localErr := client.IndividualInfluenceDataSubscriptionDocumentApi.
		DeleteIndividualInfluenceDataSubscription(ctx, &deleteIndividualInfluenceDataSubscriptionReq)
	if localErr == nil {
		logger.ConsumerLog.Debugf("DataRepository Remove Influence Data Subscription Status With No Err")
	}
	if genericErr, ok := localErr.(openapi.GenericOpenAPIError); ok {
		if problemDetails, ok := genericErr.Model().(models.ProblemDetails); ok {
			return &problemDetails, nil
		}

		logger.ConsumerLog.Errorf("openapi error: %+v", localErr)
		return nil, localErr
	}

	return nil, localErr
}
