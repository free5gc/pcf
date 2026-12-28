package consumer

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/oauth2"

	"github.com/free5gc/openapi"
	"github.com/free5gc/openapi/models"
	"github.com/free5gc/openapi/nrf/NFDisc"
	pcf_context "github.com/free5gc/pcf/internal/context"
	"github.com/free5gc/pcf/internal/logger"
	pcf_util "github.com/free5gc/pcf/internal/util"
	"github.com/free5gc/pcf/pkg/factory"
	"github.com/free5gc/util/serviceuri"
)

const (
	// bsfWait is how long an SM policy procedure waits for the BSF before it goes on without it. The AMF waits
	// 10 s for a PDU session, and up to three BSF requests run in that time: the PCF removes the binding of an
	// old session with the same ID, the SMF queries, the PCF registers the new binding.
	bsfWait = 2 * time.Second

	// bsfBackgroundTimeout is when the PCF gives up a request, or the repetition of a failed deletion, that no
	// procedure waits for any more.
	bsfBackgroundTimeout = time.Minute

	bsfRetryInterval = 5 * time.Second
)

type nbsfService struct {
	consumer *Consumer

	httpClientMu sync.Mutex
	httpClient   *http.Client
}

func (s *nbsfService) getHTTPClient() *http.Client {
	s.httpClientMu.Lock()
	defer s.httpClientMu.Unlock()
	if s.httpClient == nil {
		s.httpClient = &http.Client{Timeout: bsfBackgroundTimeout, Transport: &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			DialContext:           (&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          100,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ExpectContinueTimeout: time.Second,
			// #nosec G402 -- Verification is controlled by the NF configuration.
			TLSClientConfig: &tls.Config{InsecureSkipVerify: !s.consumer.Config().GetTLSVerify()},
		}}
	}
	return s.httpClient
}

// waitForBSF runs request, which sends a request to the BSF, and waits for it for at most bsfWait. The request goes on
// after that, because the BSF could still carry out one that the PCF cancels. what describes it in the log.
func waitForBSF(what string, request func() error) error {
	done := make(chan error, 1)
	go func() { done <- request() }()
	select {
	case err := <-done:
		return err
	case <-time.After(bsfWait):
		go func() {
			if err := <-done; err != nil {
				logger.ConsumerLog.Warnf("Late failure to %s: %v", what, err)
			}
		}()
		return fmt.Errorf("no response within %v, going on in the background", bsfWait)
	}
}

// isBSFEnabled checks if BSF integration is enabled in configuration
func (s *nbsfService) isBSFEnabled() bool {
	config := factory.PcfConfig

	// Default to false if BSF config is not specified
	if config.Configuration.Bsf == nil {
		return false
	}

	return config.Configuration.Bsf.Enable
}

// BSFSelection discovers and selects BSF for PCF binding registration
func (s *nbsfService) BSFSelection() (string, error) {
	// Discover BSF via NRF
	targetNfType := models.Nrf_NFMgmt_NFType_BSF
	requesterNfType := models.Nrf_NFMgmt_NFType_PCF
	request := NFDisc.SearchNFInstancesRequest{
		TargetNfType:    &targetNfType,
		RequesterNfType: &requesterNfType,
	}

	// Use existing NRF discovery service
	result, err := s.consumer.nnrfService.SendSearchNFInstances(
		s.consumer.Context().NrfUri,
		targetNfType,
		requesterNfType,
		request,
	)
	if err != nil {
		return "", fmt.Errorf("BSF discovery failed: %w", err)
	}

	if result == nil || len(result.NfInstances) == 0 {
		return "", fmt.Errorf("no BSF instances found")
	}

	if uri := pcf_util.SearchNFServiceUri(result.NfInstances, models.Nrf_NFMgmt_ServiceName_NBSF_MANAGEMENT); uri != "" {
		return uri, nil
	}
	return "", fmt.Errorf("BSF management service not found")
}

// pcfBindingIdentity returns pcfFqdn and pcfIpEndPoints of the PcfBinding
// (TS 29.521): an FQDN, never a URL, and/or IP endpoints.
func pcfBindingIdentity(ctx *pcf_context.PCFContext) (string, []models.Nrf_NFMgmt_IpEndPoint) {
	if s, ok := ctx.NfService[models.Nrf_NFMgmt_ServiceName_NPCF_POLICYAUTHORIZATION]; ok {
		return s.Fqdn, s.IpEndPoints
	}
	addr := serviceuri.NewAddressing(ctx.RegisterIPv4)
	return addr.FQDN, addr.IpEndPoints(int32(ctx.SBIPort))
}

// RegisterPCFBinding registers PCF binding for a PDU session context
// Returns no error if BSF is not available (fallback mode)
func (s *nbsfService) RegisterPCFBinding(smPolicyData *pcf_context.UeSmPolicyData) error {
	// Check if BSF is enabled in configuration
	if !s.isBSFEnabled() {
		logger.ConsumerLog.Debugf("BSF integration is disabled in configuration")
		return nil
	}

	if smPolicyData.PolicyContext == nil {
		return fmt.Errorf("policy context is nil")
	}
	ctx := *smPolicyData.PolicyContext // the SM policy can change while the registration is running

	binding := &pcf_context.BsfBinding{Done: make(chan struct{})}
	smPolicyData.BsfBinding = binding
	what := fmt.Sprintf("register PCF binding in BSF for SUPI: %s, DNN: %s", ctx.Supi, ctx.Dnn)
	return waitForBSF(what, func() (err error) {
		defer close(binding.Done)
		binding.ID, err = s.registerBinding(&ctx)
		return err
	})
}

// registerBinding returns the ID of the new binding, or an empty string and no error if BSF is not available
func (s *nbsfService) registerBinding(ctx *models.Pcf_SMPolCtrl_SmPolicyContextData) (string, error) {
	bsfUri, err := s.BSFSelection()
	if err != nil {
		logger.ConsumerLog.Warnf("BSF selection failed, continuing without BSF integration: %v", err)
		return "", nil // Return success with empty binding ID to continue without BSF
	}

	// Get PCF service information
	pcfContext := s.consumer.Context()
	pcfFqdn, pcfIpEndPoints := pcfBindingIdentity(pcfContext)

	// Create binding request
	binding := models.Bsf_Mgmt_PcfBinding{
		Supi:           ctx.Supi,
		Gpsi:           ctx.Gpsi,
		Ipv4Addr:       ctx.Ipv4Address,
		Ipv6Prefix:     ctx.Ipv6AddressPrefix,
		IpDomain:       ctx.IpDomain,
		Dnn:            ctx.Dnn,
		Snssai:         ctx.SliceInfo,
		PcfFqdn:        pcfFqdn,
		PcfIpEndPoints: pcfIpEndPoints,
		PcfId:          pcfContext.NfId,
	}

	// Marshal binding request
	jsonData, err := json.Marshal(binding)
	if err != nil {
		return "", fmt.Errorf("failed to marshal binding: %w", err)
	}

	// Create HTTP request
	createURL := fmt.Sprintf("%s/nbsf-management/v1/pcfBindings", bsfUri)
	req, err := http.NewRequestWithContext(context.Background(), "POST", createURL, bytes.NewBuffer(jsonData))
	if err != nil {
		return "", fmt.Errorf("failed to create request: %w", err)
	}

	// Add headers
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	// Add the OAuth2 access token for nbsf-management (3GPP TS 33.501 clause 13.4.1)
	if err = s.setAccessToken(req); err != nil {
		return "", err
	}

	// Send request
	client := s.getHTTPClient()
	resp, err := client.Do(req)
	if err != nil {
		logger.ConsumerLog.Errorf("Failed to register PCF binding in BSF: %v", err)
		return "", err
	}
	defer func() {
		if closeErr := resp.Body.Close(); closeErr != nil {
			logger.ConsumerLog.Warnf("Failed to close response body: %v", closeErr)
		}
	}()

	if resp.StatusCode == http.StatusCreated {
		// Extract binding ID from Location header
		location := resp.Header.Get("Location")
		if location != "" {
			// Extract binding ID from location path like: /nbsf-management/v1/pcfBindings/{bindingId}
			parts := strings.Split(location, "/")
			if len(parts) > 0 {
				bindingId := parts[len(parts)-1]
				logger.ConsumerLog.Infof("Successfully registered PCF binding in BSF: %s", bindingId)
				return bindingId, nil
			}
		}
		logger.ConsumerLog.Infof("Successfully registered PCF binding in BSF for SUPI: %s, DNN: %s", ctx.Supi, ctx.Dnn)
		return "", nil // Binding created but ID not extracted
	}

	return "", fmt.Errorf("unexpected response status: %d", resp.StatusCode)
}

// UpdatePCFBinding updates existing PCF binding in BSF
// Returns nil (success) if BSF is not available or there is no binding (fallback mode)
func (s *nbsfService) UpdatePCFBinding(smPolicyData *pcf_context.UeSmPolicyData) error {
	if smPolicyData.PolicyContext == nil {
		return fmt.Errorf("policy context is nil")
	}
	binding, ctx := smPolicyData.BsfBinding, *smPolicyData.PolicyContext
	return waitForBSF("update PCF binding in BSF for SUPI: "+ctx.Supi, func() error {
		<-binding.Done
		return s.updateBinding(binding.ID, &ctx)
	})
}

func (s *nbsfService) updateBinding(bindingId string, ctx *models.Pcf_SMPolCtrl_SmPolicyContextData) error {
	// If no binding ID, skip BSF update (fallback mode)
	if bindingId == "" {
		logger.ConsumerLog.Debugf("No BSF binding ID provided, skipping BSF update")
		return nil
	}

	bsfUri, err := s.BSFSelection()
	if err != nil {
		logger.ConsumerLog.Warnf("BSF selection failed, skipping BSF update: %v", err)
		return nil // Return success to continue without BSF
	}

	// Create patch updates with current context data
	updates := map[string]interface{}{}

	// Only include non-empty fields for updates
	if ctx.Ipv4Address != "" {
		updates["ipv4Addr"] = ctx.Ipv4Address
	}
	if ctx.Ipv6AddressPrefix != "" {
		updates["ipv6Prefix"] = ctx.Ipv6AddressPrefix
	}
	if ctx.IpDomain != "" {
		updates["ipDomain"] = ctx.IpDomain
	}

	// Add PCF info updates
	pcfContext := s.consumer.Context()
	pcfFqdn, pcfIpEndPoints := pcfBindingIdentity(pcfContext)
	if pcfFqdn != "" {
		updates["pcfFqdn"] = pcfFqdn
	}
	if len(pcfIpEndPoints) > 0 {
		updates["pcfIpEndPoints"] = pcfIpEndPoints
	}

	// Marshal updates
	jsonData, err := json.Marshal(updates)
	if err != nil {
		return fmt.Errorf("failed to marshal updates: %w", err)
	}

	// Create HTTP request
	updateURL := fmt.Sprintf("%s/nbsf-management/v1/pcfBindings/%s", bsfUri, bindingId)
	req, err := http.NewRequestWithContext(context.Background(), "PATCH", updateURL, bytes.NewBuffer(jsonData))
	if err != nil {
		return fmt.Errorf("failed to create request: %w", err)
	}

	// Add headers
	req.Header.Set("Content-Type", "application/json-patch+json")
	req.Header.Set("Accept", "application/json")

	// Add the OAuth2 access token for nbsf-management (3GPP TS 33.501 clause 13.4.1)
	if err = s.setAccessToken(req); err != nil {
		return err
	}

	// Send request
	client := s.getHTTPClient()
	resp, err := client.Do(req)
	if err != nil {
		logger.ConsumerLog.Errorf("Failed to update PCF binding in BSF: %v", err)
		return err
	}
	defer func() {
		if closeErr := resp.Body.Close(); closeErr != nil {
			logger.ConsumerLog.Warnf("Failed to close response body: %v", closeErr)
		}
	}()

	if resp.StatusCode == http.StatusOK {
		logger.ConsumerLog.Infof("Successfully updated PCF binding %s in BSF", bindingId)
		return nil
	}

	return fmt.Errorf("unexpected response status: %d", resp.StatusCode)
}

// DeletePCFBinding removes PCF binding from BSF
// Returns nil (success) if there is no binding (fallback mode)
func (s *nbsfService) DeletePCFBinding(binding *pcf_context.BsfBinding) error {
	return waitForBSF("delete PCF binding from BSF", func() error {
		<-binding.Done
		err := s.deleteBinding(binding.ID)
		if err != nil {
			go s.deleteBindingLater(binding.ID)
		}
		return err
	})
}

// deleteBindingLater repeats a failed deletion for a while: the SM policy is gone, so nobody else would do it.
func (s *nbsfService) deleteBindingLater(bindingId string) {
	var err error
	for start := time.Now(); time.Since(start) < bsfBackgroundTimeout; {
		time.Sleep(bsfRetryInterval)
		if err = s.deleteBinding(bindingId); err == nil {
			return
		}
	}
	logger.ConsumerLog.Errorf("PCF binding %s may be left in the BSF: %v", bindingId, err)
}

func (s *nbsfService) deleteBinding(bindingId string) error {
	// If no binding ID, skip BSF deletion (fallback mode)
	if bindingId == "" {
		logger.ConsumerLog.Debugf("No BSF binding ID provided, skipping BSF deletion")
		return nil
	}

	bsfUri, err := s.BSFSelection()
	if err != nil {
		return fmt.Errorf("BSF selection failed: %w", err) // the NRF can list the BSF again later
	}

	// Create HTTP request
	deleteURL := fmt.Sprintf("%s/nbsf-management/v1/pcfBindings/%s", bsfUri, bindingId)
	req, err := http.NewRequestWithContext(context.Background(), "DELETE", deleteURL, nil)
	if err != nil {
		return fmt.Errorf("failed to create request: %w", err)
	}

	// Add the OAuth2 access token for nbsf-management (3GPP TS 33.501 clause 13.4.1)
	if err = s.setAccessToken(req); err != nil {
		return err
	}

	// Send request
	client := s.getHTTPClient()
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := resp.Body.Close(); closeErr != nil {
			logger.ConsumerLog.Warnf("Failed to close response body: %v", closeErr)
		}
	}()

	if resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusNotFound {
		logger.ConsumerLog.Infof("Successfully deleted PCF binding %s from BSF", bindingId)
		return nil
	}

	return fmt.Errorf("unexpected response status: %d", resp.StatusCode)
}

// setAccessToken sets the OAuth2 access token for the nbsf-management service on req when the
// NRF requires OAuth2. GetTokenCtx returns a context without a token source otherwise.
func (s *nbsfService) setAccessToken(req *http.Request) error {
	tokenCtx, problemDetails, err := s.consumer.Context().GetTokenCtx(
		models.Nrf_NFMgmt_ServiceName_NBSF_MANAGEMENT, models.Nrf_NFMgmt_NFType_BSF)
	if err != nil {
		return fmt.Errorf("get nbsf-management access token: %w", err)
	}
	if problemDetails != nil {
		return fmt.Errorf("get nbsf-management access token: %s %s", problemDetails.Cause, problemDetails.Detail)
	}

	source, ok := tokenCtx.Value(openapi.ContextOAuth2).(oauth2.TokenSource)
	if !ok {
		return nil
	}
	token, err := source.Token()
	if err != nil {
		return fmt.Errorf("get nbsf-management access token: %w", err)
	}
	token.SetAuthHeader(req)
	return nil
}
