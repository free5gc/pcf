package consumer

import (
	"net/http"
	"testing"

	"github.com/h2non/gock"
	"github.com/stretchr/testify/require"

	"github.com/free5gc/openapi"
	"github.com/free5gc/openapi/models"
	pcf_context "github.com/free5gc/pcf/internal/context"
	"github.com/free5gc/pcf/pkg/factory"
)

const bindingPath = "/nbsf-management/v1/pcfBindings"

type bindingTransport struct {
	calls        []string
	location     string
	deleteStatus int
	seeOther     bool
}

func (b *bindingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	b.calls = append(b.calls, req.Method+" "+req.URL.String())
	resp := &http.Response{Request: req, Header: make(http.Header), Body: http.NoBody}
	switch req.Method {
	case http.MethodPost:
		resp.StatusCode = http.StatusCreated
		if b.seeOther {
			resp.StatusCode = http.StatusSeeOther
		}
		if b.location != "" {
			resp.Header.Set("Location", b.location)
		}
	case http.MethodPatch:
		resp.StatusCode = http.StatusOK
	case http.MethodDelete:
		resp.StatusCode = b.deleteStatus
	}
	return resp, nil
}

func bindingConsumer(t *testing.T) (*Consumer, *bindingTransport) {
	t.Helper()
	old := factory.PcfConfig
	t.Cleanup(func() { factory.PcfConfig = old })
	openapi.InterceptInnerHttp2Client(t, false)
	t.Cleanup(gock.OffAll)
	c := newTestConsumer(t, &pcf_context.PCFContext{NrfUri: testNrfUri, RegisterIPv4: "192.0.2.10"})
	factory.PcfConfig = c.Config()
	factory.PcfConfig.Configuration.Bsf = &factory.Bsf{Enable: true}
	b := &bindingTransport{deleteStatus: http.StatusNoContent}
	c.httpClient = &http.Client{Transport: b}
	return c, b
}

func discoverBindingOwner(ip string) {
	gock.New(testNrfUri).Get("/nnrf-disc/v1/nf-instances").
		MatchParam("target-nf-type", "BSF").Reply(http.StatusOK).
		JSON(models.Nrf_NFDisc_SearchResult{
			ValidityPeriod: 60,
			NfInstances: []models.Nrf_NFDisc_NFProfile{{
				NfInstanceId: "bsf-" + ip,
				NfType:       models.Nrf_NFMgmt_NFType_BSF,
				NfStatus:     models.Nrf_NFMgmt_NFStatus_REGISTERED,
				NfServices: []models.Nrf_NFDisc_NFService{{
					ServiceName:     models.Nrf_NFMgmt_ServiceName_NBSF_MANAGEMENT,
					Scheme:          models.UriScheme_HTTP,
					NfServiceStatus: models.Nrf_NFMgmt_NFServiceStatus_REGISTERED,
					IpEndPoints:     []models.Nrf_NFMgmt_IpEndPoint{{Ipv4Address: ip, Port: 8000}},
				}},
			}},
		})
}

func TestBSFBindingOwner(t *testing.T) {
	c, b := bindingConsumer(t)
	first := &pcf_context.UeSmPolicyData{PolicyContext: &models.Pcf_SMPolCtrl_SmPolicyContextData{}}
	second := &pcf_context.UeSmPolicyData{PolicyContext: &models.Pcf_SMPolCtrl_SmPolicyContextData{}}
	discoverBindingOwner("192.0.2.1")
	b.location = bindingPath + "/same"
	a, err := c.RegisterPCFBinding(first, nil)
	require.NoError(t, err)
	first.StoreBsfBinding(a)
	uriA := "http://192.0.2.1:8000" + b.location
	require.Equal(t, pcf_context.BsfBinding{ID: "same", URI: uriA}, first.LoadBsfBinding())

	discoverBindingOwner("192.0.2.2")
	uriB := "https://192.0.2.9:8000/tenant%2Fa" + bindingPath + "/same?route=a%3Ab"
	b.location = uriB
	other, err := c.RegisterPCFBinding(second, nil)
	require.NoError(t, err)
	require.Equal(t, pcf_context.BsfBinding{ID: "same", URI: uriB}, other)
	second.StoreBsfBinding(other)
	require.True(t, gock.IsDone())

	discoverBindingOwner("192.0.2.3")
	staged := first.StageUpdate()
	require.Equal(t, first.LoadBsfBinding(), staged.LoadBsfBinding())
	first.CommitUpdate(staged, false)
	require.NoError(t, c.UpdatePCFBinding(first))
	require.NoError(t, c.UpdatePCFBinding(second))
	require.NoError(t, c.DeletePCFBinding(second.LoadBsfBinding()))
	require.NoError(t, c.DeletePCFBinding(first.LoadBsfBinding()))
	require.False(t, gock.IsDone(), "follow-up requests must not rediscover")
	require.Equal(t, []string{
		"POST http://192.0.2.1:8000" + bindingPath,
		"POST http://192.0.2.2:8000" + bindingPath,
		"PATCH " + uriA, "PATCH " + uriB, "DELETE " + uriB, "DELETE " + uriA,
	}, b.calls)
}

func TestBSFBindingReplay(t *testing.T) {
	c, b := bindingConsumer(t)
	previous := new(pcf_context.UeSmPolicyData)
	owner := pcf_context.BsfBinding{ID: "1", URI: "http://192.0.2.1:8000" + bindingPath + "/1"}
	previous.StoreBsfBinding(owner)
	policy := &pcf_context.UeSmPolicyData{PolicyContext: &models.Pcf_SMPolCtrl_SmPolicyContextData{}}
	b.seeOther = true
	for _, location := range []string{"", "/other/1", bindingPath + "/1", owner.URI} {
		discoverBindingOwner("192.0.2.2")
		b.location = location
		binding, err := c.RegisterPCFBinding(policy, previous)
		if location == owner.URI {
			require.NoError(t, err)
			require.Equal(t, owner, binding)
		} else {
			require.Error(t, err)
			require.Zero(t, binding)
		}
		require.Equal(t, owner, previous.LoadBsfBinding())
		require.Equal(t, []string{"POST http://192.0.2.2:8000" + bindingPath}, b.calls)
		b.calls = nil
	}
}

func TestBSFDeleteNotFound(t *testing.T) {
	c, b := bindingConsumer(t)
	discoverBindingOwner("192.0.2.3")
	b.deleteStatus = http.StatusNotFound
	binding := pcf_context.BsfBinding{ID: "1", URI: "http://192.0.2.1:8000" + bindingPath + "/1"}
	require.ErrorContains(t, c.DeletePCFBinding(binding), "404")
	require.False(t, gock.IsDone())
	require.Equal(t, []string{"DELETE " + binding.URI}, b.calls)
}

func TestBSFBindingGuards(t *testing.T) {
	c, b := bindingConsumer(t)
	policy := &pcf_context.UeSmPolicyData{PolicyContext: &models.Pcf_SMPolCtrl_SmPolicyContextData{}}
	gock.New(testNrfUri).Get("/nnrf-disc/v1/nf-instances").Reply(http.StatusOK).
		JSON(map[string]any{"validityPeriod": 60, "nfInstances": []any{}})
	missing, err := c.RegisterPCFBinding(policy, nil)
	require.NoError(t, err)
	require.Zero(t, missing)
	require.True(t, gock.IsDone())
	discoverBindingOwner("192.0.2.3")
	require.NoError(t, c.UpdatePCFBinding(nil))
	require.NoError(t, c.UpdatePCFBinding(policy))
	require.NoError(t, c.DeletePCFBinding(policy.LoadBsfBinding()))
	policy.StoreBsfBinding(pcf_context.BsfBinding{URI: "http://192.0.2.1" + bindingPath + "/1"})
	require.Error(t, c.UpdatePCFBinding(policy))
	require.Error(t, c.DeletePCFBinding(policy.LoadBsfBinding()))
	policy.StoreBsfBinding(pcf_context.BsfBinding{ID: "1"})
	require.Error(t, c.UpdatePCFBinding(policy))
	require.Error(t, c.DeletePCFBinding(policy.LoadBsfBinding()))
	policy.StoreBsfBinding(pcf_context.BsfBinding{ID: "1", URI: "http://192.0.2.1" + bindingPath + "/1"})
	for _, config := range []*factory.Bsf{nil, {Enable: false}} {
		factory.PcfConfig.Configuration.Bsf = config
		binding, err := c.RegisterPCFBinding(policy, nil)
		require.NoError(t, err)
		require.Zero(t, binding)
		require.NoError(t, c.UpdatePCFBinding(policy))
		require.NoError(t, c.DeletePCFBinding(policy.LoadBsfBinding()))
	}
	require.False(t, gock.IsDone())
	require.Empty(t, b.calls)
}

func TestBSFBindingInvalidLocation(t *testing.T) {
	c, b := bindingConsumer(t)
	policy := &pcf_context.UeSmPolicyData{PolicyContext: &models.Pcf_SMPolCtrl_SmPolicyContextData{}}
	for _, location := range []string{
		"",
		bindingPath + "/",
		"/other/1",
		"https://" + bindingPath + "/1",
		"ftp://192.0.2.1" + bindingPath + "/1",
		"http://:8000" + bindingPath + "/1",
		"http://192.0.2.1:65536" + bindingPath + "/1",
		"http://192.0.2.1:0" + bindingPath + "/1",
	} {
		discoverBindingOwner("192.0.2.1")
		b.location = location
		binding, err := c.RegisterPCFBinding(policy, nil)
		require.ErrorContains(t, err, "Location")
		require.Zero(t, binding)
	}
}

func TestBSFBindingPublication(t *testing.T) {
	policy := new(pcf_context.UeSmPolicyData)
	binding := pcf_context.BsfBinding{ID: "1", URI: "https://bsf.example" + bindingPath + "/1"}
	done := make(chan struct{})
	go func() {
		defer close(done)
		policy.StoreBsfBinding(binding)
	}()
	snapshot := policy.StageUpdate().LoadBsfBinding()
	<-done
	if snapshot.ID == "" {
		require.Zero(t, snapshot)
	} else {
		require.Equal(t, binding, snapshot)
	}
	require.Equal(t, binding, policy.LoadBsfBinding())
}
