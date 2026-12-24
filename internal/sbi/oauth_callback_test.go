package sbi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/openapi/models"
	nfcontext "github.com/free5gc/pcf/internal/context"
	"github.com/free5gc/pcf/internal/sbi/processor"
	"github.com/free5gc/pcf/pkg/factory"
)

type callbackOAuthApp struct {
	pcf
	cfg *factory.Config
	ctx *nfcontext.PCFContext
}

func (a *callbackOAuthApp) Config() *factory.Config        { return a.cfg }
func (a *callbackOAuthApp) Context() *nfcontext.PCFContext { return a.ctx }

func (a *callbackOAuthApp) Processor() *processor.Processor { return &processor.Processor{PCF: a} }

func newCallbackTestApp() *callbackOAuthApp {
	return &callbackOAuthApp{
		cfg: &factory.Config{Configuration: &factory.Configuration{
			Sbi: &factory.Sbi{BindingIPv4: "127.0.0.1", Port: 0},
		}},
		ctx: &nfcontext.PCFContext{
			UriScheme: models.UriScheme_HTTP, RegisterIPv4: "pcf.example", SBIPort: 8000,
		},
	}
}

func TestCallbackOAuthRoute(t *testing.T) {
	app := newCallbackTestApp()
	const service = models.Nrf_NFMgmt_ServiceName_NPCF_AM_POLICY_CONTROL
	const realm = "https://advertised.example:8443/npcf-am-policy-control/v1"
	app.ctx.OAuth2Required = true
	app.ctx.PcfServiceUris = map[models.Nrf_NFMgmt_ServiceName]string{
		service: "http://:8000/npcf-am-policy-control/v1",
	}
	_, err := NewServer(app, "")
	require.ErrorContains(t, err, string(service))
	app.ctx.PcfServiceUris[service] = realm
	server, err := NewServer(app, "")
	require.NoError(t, err)
	for _, tc := range []struct {
		path string
		body string
		want int
	}{
		{"/amfstatus", `{"amfStatusInfoList":[]}`, http.StatusNoContent},
		{"/nudr-notify/policy-data/imsi-1", `[{"usageMonData":{"limitId":"limit-1"}}]`, http.StatusNotImplemented},
		{"/nudr-notify/influence-data/imsi-1/1", "[]", http.StatusNotFound},
	} {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost,
			factory.PcfCallbackResUriPrefix+tc.path, strings.NewReader(tc.body))
		req.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		server.router.ServeHTTP(response, req)
		require.Equal(t, tc.want, response.Code, tc.path)
	}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost,
		factory.PcfAMpolicyCtlResUriPrefix+"/policies", strings.NewReader("{"))
	response := httptest.NewRecorder()
	server.router.ServeHTTP(response, req)
	require.Equal(t, http.StatusUnauthorized, response.Code)
	require.Equal(t, `Bearer realm="`+realm+`"`, response.Header().Get("WWW-Authenticate"))
}

// Exercise raw JSON through the router: a generated pointer alone loses null presence.
func TestAppSessionPatchEventSubscriptionNull(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		removed    bool
	}{
		{"omitted", `{"ascReqData":{}}`, false},
		{"explicit null", `{"ascReqData":{"evSubsc": null}}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			app := &callbackOAuthApp{
				cfg: &factory.Config{Configuration: &factory.Configuration{
					Sbi: &factory.Sbi{BindingIPv4: "127.0.0.1", Port: 0},
				}},
				ctx: &nfcontext.PCFContext{},
			}
			subscription := &models.Pcf_PolAuth_EventsSubscReqData{NotifUri: "http://af.example/callback"}
			session := &nfcontext.AppSessionData{
				AppSessionContext: &models.Pcf_PolAuth_AppSessionContext{
					AscReqData:  &models.Pcf_PolAuth_AppSessionContextReqData{EvSubsc: subscription},
					AscRespData: &models.Pcf_PolAuth_AppSessionContextRespData{},
				},
				Events: map[models.Pcf_PolAuth_AfEvent]models.Pcf_PolAuth_AfNotifMethod{
					models.Pcf_PolAuth_AfEvent_SUCCESSFUL_RESOURCES_ALLOCATION: "",
				},
				EventUri:     subscription.NotifUri,
				SmPolicyData: &nfcontext.UeSmPolicyData{PolicyDecision: &models.Pcf_SMPolCtrl_SmPolicyDecision{}},
			}
			app.ctx.AppSessionPool.Store("test-session", session)
			server, err := NewServer(app, "")
			require.NoError(t, err)
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPatch,
				factory.PcfPolicyAuthResUriPrefix+"/app-sessions/test-session", strings.NewReader(tc.body))
			req.Header.Set("Content-Type", "application/merge-patch+json")
			response := httptest.NewRecorder()
			server.router.ServeHTTP(response, req)
			require.Equal(t, http.StatusOK, response.Code, response.Body.String())
			if tc.removed {
				require.Nil(t, session.AppSessionContext.AscReqData.EvSubsc)
				require.Empty(t, session.Events)
				require.Empty(t, session.EventUri)
			} else {
				require.Same(t, subscription, session.AppSessionContext.AscReqData.EvSubsc)
				require.Contains(t, session.Events, models.Pcf_PolAuth_AfEvent_SUCCESSFUL_RESOURCES_ALLOCATION)
				require.Equal(t, subscription.NotifUri, session.EventUri)
			}
		})
	}
}

func TestUdrPolicyDataChangeNotifyPayload(t *testing.T) {
	app := newCallbackTestApp()
	server, err := NewServer(app, "")
	require.NoError(t, err)

	for _, tc := range []struct {
		name string
		body string
		want int
	}{
		{"one notification", `[{"usageMonData":{"limitId":"limit-1"}}]`, http.StatusNotImplemented},
		{
			"multiple notifications",
			`[{"usageMonData":{"limitId":"limit-1"}},{"smPolicyData":{}}]`,
			http.StatusNotImplemented,
		},
		{"bare object", `{"usageMonData":{"limitId":"limit-1"}}`, http.StatusBadRequest},
		{"empty array", `[]`, http.StatusBadRequest},
		{"null array", `null`, http.StatusBadRequest},
		{"null item", `[{"usageMonData":{"limitId":"limit-1"}},null]`, http.StatusBadRequest},
		{"malformed JSON", `[{`, http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost,
				factory.PcfCallbackResUriPrefix+"/nudr-notify/policy-data/imsi-1", strings.NewReader(tc.body))
			req.Header.Set("Content-Type", "application/json")
			response := httptest.NewRecorder()

			server.router.ServeHTTP(response, req)

			require.Equal(t, tc.want, response.Code, response.Body.String())
		})
	}
}

// Exercise the HTTP boundary: processor-only tests cannot catch a missing ascReqData wrapper.
func TestAppSessionPatchEnvelope(t *testing.T) {
	app := &callbackOAuthApp{
		cfg: &factory.Config{Configuration: &factory.Configuration{
			Sbi: &factory.Sbi{BindingIPv4: "127.0.0.1", Port: 0},
		}},
		ctx: &nfcontext.PCFContext{},
	}
	session := &nfcontext.AppSessionData{
		AppSessionContext: &models.Pcf_PolAuth_AppSessionContext{
			AscReqData: &models.Pcf_PolAuth_AppSessionContextReqData{
				EvSubsc: &models.Pcf_PolAuth_EventsSubscReqData{
					NotifUri: "http://af.example.test/callback",
				},
			},
			AscRespData: &models.Pcf_PolAuth_AppSessionContextRespData{},
		},
		SmPolicyData: &nfcontext.UeSmPolicyData{
			PolicyDecision: &models.Pcf_SMPolCtrl_SmPolicyDecision{},
		},
	}
	app.ctx.AppSessionPool.Store("test-session", session)
	server, err := NewServer(app, "")
	require.NoError(t, err)
	for _, tc := range []struct {
		name, body string
		want       int
	}{
		{"media validation", `{"ascReqData":{"medComponents":{"1":{"medCompN":1,"afRoutReq":{}}}}}`, 400},
		{"wrong nested type", `{"ascReqData":"invalid"}`, 400},
		{"empty patch", `{}`, 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPatch,
				factory.PcfPolicyAuthResUriPrefix+"/app-sessions/test-session", strings.NewReader(tc.body))
			req.Header.Set("Content-Type", "application/merge-patch+json")
			response := httptest.NewRecorder()
			server.router.ServeHTTP(response, req)
			require.Equal(t, tc.want, response.Code, response.Body.String())
			require.NotNil(t, session.AppSessionContext.AscReqData.EvSubsc)
			require.Equal(t, "http://af.example.test/callback", session.AppSessionContext.AscReqData.EvSubsc.NotifUri)
		})
	}
}
