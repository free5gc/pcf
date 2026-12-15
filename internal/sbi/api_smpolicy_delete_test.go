package sbi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/openapi/models"
	nfcontext "github.com/free5gc/pcf/internal/context"
	"github.com/free5gc/pcf/internal/sbi/consumer"
	"github.com/free5gc/pcf/internal/sbi/processor"
	"github.com/free5gc/pcf/pkg/factory"
)

type deletePolicyApp struct {
	callbackOAuthApp
	client *consumer.Consumer
}

func (a *deletePolicyApp) Consumer() *consumer.Consumer    { return a.client }
func (a *deletePolicyApp) Processor() *processor.Processor { return &processor.Processor{PCF: a} }

func TestDeleteSMPolicyBSFRetry(t *testing.T) {
	cfg := &factory.Config{Configuration: &factory.Configuration{
		Sbi: &factory.Sbi{BindingIPv4: "127.0.0.1"},
		Bsf: &factory.Bsf{Enable: true},
	}}
	previous := factory.PcfConfig
	factory.PcfConfig = cfg
	t.Cleanup(func() { factory.PcfConfig = previous })

	const bindings = "/nbsf-management/v1/pcfBindings"
	for _, status := range []int{http.StatusNoContent, http.StatusNotFound} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var discoveries, registrations, deletes, unsubscribes atomic.Int32
			peer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch {
				case r.Method == http.MethodGet && r.URL.Path == "/nnrf-disc/v1/nf-instances":
					discoveries.Add(1)
					_, err := fmt.Fprintf(w, `{"validityPeriod":60,"nfInstances":[{"nfType":"BSF","nfStatus":"REGISTERED",
						"nfServices":[{"serviceName":"nbsf-management","nfServiceStatus":"REGISTERED","scheme":"http",
						"ipEndPoints":[{"ipv4Address":"127.0.0.1","port":%s}]}]}]}`, strings.TrimPrefix(r.Host, "127.0.0.1:"))
					if err != nil {
						t.Error(err)
					}
				case r.Method == http.MethodPost && r.URL.Path == bindings:
					if registrations.Add(1) == 1 {
						http.Redirect(w, r, "/different-root", http.StatusTemporaryRedirect)
						return
					}
					w.Header().Set("Location", bindings+"/binding-1")
					w.WriteHeader(http.StatusCreated)
				case r.Method == http.MethodDelete && r.URL.Path == bindings+"/binding-1":
					switch deletes.Add(1) {
					case 1:
						w.WriteHeader(http.StatusInternalServerError)
						return
					case 2:
						http.Redirect(w, r, "/different-root", http.StatusPermanentRedirect)
						return
					case 3:
						http.NotFound(w, r)
						return
					}
					w.WriteHeader(status)
					if status == http.StatusNotFound {
						problem := models.ProblemDetails{Status: http.StatusNotFound, Cause: "RESOURCE_NOT_FOUND"}
						if err := json.NewEncoder(w).Encode(problem); err != nil {
							t.Error(err)
						}
					}
				case r.Method == http.MethodDelete && strings.HasSuffix(r.URL.Path, "/influenceData/subs-to-notify/sub-1"):
					unsubscribes.Add(1)
					w.WriteHeader(http.StatusNoContent)
				default:
					t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
					w.WriteHeader(http.StatusBadRequest)
				}
			}))
			peer.Config.Protocols = new(http.Protocols)
			peer.Config.Protocols.SetHTTP1(true)
			peer.Config.Protocols.SetUnencryptedHTTP2(true)
			peer.Start()
			t.Cleanup(peer.Close)

			app := &deletePolicyApp{callbackOAuthApp: callbackOAuthApp{cfg: cfg, ctx: &nfcontext.PCFContext{NrfUri: peer.URL}}}
			client, err := consumer.NewConsumer(app)
			require.NoError(t, err)
			app.client = client
			server, err := NewServer(app, "")
			require.NoError(t, err)

			const id = "imsi-001010000000001-1"
			ue := &nfcontext.UeContext{
				Supi: "imsi-001010000000001", UdrUri: peer.URL,
				SmPolicyData: make(map[string]*nfcontext.UeSmPolicyData), RatingGroupData: map[string][]int32{id: {}},
			}
			app.ctx.UePool.Store(ue.Supi, ue)
			policy := &nfcontext.UeSmPolicyData{
				PolicyContext:  &models.Pcf_SMPolCtrl_SmPolicyContextData{Supi: ue.Supi, Dnn: "internet"},
				SubscriptionID: "sub-1",
			}
			ue.StoreSmPolicy(id, policy)
			_, err = client.RegisterPCFBinding(policy)
			require.Error(t, err)
			require.Empty(t, policy.BsfBindingRoot)
			policy.BsfBindingId, err = client.RegisterPCFBinding(policy)
			require.NoError(t, err)
			require.Equal(t, "binding-1", policy.BsfBindingId)

			remove := func(ctx context.Context) *httptest.ResponseRecorder {
				req := httptest.NewRequestWithContext(ctx, http.MethodPost,
					factory.PcfSMpolicyCtlResUriPrefix+"/sm-policies/"+id+"/delete", strings.NewReader("{}"))
				req.Header.Set("Content-Type", "application/json")
				resp := httptest.NewRecorder()
				server.router.ServeHTTP(resp, req)
				return resp
			}
			cancelled, cancel := context.WithCancel(t.Context())
			cancel()
			// Cancelled transport, BSF error, redirect, then a routing 404 rather than a missing binding.
			for _, ctx := range []context.Context{cancelled, t.Context(), t.Context(), t.Context()} {
				resp := remove(ctx)
				require.Equal(t, http.StatusInternalServerError, resp.Code, resp.Body.String())
				var problem models.ProblemDetails
				require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &problem))
				require.Equal(t, "SYSTEM_FAILURE", problem.Cause)
				require.Same(t, policy, ue.LoadSmPolicy(id))
				require.Equal(t, "binding-1", policy.BsfBindingId)
				require.Contains(t, ue.RatingGroupData, id)
				require.Zero(t, unsubscribes.Load())
			}

			require.Equal(t, http.StatusNoContent, remove(t.Context()).Code)
			require.Nil(t, ue.LoadSmPolicy(id))
			require.NotContains(t, ue.RatingGroupData, id)
			require.Equal(t, http.StatusNotFound, remove(t.Context()).Code)
			require.EqualValues(t, 2, discoveries.Load())
			require.EqualValues(t, 4, deletes.Load())
			require.EqualValues(t, 1, unsubscribes.Load())
		})
	}
}

func TestDelayedPolicyDeletionDoesNotClaimReplacement(t *testing.T) {
	const id = "imsi-001010000000001-2"
	old, current := &nfcontext.UeSmPolicyData{}, &nfcontext.UeSmPolicyData{}
	ue := &nfcontext.UeContext{
		SmPolicyData:    map[string]*nfcontext.UeSmPolicyData{id: current},
		RatingGroupData: map[string][]int32{id: {17, 23}},
	}
	_, ok := ue.TakeSmPolicyForDeletion(id, old)
	require.False(t, ok)
	require.Same(t, current, ue.LoadSmPolicy(id))
	groups, ok := ue.TakeSmPolicyForDeletion(id, current)
	require.True(t, ok)
	require.Equal(t, []int32{17, 23}, groups)
	_, ok = ue.TakeSmPolicyForDeletion(id, current)
	require.False(t, ok)
}
