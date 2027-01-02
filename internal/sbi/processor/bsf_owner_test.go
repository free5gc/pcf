package processor

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo/integration/mtest"

	"github.com/free5gc/openapi/models"
	pcf_context "github.com/free5gc/pcf/internal/context"
	"github.com/free5gc/pcf/internal/logger"
	"github.com/free5gc/pcf/pkg/factory"
)

const (
	bsfCollection = "/nbsf-management/v1/pcfBindings"
	bsfResource   = bsfCollection + "/1"
)

func TestSmPolicyBindingLifecycle(t *testing.T) {
	mt := mtest.New(t, mtest.NewOptions().ClientType(mtest.Mock))
	for _, tc := range []struct {
		name           string
		previous       string
		unavailable    bool
		rollback       bool
		notFound       bool
		foreign        bool
		replayLocation string
		want           []string
	}{
		{name: "create and delete 404", notFound: true, want: []string{
			"POST " + bsfCollection, "PATCH /b" + bsfResource, "DELETE /b" + bsfResource,
		}},
		{name: "no binding", unavailable: true},
		{name: "replacement unavailable", previous: "/a", unavailable: true},
		{name: "replacement moves", previous: "/a", want: []string{
			"POST " + bsfCollection, "PATCH /b" + bsfResource, "DELETE /b" + bsfResource,
		}},
		{name: "replacement reuses URI", previous: "/b", want: []string{
			"POST " + bsfCollection, "PATCH /b" + bsfResource, "DELETE /b" + bsfResource,
		}},
		{name: "303 belongs to another policy", foreign: true, want: []string{"POST " + bsfCollection}},
		{name: "same key returns 201 then 303", replayLocation: "/b" + bsfResource, want: []string{
			"POST " + bsfCollection, "POST " + bsfCollection,
			"PATCH /b" + bsfResource, "DELETE /b" + bsfResource,
		}},
		{name: "303 same ID different URI", replayLocation: "/a" + bsfResource, want: []string{
			"POST " + bsfCollection, "POST " + bsfCollection,
		}},
		{name: "303 different query", replayLocation: "/b" + bsfResource + "?route=other", want: []string{
			"POST " + bsfCollection, "POST " + bsfCollection,
		}},
		{name: "rollback", previous: "/a", rollback: true},
	} {
		mt.Run(tc.name, func(mt *mtest.T) {
			t := mt.T
			p, ue, request := allocationTestProcessor(t, mt, 4, 0)
			factory.PcfConfig.Configuration.Bsf = &factory.Bsf{Enable: true}
			p.Context().RegisterIPv4 = "192.0.2.10"
			var (
				mu            sync.Mutex
				calls         []string
				registrations atomic.Int32
			)
			bsf := newAllocationTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.Contains(r.URL.Path, "/influenceData/subs-to-notify/") {
					w.WriteHeader(http.StatusNoContent)
					return
				}
				mu.Lock()
				calls = append(calls, r.Method+" "+r.URL.RequestURI())
				mu.Unlock()
				switch r.Method {
				case http.MethodPost:
					w.Header().Set("Location", "/b"+bsfResource)
					if tc.replayLocation != "" && registrations.Add(1) == 2 {
						w.Header().Set("Location", tc.replayLocation)
						w.WriteHeader(http.StatusSeeOther)
						return
					}
					if tc.foreign {
						w.WriteHeader(http.StatusSeeOther)
						return
					}
					w.WriteHeader(http.StatusCreated)
				case http.MethodPatch:
					w.WriteHeader(http.StatusOK)
				case http.MethodDelete:
					if tc.notFound {
						w.WriteHeader(http.StatusNotFound)
						return
					}
					w.WriteHeader(http.StatusNoContent)
				}
			}))
			wantDiscoveries := int32(1)
			if tc.replayLocation != "" {
				wantDiscoveries++
			}
			var discoveries atomic.Int32
			nrf := newAllocationTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				result := models.Nrf_NFDisc_SearchResult{ValidityPeriod: 60, NfInstances: []models.Nrf_NFDisc_NFProfile{}}
				if discoveries.Add(1) <= wantDiscoveries && !tc.unavailable {
					result.NfInstances = []models.Nrf_NFDisc_NFProfile{{
						NfInstanceId: "bsf-b", NfType: models.Nrf_NFMgmt_NFType_BSF,
						NfStatus: models.Nrf_NFMgmt_NFStatus_REGISTERED,
						NfServices: []models.Nrf_NFDisc_NFService{{
							ServiceName: models.Nrf_NFMgmt_ServiceName_NBSF_MANAGEMENT,
							Scheme:      models.UriScheme_HTTP, NfServiceStatus: models.Nrf_NFMgmt_NFServiceStatus_REGISTERED,
							IpEndPoints: []models.Nrf_NFMgmt_IpEndPoint{{
								Ipv4Address: "127.0.0.1", Port: int32(bsf.Listener.Addr().(*net.TCPAddr).Port),
							}},
						}},
					}}
				}
				if err := json.NewEncoder(w).Encode(result); err != nil {
					t.Error(err)
				}
			}))
			p.Context().NrfUri = nrf.URL
			id := ue.Supi + "-2"
			var previous *pcf_context.UeSmPolicyData
			old := pcf_context.BsfBinding{ID: "1", URI: bsf.URL + tc.previous + bsfResource}
			if tc.foreign {
				other := request
				other.PduSessionId = 3
				old.URI = bsf.URL + "/b" + bsfResource
				ue.NewUeSmPolicyData(ue.Supi+"-3", other, &models.Udr_DR_SmPolicyData{}).StoreBsfBinding(old)
			}
			if tc.previous != "" {
				previous = ue.NewUeSmPolicyData(id, request, &models.Udr_DR_SmPolicyData{})
				previous.StoreBsfBinding(old)
			}
			mt.AddMockResponses(mockFind(qosFlowDataColl), mockFind(flowRuleDataColl))
			if tc.rollback {
				mt.AddMockResponses(mockFind(chargingDataColl, bson.D{{Key: "chargingMethod", Value: "invalid"}}))
			} else {
				mt.AddMockResponses(mockFind(chargingDataColl))
			}
			router := gin.New()
			router.POST("/create", func(c *gin.Context) { p.HandleCreateSmPolicyRequest(c, request) })
			router.POST("/update", func(c *gin.Context) {
				p.HandleUpdateSmPolicyContextRequest(c, id, models.Pcf_SMPolCtrl_SmPolicyUpdateContextData{})
			})
			router.POST("/delete", func(c *gin.Context) { p.HandleDeleteSmPolicyContextRequest(c, id, nil) })
			post := func(path string, status int) string {
				t.Helper()
				rec := httptest.NewRecorder()
				router.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodPost, path, nil))
				require.Equal(t, status, rec.Code, rec.Body.String())
				return rec.Body.String()
			}
			if tc.rollback {
				post("/create", http.StatusInternalServerError)
				require.Same(t, previous, ue.LoadSmPolicy(id))
				require.Equal(t, old, previous.LoadBsfBinding())
				require.Zero(t, discoveries.Load())
			} else {
				if tc.replayLocation != "" {
					post("/create", http.StatusCreated)
					first := ue.LoadSmPolicy(id)
					require.NotNil(t, first)
					created := pcf_context.BsfBinding{ID: "1", URI: bsf.URL + "/b" + bsfResource}
					require.Equal(t, created, first.LoadBsfBinding())
					mt.AddMockResponses(mockFind(qosFlowDataColl), mockFind(flowRuleDataColl), mockFind(chargingDataColl))
				}
				post("/create", http.StatusCreated)
				policy := ue.LoadSmPolicy(id)
				require.NotNil(t, policy)
				var want pcf_context.BsfBinding
				if !tc.unavailable && !tc.foreign && (tc.replayLocation == "" || tc.replayLocation == "/b"+bsfResource) {
					want = pcf_context.BsfBinding{ID: "1", URI: bsf.URL + "/b" + bsfResource}
				}
				require.Equal(t, want, policy.LoadBsfBinding())
				require.JSONEq(t, "{}", post("/update", http.StatusOK))
				require.Equal(t, want, policy.LoadBsfBinding())
				ue.UdrUri = bsf.URL
				var log bytes.Buffer
				original := logger.SmPolicyLog
				t.Cleanup(func() { logger.SmPolicyLog = original })
				l := logrus.New()
				l.SetOutput(&log)
				logger.SmPolicyLog = logrus.NewEntry(l)
				require.Empty(t, post("/delete", http.StatusNoContent))
				require.Nil(t, ue.LoadSmPolicy(id))
				if tc.notFound {
					require.Contains(t, log.String(), "Failed to delete PCF binding from BSF: unexpected response status: 404")
				}
				require.Equal(t, wantDiscoveries, discoveries.Load())
				if tc.foreign {
					require.Equal(t, old, ue.LoadSmPolicy(ue.Supi+"-3").LoadBsfBinding())
				}
			}
			mu.Lock()
			defer mu.Unlock()
			require.Equal(t, tc.want, calls)
		})
	}
}

func TestBsfPatchAtDispatch(t *testing.T) {
	mt := mtest.New(t, mtest.NewOptions().ClientType(mtest.Mock))
	mt.Run("registration and commit during reporting", func(mt *mtest.T) {
		t := mt.T
		p, ue, request := allocationTestProcessor(t, mt, 4, 0)
		factory.PcfConfig.Configuration.Bsf = &factory.Bsf{Enable: true}
		p.Context().RegisterIPv4 = "192.0.2.10"
		addresses := make(chan string, 3)
		server := newAllocationTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var patch struct {
				Address string `json:"ipv4Addr"`
			}
			if err := json.NewDecoder(r.Body).Decode(&patch); err != nil {
				t.Error(err)
			}
			if r.Method != http.MethodPatch || r.URL.Path != bsfResource {
				t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			}
			addresses <- patch.Address
			w.WriteHeader(http.StatusOK)
		}))
		policy := ue.NewUeSmPolicyData(ue.Supi+"-2", request, &models.Udr_DR_SmPolicyData{})
		// Hold the first handler in its AF callback after commit and before dispatch.
		policy.PolicyDecision = &models.Pcf_SMPolCtrl_SmPolicyDecision{}
		policy.AppSessions["af"] = true
		entered := make(chan struct{}, 1)
		resume := make(chan struct{})
		af := newAllocationTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			entered <- struct{}{}
			<-resume
			w.WriteHeader(http.StatusNoContent)
		}))
		defer close(resume)
		p.Context().AppSessionPool.Store("af", &pcf_context.AppSessionData{
			EventUri: af.URL + "/notify", AppSessionId: "af", SmPolicyData: policy,
			Events: map[models.Pcf_PolAuth_AfEvent]models.Pcf_PolAuth_AfNotifMethod{
				models.Pcf_PolAuth_AfEvent_ACCESS_TYPE_CHANGE: models.Pcf_PolAuth_AfNotifMethod_EVENT_DETECTION,
			},
		})
		router := gin.New()
		router.POST("/:ip", func(c *gin.Context) {
			triggers := []models.Pcf_SMPolCtrl_PolicyControlRequestTrigger{
				models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_UE_IP_CH,
			}
			if c.Query("notify") != "" {
				triggers = append(triggers, models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_AC_TY_CH)
			}
			p.HandleUpdateSmPolicyContextRequest(c, ue.Supi+"-2", models.Pcf_SMPolCtrl_SmPolicyUpdateContextData{
				RepPolicyCtrlReqTriggers: triggers, Ipv4Address: c.Param("ip"), AccessType: request.AccessType,
			})
		})
		update := func(path string) int {
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodPost, path, nil))
			return rec.Code
		}
		for _, ip := range []string{"192.0.2.1", "192.0.2.2"} {
			done := make(chan int, 1)
			go func() { done <- update("/" + ip + "?notify=yes") }()
			select {
			case <-entered:
			case <-time.After(3 * time.Second):
				t.Fatal("missing AF callback")
			}
			if ip == "192.0.2.1" {
				policy.StoreBsfBinding(pcf_context.BsfBinding{ID: "1", URI: server.URL + bsfResource})
			} else {
				require.Equal(t, http.StatusOK, update("/192.0.2.3"))
			}
			resume <- struct{}{}
			require.Equal(t, http.StatusOK, <-done)
		}
		require.Len(t, addresses, 3)
		require.Equal(t, "192.0.2.1", <-addresses)
		require.Equal(t, "192.0.2.3", <-addresses)
		require.Equal(t, "192.0.2.3", <-addresses)
	})
}
