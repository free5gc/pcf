package processor

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"go.mongodb.org/mongo-driver/mongo/integration/mtest"

	"github.com/free5gc/openapi/models"
	pcf_context "github.com/free5gc/pcf/internal/context"
	"github.com/free5gc/pcf/internal/util"
)

// unknownUEFixture returns a PCF without any UE context and an SM policy create request. One test
// server is both its NRF and its UDR: policyData answers the sm-data and am-data lookups, and
// unsubscribed tells whether the influence data subscription was deleted.
func unknownUEFixture(mt *mtest.T, policyData http.HandlerFunc) (
	p *Processor, request models.Pcf_SMPolCtrl_SmPolicyContextData, unsubscribed *atomic.Bool,
) {
	mt.Helper()
	unsubscribed = new(atomic.Bool)
	server := newAllocationTestServer(mt.T, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch path := r.URL.Path; {
		case strings.HasPrefix(path, "/nnrf-disc/"):
			host, port, err := net.SplitHostPort(r.Host)
			if err != nil {
				mt.Error(err)
			}
			writeAMTestResponse(mt.T, w, fmt.Sprintf(`{"nfInstances":[{"nfInstanceId":"udr-test","nfType":"UDR",
				"nfStatus":"REGISTERED","nfServices":[{"serviceInstanceId":"dr","serviceName":"nudr-dr",
				"nfServiceStatus":"REGISTERED","scheme":"http","ipEndPoints":[{"ipv4Address":%q,"port":%s}]}]}]}`,
				host, port))
		case strings.HasSuffix(path, "/sm-data"), strings.HasSuffix(path, "/am-data"):
			policyData(w, r)
		case r.Method == http.MethodGet && strings.HasSuffix(path, "/influenceData"):
			writeAMTestResponse(mt.T, w, `[]`)
		case r.Method == http.MethodPost && strings.HasSuffix(path, "/influenceData/subs-to-notify"):
			w.Header().Set("Location", path+"/sub-1")
			w.WriteHeader(http.StatusCreated)
			writeAMTestResponse(mt.T, w, `{}`)
		case r.Method == http.MethodDelete && strings.HasSuffix(path, "/influenceData/subs-to-notify/sub-1"):
			unsubscribed.Store(true)
			w.WriteHeader(http.StatusNoContent)
		default:
			mt.Errorf("unexpected request: %s %s", r.Method, path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	p, ue, request := allocationTestProcessor(mt.T, mt, 1, 0)
	p.Context().UePool.Delete(ue.Supi)
	p.Context().NrfUri = server.URL
	request.Gpsi, request.Pei = "msisdn-0900000000", "imeisv-1110000000000000"
	return p, request, unsubscribed
}

func createSmPolicy(p *Processor, request models.Pcf_SMPolCtrl_SmPolicyContextData) *httptest.ResponseRecorder {
	response := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(response)
	p.HandleCreateSmPolicyRequest(c, request)
	return response
}

// The AMF may have selected another PCF for the UE (TS 23.501 clause 6.3.7.1), so its SM policy must
// not depend on an AM policy at this PCF.
func TestCreateSmPolicyWithoutAMPolicy(t *testing.T) {
	mt := mtest.New(t, mtest.NewOptions().ClientType(mtest.Mock))
	mt.Run("create and delete", func(mt *mtest.T) {
		p, request, unsubscribed := unknownUEFixture(mt, func(w http.ResponseWriter, _ *http.Request) {
			writeAMTestResponse(mt.T, w, `{}`)
		})
		mt.AddMockResponses(mockFind(qosFlowDataColl), mockFind(flowRuleDataColl), mockFind(chargingDataColl))
		if response := createSmPolicy(p, request); response.Code != http.StatusCreated {
			mt.Fatalf("create failed: HTTP %d, body %s", response.Code, response.Body.String())
		}
		value, found := p.Context().UePool.Load(request.Supi)
		if !found {
			mt.Fatal("UE context not stored")
		}
		ue := value.(*pcf_context.UeContext)
		if ue.UdrUri != p.Context().NrfUri || ue.Gpsi != request.Gpsi || ue.Pei != request.Pei {
			mt.Fatalf("incomplete UE context: UDR %q, GPSI %q, PEI %q", ue.UdrUri, ue.Gpsi, ue.Pei)
		}

		policyID := fmt.Sprintf("%s-%d", request.Supi, request.PduSessionId)
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		p.HandleDeleteSmPolicyContextRequest(c, policyID, nil)
		if c.Writer.Status() != http.StatusNoContent || ue.LoadSmPolicy(policyID) != nil || !unsubscribed.Load() {
			mt.Fatalf("incomplete delete: HTTP %d, unsubscribed from the UDR: %t", c.Writer.Status(), unsubscribed.Load())
		}
	})
}

func TestCreateSmPolicyOfUnknownUE(t *testing.T) {
	mt := mtest.New(t, mtest.NewOptions().ClientType(mtest.Mock))
	for _, tc := range []struct {
		name, supi string
		lookups    int32
	}{
		{name: "no SM policy data in the UDR", supi: "imsi-001010000000009", lookups: 1},
		{name: "SUPI is not an IMSI", supi: "nai-user@example.com"},
	} {
		mt.Run(tc.name, func(mt *mtest.T) {
			var lookups atomic.Int32
			p, request, _ := unknownUEFixture(mt, func(w http.ResponseWriter, _ *http.Request) {
				lookups.Add(1)
				w.WriteHeader(http.StatusNotFound)
				writeAMTestResponse(mt.T, w, `{"status":404,"cause":"DATA_NOT_FOUND"}`)
			})
			request.Supi = tc.supi
			assertProblem(mt.T, createSmPolicy(p, request), http.StatusBadRequest, util.USER_UNKNOWN)
			if lookups.Load() != tc.lookups {
				mt.Fatalf("%d UDR lookups, want %d", lookups.Load(), tc.lookups)
			}
			if _, found := p.Context().UePool.Load(tc.supi); found {
				mt.Fatal("context of an unknown UE retained")
			}
		})
	}
}

// The first two requests for a UE may overlap: both find no UE context and query the UDR. The one that
// finishes last must join the context of the other one, not replace it.
func TestOverlappingCreatesShareUEContext(t *testing.T) {
	mt := mtest.New(t, mtest.NewOptions().ClientType(mtest.Mock))
	for _, tc := range []struct {
		name               string
		slowIsAM, fastIsAM bool
	}{
		{name: "AM policy during SM policy create", fastIsAM: true},
		{name: "SM policy during AM policy create", slowIsAM: true},
		{name: "SM policy during SM policy create"},
	} {
		mt.Run(tc.name, func(mt *mtest.T) {
			entered, release := make(chan struct{}), make(chan struct{})
			var lookups atomic.Int32
			p, request, _ := unknownUEFixture(mt, func(w http.ResponseWriter, _ *http.Request) {
				if lookups.Add(1) == 1 {
					close(entered)
					<-release
				}
				writeAMTestResponse(mt.T, w, `{}`)
			})
			unblock := sync.OnceFunc(func() { close(release) })
			mt.Cleanup(unblock)
			create := func(am bool, pduSessionID int32) bool {
				if am {
					response, _, problem := p.PostPoliciesProcedure("", amRequest(request.Supi))
					return response != nil && problem == nil
				}
				smRequest := request
				smRequest.PduSessionId = pduSessionID
				return createSmPolicy(p, smRequest).Code == http.StatusCreated
			}
			for range 2 {
				mt.AddMockResponses(mockFind(qosFlowDataColl), mockFind(flowRuleDataColl), mockFind(chargingDataColl))
			}

			slow := make(chan bool, 1)
			go func() { slow <- create(tc.slowIsAM, 1) }()
			select {
			case <-entered:
			case <-slow:
				mt.Fatal("first create returned without querying the UDR")
			case <-time.After(5 * time.Second):
				mt.Fatal("first create did not query the UDR")
			}
			if !create(tc.fastIsAM, 2) {
				mt.Fatal("second create failed")
			}
			stored, _ := p.Context().UePool.Load(request.Supi)
			unblock()
			if !<-slow {
				mt.Fatal("first create failed")
			}

			current, _ := p.Context().UePool.Load(request.Supi)
			if current != stored {
				mt.Fatal("first create replaced the UE context")
			}
			ue := current.(*pcf_context.UeContext)
			if policies := len(ue.AMPolicyData) + len(ue.SmPolicyData); policies != 2 {
				mt.Fatalf("UE context has %d policies, want 2", policies)
			}
		})
	}
}
