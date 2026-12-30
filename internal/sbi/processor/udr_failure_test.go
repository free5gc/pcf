package processor

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"go.mongodb.org/mongo-driver/mongo/integration/mtest"

	"github.com/free5gc/openapi/models"
)

// Only after a 404 of the UDR the PCF knows that there is no data for the user. After any other failure it
// must not blame the user, and it must not answer 200 OK.
func TestPolicyCreateWhenUdrFails(t *testing.T) {
	const supi = "imsi-001010000000001"
	answer := func(status int, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(status)
			writeAMTestResponse(t, w, body)
		}
	}
	for _, tc := range []struct {
		name     string
		discover bool
		udr      http.HandlerFunc
		status   int
		cause    string
	}{
		{"unknown user", true, answer(404, `{"status":404,"cause":"DATA_NOT_FOUND"}`), 400, "USER_UNKNOWN"},
		{"UDR error", true, answer(500, `{"status":500,"cause":"SYSTEM_FAILURE"}`), 500, "SYSTEM_FAILURE"},
		{"invalid answer", true, answer(200, `no json`), 500, "SYSTEM_FAILURE"},
		{"no UDR", false, nil, 500, "SYSTEM_FAILURE"},
	} {
		p, ctx := amCreateFixture(t, tc.discover, tc.udr)
		send := func(handle func(c *gin.Context)) *httptest.ResponseRecorder {
			response := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(response)
			handle(c)
			return response
		}
		t.Run("AM policy, "+tc.name, func(t *testing.T) {
			assertProblem(t, send(func(c *gin.Context) { p.HandlePostPolicies(c, "", amRequest(supi)) }), tc.status, tc.cause)
		})
		if _, err := ctx.NewPCFUe(supi); err != nil {
			t.Fatal(err)
		}
		t.Run("SM policy, "+tc.name, func(t *testing.T) {
			assertProblem(t, send(func(c *gin.Context) {
				p.HandleCreateSmPolicyRequest(c, models.Pcf_SMPolCtrl_SmPolicyContextData{
					Supi: supi, PduSessionId: 1, Dnn: "internet", SliceInfo: &models.Snssai{Sst: 1},
				})
			}), tc.status, tc.cause)
		})
	}
}

// The PCF has the SM policy data of the UE, but it gets no access token to read the influence data.
func TestSmPolicyCreateWithoutUdrToken(t *testing.T) {
	mt := mtest.New(t, mtest.NewOptions().ClientType(mtest.Mock))
	mt.Run("no token", func(mt *mtest.T) {
		p, ue, request := allocationTestProcessor(mt.T, mt, 2, 0)
		previous := ue.NewUeSmPolicyData(ue.Supi+"-2", request, &models.Udr_DR_SmPolicyData{})
		previous.PolicyDecision = &models.Pcf_SMPolCtrl_SmPolicyDecision{}
		p.Context().OAuth2Required = true // and there is no NRF
		mt.AddMockResponses(mockFind(qosFlowDataColl), mockFind(flowRuleDataColl), mockFind(chargingDataColl))

		response := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(response)
		p.HandleCreateSmPolicyRequest(c, request)
		assertProblem(mt.T, response, http.StatusInternalServerError, "SYSTEM_FAILURE")
	})
}
