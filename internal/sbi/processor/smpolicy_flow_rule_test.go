package processor

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/gin-gonic/gin"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo/integration/mtest"

	"github.com/free5gc/openapi/models"
	"github.com/free5gc/pcf/internal/util"
)

// The WebConsole stores flow rule precedence and qosRef as Go ints, which the
// MongoDB driver encodes as int32 (or int64) depending on the value, while
// older fixtures use doubles. All of them must load without panicking.
func TestCreateSmPolicyBSONNumericFlowRule(t *testing.T) {
	mt := mtest.New(t, mtest.NewOptions().ClientType(mtest.Mock))
	for _, tc := range []struct {
		name       string
		precedence interface{}
		qosRef     interface{}
		filter     string
		wantFlow   string
	}{
		{
			name: "int32", precedence: int32(130), qosRef: int32(1),
			filter: "9.9.9.9/32", wantFlow: "permit out ip from 9.9.9.9/32 to assigned",
		},
		{
			name: "int64", precedence: int64(130), qosRef: int64(1),
			filter: "9.9.9.9/32", wantFlow: "permit out ip from 9.9.9.9/32 to assigned",
		},
		{
			name: "double", precedence: float64(130), qosRef: float64(1),
			filter: "9.9.9.9/32", wantFlow: "permit out ip from 9.9.9.9/32 to assigned",
		},
		{
			name: "qos_ref_int32_double_precedence", precedence: float64(130), qosRef: int32(1),
			filter: "9.9.9.9/32", wantFlow: "permit out ip from 9.9.9.9/32 to assigned",
		},
		{
			name: "int32_port_range", precedence: int32(130), qosRef: int32(1),
			filter: "10.0.0.0/24 80-100", wantFlow: "permit out ip from 10.0.0.0/24 80-100 to assigned",
		},
	} {
		mt.Run(tc.name, func(mt *mtest.T) {
			p, ue, request := allocationTestProcessor(mt.T, mt, 2, 0)
			rule := bson.D{
				{Key: "filter", Value: tc.filter},
				{Key: "precedence", Value: tc.precedence},
				{Key: "qosRef", Value: tc.qosRef},
			}
			qos := bson.D{{Key: "qosRef", Value: float64(1)}, {Key: "5qi", Value: float64(9)}}
			mt.AddMockResponses(
				mockFind(qosFlowDataColl, qos),
				mockFind(flowRuleDataColl, rule),
				mockFind(chargingDataColl),
				mockFind(chargingDataColl),
			)

			response := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(response)
			p.HandleCreateSmPolicyRequest(c, request)

			if response.Code != http.StatusCreated {
				mt.Fatalf("unexpected response: HTTP %d, body %s", response.Code, response.Body.String())
			}
			var decision models.Pcf_SMPolCtrl_SmPolicyDecision
			if err := json.Unmarshal(response.Body.Bytes(), &decision); err != nil {
				mt.Fatal(err)
			}
			if len(decision.PccRules) != 1 {
				mt.Fatalf("expected one PCC rule, got %v", decision.PccRules)
			}
			for _, pccRule := range decision.PccRules {
				if pccRule.Precedence != 130 {
					mt.Fatalf("precedence: got %d, want 130", pccRule.Precedence)
				}
				if len(pccRule.FlowInfos) != 1 || pccRule.FlowInfos[0].FlowDescription != tc.wantFlow {
					mt.Fatalf("unexpected flow infos: %+v", pccRule.FlowInfos)
				}
				if !reflect.DeepEqual(pccRule.RefQosData, []string{"1"}) {
					mt.Fatalf("flow rule lost QoS data: %+v", pccRule)
				}
			}
			if _, exists := ue.SmPolicyData[ue.Supi+"-2"]; !exists {
				mt.Fatal("created policy not stored")
			}
		})
	}
}

// Malformed flow rule documents must fail with a controlled problem response
// instead of panicking with a type assertion or an out-of-range slice index.
func TestCreateSmPolicyRejectsMalformedFlowRule(t *testing.T) {
	mt := mtest.New(t, mtest.NewOptions().ClientType(mtest.Mock))
	for _, tc := range []struct {
		name           string
		filter         string
		precedence     interface{}
		qosRef         interface{}
		omitPrecedence bool
	}{
		{name: "single_port_filter", filter: "10.0.0.0/24 80", precedence: float64(130), qosRef: float64(1)},
		{name: "missing_upper_port", filter: "10.0.0.0/24 80-", precedence: float64(130), qosRef: float64(1)},
		{name: "missing_lower_port", filter: "10.0.0.0/24 -80", precedence: float64(130), qosRef: float64(1)},
		{name: "non_numeric_port", filter: "10.0.0.0/24 80-http", precedence: float64(130), qosRef: float64(1)},
		{name: "extra_filter_token", filter: "10.0.0.0/24 80-100 90", precedence: float64(130), qosRef: float64(1)},
		{name: "reversed_port_range", filter: "10.0.0.0/24 100-80", precedence: float64(130), qosRef: float64(1)},
		{name: "invalid_address", filter: "not-an-address", precedence: float64(130), qosRef: float64(1)},
		{name: "missing_precedence", filter: "9.9.9.9/32", qosRef: int32(1), omitPrecedence: true},
		{name: "string_precedence", filter: "9.9.9.9/32", precedence: "130", qosRef: int32(1)},
		{name: "fractional_precedence", filter: "9.9.9.9/32", precedence: float64(130.5), qosRef: int32(1)},
		{name: "out_of_range_precedence", filter: "9.9.9.9/32", precedence: int64(1 << 40), qosRef: int32(1)},
		{name: "invalid_qos_ref", filter: "9.9.9.9/32", precedence: float64(130), qosRef: "one"},
	} {
		mt.Run(tc.name, func(mt *mtest.T) {
			p, ue, request := allocationTestProcessor(mt.T, mt, 2, 0)
			rule := bson.D{{Key: "filter", Value: tc.filter}}
			if !tc.omitPrecedence {
				rule = append(rule, bson.E{Key: "precedence", Value: tc.precedence})
			}
			rule = append(rule, bson.E{Key: "qosRef", Value: tc.qosRef})
			mt.AddMockResponses(
				mockFind(qosFlowDataColl),
				mockFind(flowRuleDataColl, rule),
				mockFind(chargingDataColl),
			)

			response := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(response)
			p.HandleCreateSmPolicyRequest(c, request)

			assertProblem(mt.T, response, http.StatusBadRequest, util.ERROR_INITIAL_PARAMETERS)
			if response.Header().Get("Location") != "" {
				mt.Fatal("invalid flow rule returned a Location header")
			}
			if ue.SmPolicyData[ue.Supi+"-2"] != nil {
				mt.Fatal("invalid flow rule stored a policy")
			}
			if len(ue.RatingGroupData) != 0 {
				mt.Fatalf("invalid flow rule allocated rating groups: %v", ue.RatingGroupData)
			}
		})
	}
}
