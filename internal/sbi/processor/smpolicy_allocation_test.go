package processor

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/bson/primitive"
	"go.mongodb.org/mongo-driver/mongo/integration/mtest"

	"github.com/free5gc/openapi"
	"github.com/free5gc/openapi/models"
	pcf_context "github.com/free5gc/pcf/internal/context"
	"github.com/free5gc/pcf/internal/sbi/consumer"
	"github.com/free5gc/pcf/internal/util"
	"github.com/free5gc/pcf/pkg/factory"
	"github.com/free5gc/util/idgenerator"
	"github.com/free5gc/util/mongoapi"
)

type allocationTestPCF struct {
	PCF
	ctx      *pcf_context.PCFContext
	consumer *consumer.Consumer
}

func (a *allocationTestPCF) Context() *pcf_context.PCFContext { return a.ctx }
func (a *allocationTestPCF) Config() *factory.Config          { return factory.PcfConfig }
func (a *allocationTestPCF) CancelContext() context.Context   { return context.Background() }
func (a *allocationTestPCF) Consumer() *consumer.Consumer     { return a.consumer }

// Use the driver's mock wire protocol, exercising the real mongoapi calls
// without requiring a running MongoDB, NRF, UDR, SMF, or UE.
func allocationTestProcessor(t *testing.T, mt *mtest.T, maxID int64, influences int) (
	*Processor, *pcf_context.UeContext, models.Pcf_SMPolCtrl_SmPolicyContextData,
) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	oldClient := mongoapi.Client
	mongoapi.Client = nil
	if err := mongoapi.SetMongoDB("pcf_allocation_test", "mongodb://127.0.0.1:1"); err != nil {
		t.Fatal(err)
	}
	if err := mongoapi.Client.Disconnect(context.Background()); err != nil {
		t.Fatal(err)
	}
	mongoapi.Client = mt.Client
	oldConfig := factory.PcfConfig
	factory.PcfConfig = &factory.Config{Configuration: &factory.Configuration{}}
	t.Cleanup(func() { mongoapi.Client = oldClient; factory.PcfConfig = oldConfig })

	server := newAllocationTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/sm-data"):
			if _, err := fmt.Fprint(w, `{}`); err != nil {
				t.Error(err)
			}
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/influenceData"):
			data := make([]models.Udr_DR_TrafficInfluData, 0, influences)
			for i := 0; i < influences; i++ {
				data = append(data, models.Udr_DR_TrafficInfluData{
					ResUri: fmt.Sprintf("/influenceData/ti-%d", i),
					// Keep TI outside the existing 10.70.0.0/16 service rule so
					// each request exercises default-flow charging allocation.
					TrafficFilters: []models.Nef_FlowInfo{{FlowDescriptions: []string{
						fmt.Sprintf("permit out ip from 10.%d.0.0/16 to assigned", 80+i),
					}}},
					TrafficRoutes: []models.RouteToLocation{{Dnai: "mec"}},
				})
			}
			if err := json.NewEncoder(w).Encode(data); err != nil {
				t.Error(err)
			}
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/influenceData/subs-to-notify"):
			w.Header().Set("Location", "/influenceData/subs-to-notify/sub-1")
			w.WriteHeader(http.StatusCreated)
			if _, err := fmt.Fprint(w, `{}`); err != nil {
				t.Error(err)
			}
		default:
			t.Errorf("unexpected UDR request: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	feature, err := openapi.NewSupportedFeature("0")
	if err != nil {
		t.Fatal(err)
	}
	ctx := &pcf_context.PCFContext{
		RatingGroupIdGenerator: idgenerator.NewGenerator(1, maxID),
		PcfSuppFeats: map[models.Nrf_NFMgmt_ServiceName]openapi.SupportedFeature{
			models.Nrf_NFMgmt_ServiceName_NPCF_SMPOLICYCONTROL: feature,
		},
	}
	request := models.Pcf_SMPolCtrl_SmPolicyContextData{
		Supi: "imsi-001010000000001", PduSessionId: 2, Dnn: "internet", SuppFeat: "0",
		SliceInfo:      &models.Snssai{Sst: 1, Sd: "010203"},
		ServingNetwork: &models.PlmnIdNid{Mcc: "001", Mnc: "01"},
		AccessType:     models.AccessType_3_GPP_ACCESS,
		Ipv4Address:    "10.60.0.1",
		SubsDefQos:     &models.SubscribedDefaultQos{Var5qi: 9},
	}
	ue := &pcf_context.UeContext{
		Supi: request.Supi, UdrUri: server.URL,
		SmPolicyData:    make(map[string]*pcf_context.UeSmPolicyData),
		RatingGroupData: make(map[string][]int32),
		AMPolicyData: map[string]*pcf_context.UeAMPolicyData{
			"am": {ServingPlmn: request.ServingNetwork, AccessType: request.AccessType},
		},
	}
	ctx.UePool.Store(ue.Supi, ue)
	app := &allocationTestPCF{ctx: ctx}
	app.consumer, err = consumer.NewConsumer(app)
	if err != nil {
		t.Fatal(err)
	}
	return &Processor{PCF: app}, ue, request
}

func mockFind(coll string, docs ...bson.D) bson.D {
	return mtest.CreateCursorResponse(0, "pcf_allocation_test."+coll, mtest.FirstBatch, docs...)
}

func chargingSeed() bson.D {
	return bson.D{
		{Key: "ueId", Value: "imsi-001010000000001"},
		{Key: "snssai", Value: "01010203"},
		{Key: "dnn", Value: ""},
		{Key: "filter", Value: ""},
		{Key: "chargingMethod", Value: "Online"},
	}
}

// mockChargingInsert answers one rating group allocation (no charging copy owns
// the group yet) followed by the insert of its session charging copy.
func mockChargingInsert(mt *mtest.T) {
	mt.AddMockResponses(mockFind(chargingDataColl), mockFind(chargingDataColl),
		mtest.CreateSuccessResponse(bson.E{Key: "n", Value: 1}))
}

func assertProblem(t *testing.T, response *httptest.ResponseRecorder, status int, cause string) {
	t.Helper()
	var problem models.ProblemDetails
	if err := json.Unmarshal(response.Body.Bytes(), &problem); err != nil {
		t.Fatal(err)
	}
	if response.Code != status || int(problem.Status) != status || problem.Cause != cause {
		t.Errorf("unexpected error: HTTP %d, body %s", response.Code, response.Body.String())
	}
}

func TestCreateSmPolicyInfluenceLookupFailure(t *testing.T) {
	mt := mtest.New(t, mtest.NewOptions().ClientType(mtest.Mock))
	for _, replace := range []bool{false, true} {
		mt.Run(fmt.Sprintf("replace=%t", replace), func(mt *mtest.T) {
			p, ue, request := allocationTestProcessor(mt.T, mt, 2, 0)
			id := ue.Supi + "-2"
			if replace {
				previous := ue.NewUeSmPolicyData(id, request, &models.Udr_DR_SmPolicyData{})
				previous.PolicyDecision = &models.Pcf_SMPolCtrl_SmPolicyDecision{}
			}
			before := ue.SmPolicyData[id]
			server := newAllocationTestServer(mt.T, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/sm-data"):
					w.Header().Set("Content-Type", "application/json")
					if _, err := fmt.Fprint(w, `{}`); err != nil {
						mt.Error(err)
					}
				case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/influenceData"):
					w.Header().Set("Content-Type", "application/problem+json")
					w.WriteHeader(http.StatusServiceUnavailable)
					if _, err := fmt.Fprint(w, `{"status":503}`); err != nil {
						mt.Error(err)
					}
				default:
					mt.Errorf("unexpected request after failed lookup: %s %s", r.Method, r.URL.Path)
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			ue.UdrUri = server.URL
			mt.AddMockResponses(mockFind(qosFlowDataColl), mockFind(flowRuleDataColl), mockFind(chargingDataColl))
			response := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(response)
			c.Request = httptest.NewRequestWithContext(mt.T.Context(), http.MethodPost, "/sm-policies", nil)
			p.HandleCreateSmPolicyRequest(c, request)
			assertProblem(mt.T, response, http.StatusInternalServerError, "SYSTEM_FAILURE")
			if response.Header().Get("Location") != "" || response.Header().Get("Content-Type") != "application/problem+json" {
				mt.Fatalf("unexpected headers: %v", response.Header())
			}
			if current, exists := ue.SmPolicyData[id]; exists != replace || current != before {
				mt.Fatal("failed lookup changed the stored SM policy")
			}
		})
	}
}

func TestCreateSmPolicyAllocationFailures(t *testing.T) {
	mt := mtest.New(t, mtest.NewOptions().ClientType(mtest.Mock))
	for _, tc := range []struct {
		name            string
		defaultCharging bool
		flow            bool
		influences      int
		maxID           int64
		wantSuccess     bool
		deleteFailure   bool
	}{
		{"1202_default", true, false, 0, 1, false, false},
		{"1204_first_flow", false, true, 0, 1, false, false},
		{"1204_flow_after_default", true, true, 0, 2, false, false},
		{"1203_second_influence", true, true, 2, 4, false, false},
		{"1203_rollback_delete_failure", true, true, 2, 4, false, true},
		{"successful_create", true, true, 2, 5, true, false},
	} {
		mt.Run(tc.name, func(mt *mtest.T) {
			p, ue, request := allocationTestProcessor(mt.T, mt, tc.maxID, tc.influences)
			generator := p.Context().RatingGroupIdGenerator
			holder, err := generator.Allocate()
			if err != nil {
				mt.Fatal(err)
			}
			holderID := ue.Supi + "-1"
			holderPolicy := ue.NewUeSmPolicyData(holderID, request, &models.Udr_DR_SmPolicyData{})
			ue.RatingGroupData[holderID] = []int32{int32(holder)}
			mt.AddMockResponses(mockFind(qosFlowDataColl))
			var flows []bson.D
			if tc.flow {
				flows = []bson.D{{
					{Key: "filter", Value: "10.70.0.0/16"},
					{Key: "precedence", Value: float64(128)},
					{Key: "qosRef", Value: float64(1)},
				}}
			}
			mt.AddMockResponses(mockFind(flowRuleDataColl, flows...))
			allocated := 0
			addCharging := func() bool {
				mt.AddMockResponses(mockFind(chargingDataColl, chargingSeed()))
				if int64(allocated)+1 == tc.maxID {
					return false
				}
				allocated++
				mockChargingInsert(mt)
				return true
			}
			proceed := true
			if tc.defaultCharging {
				proceed = addCharging()
			} else {
				mt.AddMockResponses(mockFind(chargingDataColl))
			}
			if proceed && tc.flow {
				proceed = addCharging()
			}
			for i := 0; proceed && i < tc.influences; i++ {
				proceed = addCharging()
			}
			if !tc.wantSuccess {
				for i := 0; i < allocated; i++ {
					if tc.deleteFailure && i == 0 {
						mt.AddMockResponses(mtest.CreateCommandErrorResponse(mtest.CommandError{
							Code: 2, Message: "injected delete failure",
						}))
						continue
					}
					mt.AddMockResponses(mtest.CreateSuccessResponse(bson.E{Key: "n", Value: 1}))
				}
			}
			response := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(response)
			p.HandleCreateSmPolicyRequest(c, request)
			policyID := ue.Supi + "-2"
			if tc.wantSuccess {
				if response.Code != http.StatusCreated || response.Header().Get("Location") == "" {
					mt.Fatalf("create failed: %d %s", response.Code, response.Body.String())
				}
				if len(ue.SmPolicyData[policyID].PolicyDecision.PccRules) != 4 || len(ue.RatingGroupData[policyID]) != 4 {
					mt.Fatal("successful policy resources were rolled back")
				}
			} else {
				assertProblem(mt.T, response, http.StatusInternalServerError, util.INSUFFICIENT_RESOURCES)
				if ue.SmPolicyData[policyID] != nil {
					mt.Fatal("failed policy remains stored")
				}
				if _, ok := ue.RatingGroupData[policyID]; ok {
					mt.Fatal("failed policy rating groups remain")
				}
				if response.Header().Get("Location") != "" {
					mt.Fatal("failed create returned Location")
				}
				getResponse := httptest.NewRecorder()
				getCtx, _ := gin.CreateTestContext(getResponse)
				p.HandleGetSmPolicyContextRequest(getCtx, policyID)
				if getResponse.Code != http.StatusNotFound {
					mt.Fatalf("GET failed policy: %d", getResponse.Code)
				}
				reusable := tc.maxID - 1
				if tc.deleteFailure {
					reusable-- // The first charging copy remains in MongoDB.
				}
				for i := int64(0); i < reusable; i++ {
					id, allocErr := generator.Allocate()
					if allocErr != nil || id == holder || (tc.deleteFailure && id == holder+1) {
						mt.Fatalf("rating group leaked or holder freed: %d %v", id, allocErr)
					}
				}
			}
			if _, allocErr := generator.Allocate(); allocErr == nil {
				mt.Fatal("live rating group was freed")
			}
			if ue.SmPolicyData[holderID] != holderPolicy ||
				!reflect.DeepEqual(ue.RatingGroupData[holderID], []int32{int32(holder)}) {
				mt.Fatal("existing session changed")
			}
			deletes := 0
			for _, event := range mt.GetAllStartedEvents() {
				if event.CommandName == "delete" {
					deletes++
					entries, valuesErr := event.Command.Lookup("deletes").Array().Values()
					if valuesErr != nil {
						mt.Fatal(valuesErr)
					}
					filter := entries[0].Document().Lookup("q").Document()
					if filter.Lookup("ueId").StringValue() != ue.Supi || filter.Lookup("ratingGroup").Int32() == int32(holder) {
						mt.Fatal("cleanup includes unrelated charging data")
					}
				}
			}
			wantDeletes := allocated
			if tc.wantSuccess {
				wantDeletes = 0
			}
			if deletes != wantDeletes {
				mt.Fatalf("charging cleanup count %d, want %d", deletes, wantDeletes)
			}
		})
	}
}

func TestFailedCreatePreservesReplacedPolicy(t *testing.T) {
	mt := mtest.New(t, mtest.NewOptions().ClientType(mtest.Mock))
	for _, deleteFailure := range []bool{false, true} {
		mt.Run(fmt.Sprintf("existing_policy_delete_failure_%t", deleteFailure), func(mt *mtest.T) {
			p, ue, request := allocationTestProcessor(mt.T, mt, 2, 0)
			generator := p.Context().RatingGroupIdGenerator
			holder, err := generator.Allocate()
			if err != nil {
				mt.Fatal(err)
			}
			policyID := ue.Supi + "-2"
			previous := ue.NewUeSmPolicyData(policyID, request, &models.Udr_DR_SmPolicyData{})
			previous.PolicyDecision = &models.Pcf_SMPolCtrl_SmPolicyDecision{}
			ue.RatingGroupData[policyID] = []int32{int32(holder)}
			mt.AddMockResponses(mockFind(qosFlowDataColl), mockFind(flowRuleDataColl,
				bson.D{
					{Key: "filter", Value: "10.70.0.0/16"},
					{Key: "precedence", Value: float64(128)},
					{Key: "qosRef", Value: float64(1)},
				}),
				mockFind(chargingDataColl, chargingSeed()))
			mockChargingInsert(mt)
			mt.AddMockResponses(mockFind(chargingDataColl, chargingSeed()))
			if deleteFailure {
				mt.AddMockResponses(mtest.CreateCommandErrorResponse(mtest.CommandError{
					Code: 2, Message: "injected delete failure",
				}))
			} else {
				mt.AddMockResponses(mtest.CreateSuccessResponse(bson.E{Key: "n", Value: 1}))
			}
			response := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(response)
			p.HandleCreateSmPolicyRequest(c, request)
			assertProblem(mt.T, response, http.StatusInternalServerError, util.INSUFFICIENT_RESOURCES)
			if ue.SmPolicyData[policyID] != previous ||
				!reflect.DeepEqual(ue.RatingGroupData[policyID], []int32{int32(holder)}) {
				mt.Fatal("failed replacement removed the existing session")
			}
			if !deleteFailure {
				if id, allocErr := generator.Allocate(); allocErr != nil || id == holder {
					mt.Fatalf("replacement rating group leaked or existing group freed: %d %v", id, allocErr)
				}
			}
			if _, allocErr := generator.Allocate(); allocErr == nil {
				mt.Fatal("existing rating group freed")
			}
		})
	}
}

// Successful replacement must relinquish the previous policy's rating groups.
// In particular, a later delete must not free the old and new generations twice.
func TestSuccessfulCreateReleasesReplacedPolicyGroups(t *testing.T) {
	mt := mtest.New(t, mtest.NewOptions().ClientType(mtest.Mock))
	for _, tc := range []struct {
		name           string
		createCharging bool
		deleteFailure  bool
	}{
		{name: "new_charging_group", createCharging: true},
		{name: "no_new_charging", createCharging: false},
		{name: "delete_failure_with_new_charging", createCharging: true, deleteFailure: true},
		{name: "delete_failure_without_new_charging", createCharging: false, deleteFailure: true},
	} {
		mt.Run(tc.name, func(mt *mtest.T) {
			p, ue, request := allocationTestProcessor(mt.T, mt, 2, 0)
			generator := p.Context().RatingGroupIdGenerator
			oldGroup, err := generator.Allocate()
			if err != nil {
				mt.Fatal(err)
			}
			policyID := ue.Supi + "-2"
			previous := ue.NewUeSmPolicyData(policyID, request, &models.Udr_DR_SmPolicyData{})
			previous.PolicyDecision = &models.Pcf_SMPolCtrl_SmPolicyDecision{}
			ue.RatingGroupData[policyID] = []int32{int32(oldGroup)}

			mt.AddMockResponses(mockFind(qosFlowDataColl), mockFind(flowRuleDataColl))
			if tc.createCharging {
				mt.AddMockResponses(mockFind(chargingDataColl, chargingSeed()))
				mockChargingInsert(mt)
			} else {
				mt.AddMockResponses(mockFind(chargingDataColl))
			}
			// Exercise a non-retryable MongoDB command error during commit.
			if tc.deleteFailure {
				mt.AddMockResponses(mtest.CreateCommandErrorResponse(mtest.CommandError{
					Code: 2, Message: "injected delete failure",
				}))
			} else {
				mt.AddMockResponses(mtest.CreateSuccessResponse(bson.E{Key: "n", Value: 1}))
			}

			response := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(response)
			p.HandleCreateSmPolicyRequest(c, request)
			if response.Code != http.StatusCreated || response.Header().Get("Location") == "" {
				mt.Fatalf("replacement failed: HTTP %d %s", response.Code, response.Body.String())
			}
			if ue.SmPolicyData[policyID] == previous {
				mt.Fatal("previous policy was not replaced")
			}
			newGroups := ue.RatingGroupData[policyID]
			if tc.createCharging {
				if len(newGroups) != 1 || newGroups[0] == int32(oldGroup) {
					mt.Fatalf("old rating group retained by replacement: %v", newGroups)
				}
			} else if _, exists := ue.RatingGroupData[policyID]; exists {
				mt.Fatalf("replacement without charging retains old groups: %v", newGroups)
			}

			deletes := 0
			for _, event := range mt.GetAllStartedEvents() {
				if event.CommandName != "delete" {
					continue
				}
				deletes++
				entries, err := event.Command.Lookup("deletes").Array().Values()
				if err != nil {
					mt.Fatal(err)
				}
				filter := entries[0].Document().Lookup("q").Document()
				if filter.Lookup("ratingGroup").Int32() != int32(oldGroup) {
					mt.Fatal("replacement deleted another group's charging copy")
				}
			}
			if deletes != 1 {
				mt.Fatalf("charging cleanup count %d, want 1", deletes)
			}
			// Reacquire the released old ID. Any newly created group must remain
			// reserved until this replacement itself is deleted.
			gotOld := false
			reusable := 0
			for i := 0; i < 2; i++ {
				id, err := generator.Allocate()
				if err != nil {
					break
				}
				reusable++
				if tc.createCharging && id == int64(newGroups[0]) {
					mt.Fatal("new policy's rating group was freed")
				}
				if id == oldGroup {
					gotOld = true
				}
			}
			if gotOld == tc.deleteFailure {
				mt.Fatalf("old group reusable = %v, delete failure = %v", gotOld, tc.deleteFailure)
			}
			wantReusable := 2
			if tc.createCharging {
				wantReusable--
			}
			if tc.deleteFailure {
				wantReusable--
			}
			if reusable != wantReusable {
				mt.Fatalf("reusable groups = %d, want %d", reusable, wantReusable)
			}
		})
	}
}

func newAllocationTestServer(t *testing.T, handler http.Handler) *httptest.Server {
	t.Helper()
	server := httptest.NewUnstartedServer(handler)
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetUnencryptedHTTP2(true)
	server.Config.Protocols = protocols
	server.Start()
	t.Cleanup(server.Close)
	return server
}

func TestCreateSmPolicyFlowChargingTemplate(t *testing.T) {
	mt := mtest.New(t, mtest.NewOptions().ClientType(mtest.Mock))
	for _, tc := range []struct {
		name        string
		requirement interface{}
		method      interface{}
		wantStatus  int
	}{
		{name: "no charging template", wantStatus: http.StatusCreated},
		{name: "invalid charging method", method: int32(1), wantStatus: http.StatusInternalServerError},
		{name: "online template", method: "Online", wantStatus: http.StatusCreated},
		{name: "offline template", method: "Offline", wantStatus: http.StatusCreated},
		{
			name: "explicit free ignores matching template", requirement: false, method: "Online",
			wantStatus: http.StatusCreated,
		},
		{name: "required but missing template", requirement: true, wantStatus: http.StatusInternalServerError},
		{name: "required online template", requirement: true, method: "Online", wantStatus: http.StatusCreated},
		{name: "invalid requirement", requirement: "true", wantStatus: http.StatusInternalServerError},
	} {
		mt.Run(tc.name, func(mt *mtest.T) {
			p, ue, request := allocationTestProcessor(mt.T, mt, 2, 0)
			const flow = "10.70.0.0/16"
			rule := bson.D{
				{Key: "filter", Value: flow},
				{Key: "precedence", Value: float64(128)},
				{Key: "qosRef", Value: float64(1)},
			}
			if tc.requirement != nil {
				rule = append(rule, bson.E{Key: "chargingRequired", Value: tc.requirement})
			}
			qos := bson.D{{Key: "qosRef", Value: float64(1)}, {Key: "5qi", Value: float64(9)}}
			mt.AddMockResponses(mockFind(qosFlowDataColl, qos), mockFind(flowRuleDataColl, rule), mockFind(chargingDataColl))
			wantLookup := tc.requirement == nil || tc.requirement == true
			if wantLookup && tc.method == nil {
				mt.AddMockResponses(mockFind(chargingDataColl))
			}
			if wantLookup && tc.method != nil {
				mt.AddMockResponses(mockFind(chargingDataColl, bson.D{
					{Key: "ueId", Value: ue.Supi},
					{Key: "snssai", Value: "01010203"},
					{Key: "dnn", Value: request.Dnn},
					{Key: "filter", Value: flow},
					{Key: "chargingMethod", Value: tc.method},
				}))
				if tc.wantStatus == http.StatusCreated {
					mockChargingInsert(mt)
				}
			}

			response := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(response)
			p.HandleCreateSmPolicyRequest(c, request)
			if response.Code != tc.wantStatus {
				mt.Fatalf("unexpected response: HTTP %d, body %s", response.Code, response.Body.String())
			}

			sawFlowLookup := false
			for _, event := range mt.GetAllStartedEvents() {
				if event.CommandName != "find" || event.Command.Lookup("find").StringValue() != chargingDataColl {
					continue
				}
				filter := event.Command.Lookup("filter").Document()
				if value, ok := filter.Lookup("filter").StringValueOK(); ok && value == flow &&
					filter.Lookup("ratingGroup").Type == bson.TypeNull {
					sawFlowLookup = true
					if tc.requirement == true {
						if qosRef, ok := filter.Lookup("qosRef").DoubleOK(); !ok || qosRef != 1 {
							mt.Fatal("required charging lookup did not match the flow's QoS reference")
						}
					}
				}
			}
			if sawFlowLookup != wantLookup {
				mt.Fatalf("flow charging template lookup: got %t, want %t", sawFlowLookup, wantLookup)
			}

			if tc.wantStatus == http.StatusInternalServerError {
				assertProblem(mt.T, response, tc.wantStatus, "SYSTEM_FAILURE")
				if len(ue.RatingGroupData) != 0 {
					mt.Fatal("invalid template allocated a rating group")
				}
				return
			}

			var decision models.Pcf_SMPolCtrl_SmPolicyDecision
			if err := json.Unmarshal(response.Body.Bytes(), &decision); err != nil {
				mt.Fatal(err)
			}
			if len(decision.PccRules) != 1 {
				mt.Fatalf("expected the flow rule, got %v", decision.PccRules)
			}
			for _, flowRule := range decision.PccRules {
				if !reflect.DeepEqual(flowRule.RefQosData, []string{"1"}) {
					mt.Fatalf("flow rule lost QoS data: %+v", flowRule)
				}
			}
			if tc.method == nil || tc.requirement == false {
				if len(decision.ChgDecs) != 0 || len(ue.RatingGroupData) != 0 {
					mt.Fatal("uncharged flow allocated a rating group")
				}
				for _, flowRule := range decision.PccRules {
					if len(flowRule.RefChgData) != 0 {
						mt.Fatal("uncharged flow contains a charging reference")
					}
				}
				return
			}
			if len(decision.ChgDecs) != 1 {
				mt.Fatalf("expected one charging decision, got %v", decision.ChgDecs)
			}
			for _, charging := range decision.ChgDecs {
				if charging.RatingGroup == 0 || charging.Online != (tc.method == "Online") ||
					charging.Offline != (tc.method == "Offline") {
					mt.Fatalf("unexpected charging decision: %+v", charging)
				}
			}
		})
	}
}

func TestCreateSmPolicyChargingWriteFailureRollsBack(t *testing.T) {
	mt := mtest.New(t, mtest.NewOptions().ClientType(mtest.Mock))
	for _, tc := range []struct {
		stage            string
		successfulWrites int
		influences       int
	}{
		{stage: "default"},
		{stage: "flow", successfulWrites: 1},
		{stage: "initial traffic influence", successfulWrites: 2, influences: 1},
	} {
		mt.Run(tc.stage, func(mt *mtest.T) {
			const maxRatingGroup = 5
			p, ue, request := allocationTestProcessor(mt.T, mt, maxRatingGroup, tc.influences)
			generator := p.Context().RatingGroupIdGenerator
			oldGroup, err := generator.Allocate()
			if err != nil {
				mt.Fatal(err)
			}
			policyID := fmt.Sprintf("%s-%d", ue.Supi, request.PduSessionId)
			oldPolicy := ue.NewUeSmPolicyData(policyID, request, &models.Udr_DR_SmPolicyData{})
			ue.RatingGroupData[policyID] = []int32{int32(oldGroup)}

			var flowRules []bson.D
			if tc.successfulWrites > 0 {
				flowRules = append(flowRules, bson.D{
					{Key: "filter", Value: "10.70.0.0/16"},
					{Key: "precedence", Value: float64(128)},
					{Key: "qosRef", Value: float64(1)},
				})
			}
			mt.AddMockResponses(mockFind(qosFlowDataColl), mockFind(flowRuleDataColl, flowRules...))
			for range tc.successfulWrites {
				mt.AddMockResponses(mockFind(chargingDataColl, chargingSeed()))
				mockChargingInsert(mt)
			}
			mt.AddMockResponses(
				mockFind(chargingDataColl, chargingSeed()),
				mockFind(chargingDataColl), // rating group lookup
				mockFind(chargingDataColl), // insert existence check
				mtest.CreateWriteConcernErrorResponse(mtest.WriteConcernError{
					Code: 64, Message: "injected write acknowledgement failure",
				}),
			)
			for range tc.successfulWrites {
				mt.AddMockResponses(mtest.CreateSuccessResponse(bson.E{Key: "n", Value: 1}))
			}
			// Zero deleted cannot rule out a write that is still in flight.
			mt.AddMockResponses(mtest.CreateSuccessResponse(bson.E{Key: "n", Value: 0}))

			response := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(response)
			p.HandleCreateSmPolicyRequest(c, request)
			assertProblem(mt.T, response, http.StatusInternalServerError, "SYSTEM_FAILURE")
			if response.Header().Get("Location") != "" ||
				response.Header().Get("Content-Type") != "application/problem+json" {
				mt.Fatalf("unexpected response headers: %v", response.Header())
			}
			if ue.LoadSmPolicy(policyID) != oldPolicy ||
				!reflect.DeepEqual(ue.RatingGroupData[policyID], []int32{int32(oldGroup)}) {
				mt.Fatal("failed create did not restore the previous policy and rating group")
			}

			inserts := make(map[primitive.ObjectID]int32)
			deleteCount := 0
			for _, event := range mt.GetAllStartedEvents() {
				switch event.CommandName {
				case "insert":
					docs, err := event.Command.Lookup("documents").Array().Values()
					if err != nil || len(docs) != 1 {
						mt.Fatalf("unexpected insert: %v", event.Command)
					}
					doc := docs[0].Document()
					inserts[doc.Lookup("_id").ObjectID()] = doc.Lookup("ratingGroup").Int32()
				case "delete":
					entries, err := event.Command.Lookup("deletes").Array().Values()
					if err != nil || len(entries) != 1 {
						mt.Fatalf("unexpected delete: %v", event.Command)
					}
					filter := entries[0].Document().Lookup("q").Document()
					id := filter.Lookup("_id").ObjectID()
					group, inserted := inserts[id]
					if !inserted || group == int32(oldGroup) || filter.Lookup("ratingGroup").Int32() != group ||
						filter.Lookup("ueId").StringValue() != ue.Supi {
						mt.Fatalf("rollback did not select its own charging copy: %v", filter)
					}
					delete(inserts, id)
					deleteCount++
				}
			}
			if len(inserts) != 0 || deleteCount != tc.successfulWrites+1 {
				mt.Fatalf("incomplete charging rollback: %d deletes, remaining copies %v", deleteCount, inserts)
			}
			failedGroup := oldGroup + int64(tc.successfulWrites) + 1
			for range maxRatingGroup - 2 {
				id, err := generator.Allocate()
				if err != nil || id == oldGroup || id == failedGroup {
					mt.Fatalf("unexpected reusable rating group %d: %v", id, err)
				}
			}
			if _, err := generator.Allocate(); err == nil {
				mt.Fatal("old or unconfirmed rating group was freed")
			}
		})
	}
}

// Session charging copies outlive the PCF's in-memory rating group allocator,
// e.g. after the core network stops without releasing its sessions. A new
// session must not take a rating group that such a copy still owns.
func TestCreateSmPolicySkipsRatingGroupsWithChargingData(t *testing.T) {
	mt := mtest.New(t, mtest.NewOptions().ClientType(mtest.Mock))
	for _, tc := range []struct {
		name        string
		lookups     func(supi string) []bson.D
		wantGroup   int32
		wantSkipped []int64
	}{
		{
			name: "stale copies own groups 1 and 2",
			lookups: func(supi string) []bson.D {
				stale := func(group int32) bson.D {
					return mockFind(chargingDataColl, bson.D{
						{Key: "ueId", Value: supi},
						{Key: "ratingGroup", Value: group},
					})
				}
				return []bson.D{stale(1), stale(2), mockFind(chargingDataColl)}
			},
			wantGroup:   3,
			wantSkipped: []int64{1, 2},
		},
		{
			name: "failed lookup does not block allocation",
			lookups: func(string) []bson.D {
				return []bson.D{mtest.CreateCommandErrorResponse(mtest.CommandError{
					Code: 2, Message: "injected find failure",
				})}
			},
			wantGroup: 1,
		},
	} {
		mt.Run(tc.name, func(mt *mtest.T) {
			const maxRatingGroup = 4
			p, ue, request := allocationTestProcessor(mt.T, mt, maxRatingGroup, 0)
			generator := p.Context().RatingGroupIdGenerator
			policyID := fmt.Sprintf("%s-%d", ue.Supi, request.PduSessionId)

			mt.AddMockResponses(mockFind(qosFlowDataColl), mockFind(flowRuleDataColl),
				mockFind(chargingDataColl, chargingSeed()))
			mt.AddMockResponses(tc.lookups(ue.Supi)...)
			mt.AddMockResponses(mockFind(chargingDataColl), mtest.CreateSuccessResponse(bson.E{Key: "n", Value: 1}))

			response := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(response)
			p.HandleCreateSmPolicyRequest(c, request)
			if response.Code != http.StatusCreated {
				mt.Fatalf("create failed: HTTP %d, body %s", response.Code, response.Body.String())
			}
			if !reflect.DeepEqual(ue.RatingGroupData[policyID], []int32{tc.wantGroup}) {
				mt.Fatalf("session owns rating groups %v, want [%d]", ue.RatingGroupData[policyID], tc.wantGroup)
			}

			var inserted []int32
			for _, event := range mt.GetAllStartedEvents() {
				if event.CommandName != "insert" {
					continue
				}
				docs, err := event.Command.Lookup("documents").Array().Values()
				if err != nil || len(docs) != 1 {
					mt.Fatalf("unexpected insert: %v", event.Command)
				}
				doc := docs[0].Document()
				if doc.Lookup("ueId").StringValue() != ue.Supi {
					mt.Fatalf("charging copy inserted for another UE: %v", doc)
				}
				inserted = append(inserted, doc.Lookup("ratingGroup").Int32())
			}
			if !reflect.DeepEqual(inserted, []int32{tc.wantGroup}) {
				mt.Fatalf("inserted charging copies for rating groups %v, want [%d]", inserted, tc.wantGroup)
			}

			// Skipped groups stay reserved: only the never-used groups remain.
			taken := map[int64]bool{int64(tc.wantGroup): true}
			for _, id := range tc.wantSkipped {
				taken[id] = true
			}
			for range maxRatingGroup - len(taken) {
				id, err := generator.Allocate()
				if err != nil || taken[id] {
					mt.Fatalf("unexpected available rating group %d: %v", id, err)
				}
				taken[id] = true
			}
			if _, err := generator.Allocate(); err == nil {
				mt.Fatal("a skipped or owned rating group was freed")
			}
		})
	}
}
