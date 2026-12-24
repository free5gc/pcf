package processor

import (
	"context"
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/free5gc/openapi/models"
	pcf_context "github.com/free5gc/pcf/internal/context"
	"github.com/free5gc/pcf/internal/sbi/consumer"
	"github.com/free5gc/util/idgenerator"
)

type bdtCreateTestPCF struct {
	PCF
	ctx      *pcf_context.PCFContext
	consumer *consumer.Consumer
}

func (b *bdtCreateTestPCF) Context() *pcf_context.PCFContext { return b.ctx }
func (b *bdtCreateTestPCF) Consumer() *consumer.Consumer     { return b.consumer }
func (b *bdtCreateTestPCF) CancelContext() context.Context   { return context.Background() }

type bdtUdrStub struct {
	mu       sync.Mutex
	existing []models.Udr_DR_BdtData
	puts     []models.Udr_DR_BdtData
	putPaths []string
}

func (s *bdtUdrStub) snapshotExisting() []models.Udr_DR_BdtData {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]models.Udr_DR_BdtData(nil), s.existing...)
}

func (s *bdtUdrStub) recordPut(path string, data models.Udr_DR_BdtData) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.puts = append(s.puts, data)
	s.putPaths = append(s.putPaths, path)
}

func bdtCreateFixture(t *testing.T, stub *bdtUdrStub) (*Processor, *pcf_context.PCFContext) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	server := newBDTCreateTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/policy-data/bdt-data"):
			existing := stub.snapshotExisting()
			if existing == nil {
				existing = []models.Udr_DR_BdtData{}
			}
			if err := json.NewEncoder(w).Encode(existing); err != nil {
				t.Error(err)
			}
		case r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/policy-data/bdt-data/"):
			var body models.Udr_DR_BdtData
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Errorf("decode UDR BDT PUT body: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			stub.recordPut(r.URL.Path, body)
			w.WriteHeader(http.StatusCreated)
			if err := json.NewEncoder(w).Encode(body); err != nil {
				t.Error(err)
			}
		default:
			t.Errorf("unexpected UDR request: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	ctx := &pcf_context.PCFContext{
		DefaultUdrURI:        server.URL,
		BdtPolicyIDGenerator: idgenerator.NewGenerator(1, math.MaxInt64),
	}
	app := &bdtCreateTestPCF{ctx: ctx}
	var err error
	app.consumer, err = consumer.NewConsumer(app)
	if err != nil {
		t.Fatal(err)
	}
	return &Processor{PCF: app}, ctx
}

func newBDTCreateTestServer(t *testing.T, handler http.Handler) *httptest.Server {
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

// callCreateBDTPolicy invokes the handler and reports a panic instead of letting
// it crash the test binary, so a nil dereference surfaces as a readable failure.
func callCreateBDTPolicy(t *testing.T, p *Processor, request models.Pcf_BDTPolCtrl_BdtReqData) (
	code int, response *models.Pcf_BDTPolCtrl_BdtPolicy, panicked any,
) {
	t.Helper()
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequestWithContext(
		context.Background(), http.MethodPost, "/npcf-bdtpolicycontrol/v1/bdtpolicies", nil,
	)
	defer func() {
		panicked = recover()
	}()
	p.HandleCreateBDTPolicyContextRequest(c, request)
	response = &models.Pcf_BDTPolCtrl_BdtPolicy{}
	if w.Body.Len() > 0 {
		if err := json.Unmarshal(w.Body.Bytes(), response); err != nil {
			t.Fatalf("decode handler response: %v (body %q)", err, w.Body.String())
		}
	}
	return w.Code, response, nil
}

func bdtCreateRequest(start, stop time.Time) models.Pcf_BDTPolCtrl_BdtReqData {
	return models.Pcf_BDTPolCtrl_BdtReqData{
		AspId:      "audit-asp",
		DesTimeInt: &models.Nef_TimeWindow{StartTime: &start, StopTime: &stop},
		NumOfUes:   1,
		VolPerUe:   &models.Nef_UsageThreshold{TotalVolume: 100000},
	}
}

func assertDefaultTransferPolicy(t *testing.T, tp models.Pcf_BDTPolCtrl_TransferPolicy, wantStart, wantStop time.Time) {
	t.Helper()
	if tp.TransPolicyId != 1 || tp.RatingGroup != 1 {
		t.Errorf("unexpected default transfer policy: id=%d ratingGroup=%d", tp.TransPolicyId, tp.RatingGroup)
	}
	if tp.RecTimeInt == nil || tp.RecTimeInt.StartTime == nil || tp.RecTimeInt.StopTime == nil {
		t.Fatalf("default transfer policy has no requested time window: %+v", tp.RecTimeInt)
	}
	if !tp.RecTimeInt.StartTime.Equal(wantStart) || !tp.RecTimeInt.StopTime.Equal(wantStop) {
		t.Errorf("unexpected time window: %v - %v", tp.RecTimeInt.StartTime, tp.RecTimeInt.StopTime)
	}
}

// An existing UDR BDT record may not carry an optional transPolicy. Creating a
// BDT policy for that ASP must not dereference the nil pointer.
func TestCreateBDTPolicyExistingDataWithoutTransPolicy(t *testing.T) {
	stub := &bdtUdrStub{existing: []models.Udr_DR_BdtData{{
		AspId:    "audit-asp",
		BdtRefId: "audit-bdt-ref",
	}}}
	p, _ := bdtCreateFixture(t, stub)
	start := time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC)
	stop := start.Add(time.Hour)

	code, response, panicked := callCreateBDTPolicy(t, p, bdtCreateRequest(start, stop))
	if panicked != nil {
		t.Fatalf("HandleCreateBDTPolicyContextRequest panicked: %v", panicked)
	}
	if code != http.StatusCreated {
		t.Fatalf("expected 201 Created, got %d", code)
	}
	if response.BdtPolData == nil || len(response.BdtPolData.TransfPolicies) != 1 {
		t.Fatalf("unexpected BDT policy data: %+v", response.BdtPolData)
	}
	if response.BdtPolData.BdtRefId != "audit-bdt-ref" {
		t.Errorf("existing BDT reference id changed: %q", response.BdtPolData.BdtRefId)
	}
	if response.BdtPolData.SelTransPolicyId != 1 {
		t.Errorf("selected transfer policy id = %d, want 1", response.BdtPolData.SelTransPolicyId)
	}
	assertDefaultTransferPolicy(t, response.BdtPolData.TransfPolicies[0], start, stop)

	if len(stub.puts) != 1 {
		t.Fatalf("expected one UDR PUT, got %d", len(stub.puts))
	}
	put := stub.puts[0]
	if !strings.HasSuffix(stub.putPaths[0], "/policy-data/bdt-data/audit-bdt-ref") {
		t.Errorf("UDR PUT path = %q", stub.putPaths[0])
	}
	if put.AspId != "audit-asp" || put.BdtRefId != "audit-bdt-ref" {
		t.Errorf("unexpected UDR BDT data: aspId=%q bdtRefId=%q", put.AspId, put.BdtRefId)
	}
	if put.TransPolicy == nil {
		t.Fatal("UDR BDT data was stored without transPolicy")
	}
	assertDefaultTransferPolicy(t, *put.TransPolicy, start, stop)
}

// Existing records that already carry a transfer policy keep it; only the
// requested time window is updated.
func TestCreateBDTPolicyExistingDataKeepsTransferPolicy(t *testing.T) {
	oldStart := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	oldStop := oldStart.Add(time.Hour)
	stub := &bdtUdrStub{existing: []models.Udr_DR_BdtData{{
		AspId:    "audit-asp",
		BdtRefId: "audit-bdt-ref",
		TransPolicy: &models.Pcf_BDTPolCtrl_TransferPolicy{
			TransPolicyId: 7,
			RatingGroup:   3,
			RecTimeInt:    &models.Nef_TimeWindow{StartTime: &oldStart, StopTime: &oldStop},
		},
	}}}
	p, _ := bdtCreateFixture(t, stub)
	start := time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC)
	stop := start.Add(time.Hour)

	code, response, panicked := callCreateBDTPolicy(t, p, bdtCreateRequest(start, stop))
	if panicked != nil {
		t.Fatalf("HandleCreateBDTPolicyContextRequest panicked: %v", panicked)
	}
	if code != http.StatusCreated {
		t.Fatalf("expected 201 Created, got %d", code)
	}
	if response.BdtPolData == nil || len(response.BdtPolData.TransfPolicies) != 1 {
		t.Fatalf("unexpected BDT policy data: %+v", response.BdtPolData)
	}
	tp := response.BdtPolData.TransfPolicies[0]
	if tp.TransPolicyId != 7 || tp.RatingGroup != 3 {
		t.Errorf("existing transfer policy not preserved: id=%d ratingGroup=%d", tp.TransPolicyId, tp.RatingGroup)
	}
	if tp.RecTimeInt == nil || tp.RecTimeInt.StartTime == nil || tp.RecTimeInt.StopTime == nil ||
		!tp.RecTimeInt.StartTime.Equal(start) || !tp.RecTimeInt.StopTime.Equal(stop) {
		t.Errorf("existing transfer policy time window not updated: %+v", tp.RecTimeInt)
	}
	if len(stub.puts) != 1 || stub.puts[0].TransPolicy == nil {
		t.Fatalf("expected one UDR PUT with transPolicy, got %+v", stub.puts)
	}
	if stub.puts[0].TransPolicy.TransPolicyId != 7 {
		t.Errorf("UDR PUT transfer policy id = %d, want 7", stub.puts[0].TransPolicy.TransPolicyId)
	}
}

// A brand new BDT record still gets the generated reference id and the default
// transfer policy.
func TestCreateBDTPolicyNewRecordUsesDefaultTransferPolicy(t *testing.T) {
	stub := &bdtUdrStub{}
	p, _ := bdtCreateFixture(t, stub)
	start := time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC)
	stop := start.Add(time.Hour)

	code, response, panicked := callCreateBDTPolicy(t, p, bdtCreateRequest(start, stop))
	if panicked != nil {
		t.Fatalf("HandleCreateBDTPolicyContextRequest panicked: %v", panicked)
	}
	if code != http.StatusCreated {
		t.Fatalf("expected 201 Created, got %d", code)
	}
	if response.BdtPolData == nil || response.BdtPolData.BdtRefId == "" {
		t.Fatalf("expected a generated BDT reference id: %+v", response.BdtPolData)
	}
	if len(response.BdtPolData.TransfPolicies) != 1 {
		t.Fatalf("unexpected transfer policies: %+v", response.BdtPolData.TransfPolicies)
	}
	assertDefaultTransferPolicy(t, response.BdtPolData.TransfPolicies[0], start, stop)
	if len(stub.puts) != 1 || stub.puts[0].BdtRefId != response.BdtPolData.BdtRefId {
		t.Errorf("UDR PUT did not use the generated reference id: %+v", stub.puts)
	}
}
