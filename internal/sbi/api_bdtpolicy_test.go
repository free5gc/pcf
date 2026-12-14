package sbi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/free5gc/openapi/models"
	pcf_context "github.com/free5gc/pcf/internal/context"
	"github.com/free5gc/pcf/internal/sbi/consumer"
	"github.com/free5gc/pcf/internal/sbi/processor"
	"github.com/free5gc/pcf/pkg/factory"
	"github.com/free5gc/util/idgenerator"
)

type bdtTestApp struct {
	pcf
	ctx    *pcf_context.PCFContext
	client *consumer.Consumer
}

func (a *bdtTestApp) Context() *pcf_context.PCFContext { return a.ctx }
func (a *bdtTestApp) Consumer() *consumer.Consumer     { return a.client }
func (a *bdtTestApp) Processor() *processor.Processor  { return &processor.Processor{PCF: a} }
func (a *bdtTestApp) CancelContext() context.Context   { return context.Background() }

const (
	bdtPath = factory.PcfBdtPolicyCtlResUriPrefix + "/bdtpolicies"
	bdtID   = "BdtPolicyId-1"
)

func bdtRequest(t *testing.T, router http.Handler, method, body string) *httptest.ResponseRecorder {
	path := bdtPath
	if method != http.MethodPost {
		path += "/" + bdtID
	}
	req := httptest.NewRequestWithContext(t.Context(), method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

func bdtFixture(t *testing.T, put func(http.ResponseWriter, models.Udr_DR_BdtData)) (*Server, *pcf_context.PCFContext) {
	t.Helper()
	udr := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/policy-data/bdt-data") {
			assert.NoError(t, json.NewEncoder(w).Encode([]models.Udr_DR_BdtData{}))
			return
		}
		var data models.Udr_DR_BdtData
		if !assert.Equal(t, http.MethodPut, r.Method) ||
			!assert.NoError(t, json.NewDecoder(r.Body).Decode(&data)) ||
			!assert.NotNil(t, data.TransPolicy) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		assert.NotEmpty(t, data.BdtRefId)
		assert.True(t, strings.HasSuffix(r.URL.Path, "/policy-data/bdt-data/"+data.BdtRefId))
		put(w, data)
	}))
	udr.Config.Protocols = new(http.Protocols)
	udr.Config.Protocols.SetHTTP1(true)
	udr.Config.Protocols.SetUnencryptedHTTP2(true)
	udr.Start()
	t.Cleanup(udr.Close)

	app := &bdtTestApp{ctx: &pcf_context.PCFContext{
		DefaultUdrURI:        udr.URL,
		BdtPolicyIDGenerator: idgenerator.NewGenerator(1, 1),
	}}
	var err error
	app.client, err = consumer.NewConsumer(app)
	require.NoError(t, err)
	server := &Server{pcf: app, router: gin.New()}
	applyRoutes(server.router.Group(factory.PcfBdtPolicyCtlResUriPrefix), server.getBdtPolicyRoutes())
	return server, app.ctx
}

func TestBDTPublishAfterPut(t *testing.T) {
	for _, create := range []bool{true, false} {
		method, body, want := http.MethodPatch, `{"selTransPolicyId":2}`, http.StatusOK
		if create {
			method, want = http.MethodPost, http.StatusCreated
			body = `{"aspId":"app","desTimeInt":{},"numOfUes":1,"volPerUe":{}}`
		}
		t.Run(method, func(t *testing.T) {
			var router http.Handler
			var calls atomic.Int32
			server, ctx := bdtFixture(t, func(w http.ResponseWriter, data models.Udr_DR_BdtData) {
				// GET must never expose speculative state, even while PUT is pending.
				rec := bdtRequest(t, router, http.MethodGet, "")
				if create {
					assert.Equal(t, http.StatusNotFound, rec.Code)
					assert.EqualValues(t, 1, data.TransPolicy.TransPolicyId)
				} else {
					assert.Equal(t, http.StatusOK, rec.Code)
					assert.Contains(t, rec.Body.String(), `"selTransPolicyId":1`)
					assert.EqualValues(t, 2, data.TransPolicy.TransPolicyId)
				}
				// The generated client wraps 403 in DR.CreateIndividualBdtDataError.
				// Both a rejected PUT and a malformed 201 therefore reach the consumer's
				// error path, not a standalone *models.ProblemDetails return.
				switch calls.Add(1) {
				case 1:
					w.WriteHeader(http.StatusForbidden)
					assert.NoError(t, json.NewEncoder(w).Encode(models.ProblemDetails{Status: 403, Cause: "MODIFICATION_NOT_ALLOWED"}))
				case 2:
					w.WriteHeader(http.StatusCreated)
					_, err := w.Write([]byte("invalid-json"))
					assert.NoError(t, err)
				default:
					w.WriteHeader(http.StatusCreated)
					assert.NoError(t, json.NewEncoder(w).Encode(data))
				}
			})
			router = server.router
			original := bdtTestPolicy()
			if !create {
				ctx.BdtPolicyPool.Store(bdtID, original)
			}
			// A single available ID also verifies that a failed POST frees its reservation.
			for i := 1; i <= 2; i++ {
				rec := bdtRequest(t, router, method, body)
				require.GreaterOrEqual(t, rec.Code, 400)
				require.Empty(t, rec.Header().Get("Location"))
				require.EqualValues(t, i, calls.Load())
				v, ok := ctx.BdtPolicyPool.Load(bdtID)
				require.Equal(t, !create, ok)
				if !create {
					require.Same(t, original, v)
					require.EqualValues(t, 1, original.BdtPolData.SelTransPolicyId)
				}
			}
			rec := bdtRequest(t, router, method, body)
			require.Equal(t, want, rec.Code, rec.Body.String())
			require.EqualValues(t, 3, calls.Load())
			if create {
				require.Contains(t, rec.Header().Get("Location"), "/bdtpolicies/"+bdtID)
			} else {
				require.Contains(t, rec.Body.String(), `"selTransPolicyId":2`)
				require.EqualValues(t, 1, original.BdtPolData.SelTransPolicyId)
			}
			got := bdtRequest(t, router, http.MethodGet, "")
			require.Equal(t, http.StatusOK, got.Code)
			require.JSONEq(t, rec.Body.String(), got.Body.String())
		})
	}
}

func bdtTestPolicy() *models.Pcf_BDTPolCtrl_BdtPolicy {
	return &models.Pcf_BDTPolCtrl_BdtPolicy{
		BdtReqData: &models.Pcf_BDTPolCtrl_BdtReqData{AspId: "app"},
		BdtPolData: &models.Pcf_BDTPolCtrl_BdtPolicyData{
			BdtRefId: "ref", SelTransPolicyId: 1,
			TransfPolicies: []models.Pcf_BDTPolCtrl_TransferPolicy{{TransPolicyId: 1}, {TransPolicyId: 2}},
		},
	}
}

func TestBDTConcurrentPatch(t *testing.T) {
	var last atomic.Int32
	server, ctx := bdtFixture(t, func(w http.ResponseWriter, data models.Udr_DR_BdtData) {
		last.Store(data.TransPolicy.TransPolicyId)
		w.WriteHeader(http.StatusCreated)
		assert.NoError(t, json.NewEncoder(w).Encode(data))
	})
	ctx.BdtPolicyPool.Store(bdtID, bdtTestPolicy())
	var wg sync.WaitGroup
	for i := range 12 {
		wg.Go(func() {
			body := []string{`{"selTransPolicyId":1}`, `{"selTransPolicyId":2}`}[i%2]
			rec := bdtRequest(t, server.router, http.MethodPatch, body)
			assert.Equal(t, http.StatusOK, rec.Code)
			assert.Equal(t, http.StatusOK, bdtRequest(t, server.router, http.MethodGet, "").Code)
		})
	}
	wg.Wait()
	v, ok := ctx.BdtPolicyPool.Load(bdtID)
	require.True(t, ok)
	require.Equal(t, last.Load(), v.(*models.Pcf_BDTPolCtrl_BdtPolicy).BdtPolData.SelTransPolicyId)
}
