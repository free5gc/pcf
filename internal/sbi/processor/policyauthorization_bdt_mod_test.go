package processor

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"

	"github.com/free5gc/openapi"
	"github.com/free5gc/openapi/models"
	pcf_context "github.com/free5gc/pcf/internal/context"
	"github.com/free5gc/pcf/internal/sbi/consumer"
	"github.com/free5gc/pcf/pkg/factory"
)

type bdtModTestPCF struct {
	PCF
	ctx      *pcf_context.PCFContext
	consumer *consumer.Consumer
}

func (a *bdtModTestPCF) Context() *pcf_context.PCFContext { return a.ctx }
func (a *bdtModTestPCF) Config() *factory.Config          { return factory.PcfConfig }
func (a *bdtModTestPCF) CancelContext() context.Context   { return context.Background() }
func (a *bdtModTestPCF) Consumer() *consumer.Consumer     { return a.consumer }

// A Modify carrying bdtRefId blocks on the UDR; Get on the same app session
// must still be serialized with it (run with -race).
func TestModAppSessionBdtRefIdIsSerializedWithGet(t *testing.T) {
	for name, withSmPolicy := range map[string]bool{"bdt-only session": false, "session with sm policy": true} {
		t.Run(name, func(t *testing.T) {
			gin.SetMode(gin.TestMode)
			oldConfig := factory.PcfConfig
			factory.PcfConfig = &factory.Config{Configuration: &factory.Configuration{}}
			t.Cleanup(func() { factory.PcfConfig = oldConfig })

			inUDR := make(chan struct{})
			release := make(chan struct{})
			var once sync.Once
			udr := newAllocationTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if !strings.Contains(r.URL.Path, "bdt-data") {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				once.Do(func() { close(inUDR) })
				<-release
				w.Header().Set("Content-Type", "application/json")
				body := `{"transPolicy":{"ratingGroup":1,"recTimeInt":` +
					`{"startTime":"2020-01-01T00:00:00Z","stopTime":"2099-01-01T00:00:00Z"}}}`
				if _, err := w.Write([]byte(body)); err != nil {
					t.Error(err)
				}
			}))

			feature, err := openapi.NewSupportedFeature("0")
			require.NoError(t, err)
			ctx := &pcf_context.PCFContext{
				DefaultUdrURI: udr.URL,
				PcfSuppFeats: map[models.Nrf_NFMgmt_ServiceName]openapi.SupportedFeature{
					models.Nrf_NFMgmt_ServiceName_NPCF_POLICYAUTHORIZATION: feature,
				},
			}
			app := &bdtModTestPCF{ctx: ctx}
			app.consumer, err = consumer.NewConsumer(app)
			require.NoError(t, err)
			p := &Processor{PCF: app}

			const id = "BdtRefId-old"
			session := &pcf_context.AppSessionData{
				AppSessionId: id,
				AppSessionContext: &models.Pcf_PolAuth_AppSessionContext{
					AscReqData:  &models.Pcf_PolAuth_AppSessionContextReqData{BdtRefId: "old"},
					AscRespData: &models.Pcf_PolAuth_AppSessionContextRespData{},
				},
			}
			if withSmPolicy {
				session.SmPolicyData = &pcf_context.UeSmPolicyData{}
			}
			ctx.AppSessionPool.Store(id, session)

			modDone := make(chan string, 1)
			go func() {
				w := httptest.NewRecorder()
				c, _ := gin.CreateTestContext(w)
				p.HandleModAppSessionContext(c, id, models.Pcf_PolAuth_AppSessionContextUpdateData{BdtRefId: "new"})
				modDone <- strconv.Itoa(w.Code) + " " + w.Body.String()
			}()
			select {
			case <-inUDR:
			case res := <-modDone:
				t.Fatalf("modify finished without reaching the UDR: %s", res)
			case <-time.After(10 * time.Second):
				t.Fatal("UDR was never called")
			}

			// While the UDR call is in flight, Get must not wait for it and must see the old value.
			for i := 0; i < 20; i++ {
				w := httptest.NewRecorder()
				c, _ := gin.CreateTestContext(w)
				p.HandleGetAppSessionContext(c, id)
				require.Equal(t, http.StatusOK, w.Code)
				require.Contains(t, w.Body.String(), `"bdtRefId":"old"`)
			}
			close(release)

			select {
			case res := <-modDone:
				require.True(t, strings.HasPrefix(res, "200 "), res)
			case <-time.After(5 * time.Second):
				t.Fatal("modify did not finish")
			}
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			p.HandleGetAppSessionContext(c, id)
			require.Contains(t, w.Body.String(), `"bdtRefId":"new"`)
		})
	}
}
