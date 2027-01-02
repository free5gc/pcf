package processor

import (
	"net/http"
	"net/http/httptest"
	"path"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"

	"github.com/free5gc/openapi/models"
	pcf_context "github.com/free5gc/pcf/internal/context"
)

func TestDeleteAppSessionSharedRule(t *testing.T) {
	for _, reverse := range []bool{false, true} {
		name := "first created first"
		if reverse {
			name = "last created first"
		}
		t.Run(name, func(t *testing.T) {
			ctx := pcf_context.GetSelf()
			p := &Processor{PCF: &modAppSessionTestPCF{ctx: ctx}}
			ue, err := pcf_context.NewUeContext("imsi-208930000001638")
			require.NoError(t, err)
			ctx.UePool.Store(ue.Supi, ue)
			t.Cleanup(func() { ctx.UePool.Delete(ue.Supi) })
			policy := &pcf_context.UeSmPolicyData{
				PcfUe: ue, AppSessions: make(map[string]bool), PccRuleIdGenerator: 1,
				PolicyContext:  &models.Pcf_SMPolCtrl_SmPolicyContextData{PduSessionId: 1, Ipv4Address: "10.60.0.1"},
				PolicyDecision: &models.Pcf_SMPolCtrl_SmPolicyDecision{SuppFeat: "00"},
			}
			ue.StoreSmPolicy(ue.Supi+"-1", policy)
			router := gin.New()
			router.POST("/app-sessions", func(c *gin.Context) {
				p.HandlePostAppSessionsContext(c, models.Pcf_PolAuth_AppSessionContext{
					AscReqData: &models.Pcf_PolAuth_AppSessionContextReqData{
						Supi: ue.Supi, UeIpv4: policy.PolicyContext.Ipv4Address, SuppFeat: "00",
						NotifUri: "http://af.example/notify",
						MedComponents: map[string]models.Pcf_PolAuth_MediaComponent{
							"1": {MedCompN: 1, AfAppId: "v513-shared-app", FStatus: "ENABLED"},
						},
					},
				})
			})
			router.POST("/app-sessions/:appSessionId/delete", func(c *gin.Context) {
				p.HandleDeleteAppSessionContext(c, c.Param("appSessionId"), nil)
			})
			create := func() *pcf_context.AppSessionData {
				t.Helper()
				w := httptest.NewRecorder()
				req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/app-sessions", nil)
				router.ServeHTTP(w, req)
				require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
				id := path.Base(w.Header().Get("Location"))
				t.Cleanup(func() { ctx.AppSessionPool.Delete(id) })
				value, ok := ctx.AppSessionPool.Load(id)
				require.True(t, ok)
				return value.(*pcf_context.AppSessionData)
			}
			remove := func(id string) {
				t.Helper()
				w := httptest.NewRecorder()
				req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/app-sessions/"+id+"/delete", nil)
				router.ServeHTTP(w, req)
				require.Equal(t, http.StatusNoContent, w.Code)
				require.Empty(t, w.Body.String())
				require.NotContains(t, policy.AppSessions, id)
				_, ok := ctx.AppSessionPool.Load(id)
				require.False(t, ok)
			}
			a, b := create(), create()
			if reverse {
				a, b = b, a
			}
			require.NotEqual(t, a.AppSessionId, b.AppSessionId)
			id := a.RelatedPccRuleIds["1"]
			require.NotEmpty(t, id)
			require.Equal(t, id, b.RelatedPccRuleIds["1"])
			decision := policy.PolicyDecision
			rule := decision.PccRules[id]
			require.NotNil(t, rule)
			qosID := rule.RefQosData[0]
			remove(a.AppSessionId)
			require.Same(t, rule, decision.PccRules[id])
			require.NotNil(t, decision.QosDecs[qosID])
			require.True(t, policy.AppSessions[b.AppSessionId])
			require.Equal(t, id, b.RelatedPccRuleIds["1"])
			require.Equal(t, "1", b.PccRuleIdMapToCompId[id])
			remove(b.AppSessionId)
			require.NotContains(t, decision.PccRules, id)
			require.NotContains(t, decision.QosDecs, qosID)
		})
	}
}

func TestDeleteAppSessionSharedRuleNotification(t *testing.T) {
	p, a := newAniTestSession(t, noNetLocSuppFeat, noNetLocSuppFeat)
	shared := a.RelatedPccRuleIds["1"]
	b := addAniTestSession(t, a, aniTestSupi+"-2", shared)
	a.RelatedPccRuleIds["2"] = "private"
	a.PccRuleIdMapToCompId = reverseStringMap(a.RelatedPccRuleIds)
	b.PccRuleIdMapToCompId = reverseStringMap(b.RelatedPccRuleIds)
	policy := a.SmPolicyData
	policy.PolicyDecision.PccRules = map[string]*models.Pcf_SMPolCtrl_PccRule{
		shared:    {PccRuleId: shared, AppId: "shared", RefQosData: []string{"audio"}},
		"private": {PccRuleId: "private", AppId: "private", RefQosData: []string{"data"}},
	}
	policy.PolicyDecision.QosDecs = map[string]*models.Pcf_SMPolCtrl_QosData{
		"audio": {QosId: "audio", Var5qi: 1, GbrUl: "80 Kbps", GbrDl: "80 Kbps"},
		"data":  {QosId: "data", Var5qi: 9},
	}
	ul, dl := 20.0, 20.0
	policy.RemainGbrUL, policy.RemainGbrDL = &ul, &dl

	policy.ReportsMu.Lock()
	defer policy.ReportsMu.Unlock()
	first := p.releaseAppSessionRules(a)
	require.Equal(t, map[string]*models.Pcf_SMPolCtrl_PccRule{"private": nil}, first.PccRules)
	require.NotContains(t, policy.PolicyDecision.PccRules, "private")
	require.NotContains(t, policy.PolicyDecision.QosDecs, "data")
	require.Equal(t, 20.0, ul)
	require.Equal(t, 20.0, dl)

	delete(policy.AppSessions, a.AppSessionId)
	last := p.releaseAppSessionRules(b)
	require.Equal(t, map[string]*models.Pcf_SMPolCtrl_PccRule{shared: nil}, last.PccRules)
	require.Equal(t, 100.0, ul)
	require.Equal(t, 100.0, dl)
}
