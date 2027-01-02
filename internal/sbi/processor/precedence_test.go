package processor

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/synctest"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"

	"github.com/free5gc/openapi"
	"github.com/free5gc/openapi/models"
	"github.com/free5gc/openapi/pcf/SMPolCtrl"
	pcf_context "github.com/free5gc/pcf/internal/context"
	"github.com/free5gc/pcf/internal/util"
)

func occupiedPrecedences() map[string]*models.Pcf_SMPolCtrl_PccRule {
	rules := make(map[string]*models.Pcf_SMPolCtrl_PccRule)
	for i := int32(23); i <= 255; i++ {
		id := fmt.Sprintf("existing-%d", i)
		rules[id] = &models.Pcf_SMPolCtrl_PccRule{
			PccRuleId: id, Precedence: i,
			FlowInfos: []models.Pcf_SMPolCtrl_FlowInformation{{FlowDescription: "other"}},
		}
	}
	return rules
}

func TestAvailablePrecedence(t *testing.T) {
	rules := map[string]*models.Pcf_SMPolCtrl_PccRule{
		"default": {Precedence: 255}, "outside": {Precedence: 300}, "reserved": {Precedence: 22}, "removed": nil,
	}
	check := func(want int32) {
		t.Helper()
		got, pd := getAvailablePrecedence(rules)
		require.Nil(t, pd)
		require.Equal(t, want, got)
	}
	check(23)
	rules["high"] = &models.Pcf_SMPolCtrl_PccRule{Precedence: 253}
	check(254)
	rules["last"] = &models.Pcf_SMPolCtrl_PccRule{Precedence: 254}
	check(23)
	rules = occupiedPrecedences()
	rules["duplicate"] = &models.Pcf_SMPolCtrl_PccRule{Precedence: 254}
	delete(rules, "existing-177")
	check(177)
	rules["replacement"] = &models.Pcf_SMPolCtrl_PccRule{Precedence: 177}
	_, pd := getAvailablePrecedence(rules)
	require.NotNil(t, pd)
	require.Equal(t, util.REQUESTED_SERVICE_NOT_AUTHORIZED, pd.Cause)
}

func precedenceSession(t *testing.T) (*Processor, *pcf_context.AppSessionData) {
	t.Helper()
	ue, err := pcf_context.NewUeContext(aniTestSupi)
	require.NoError(t, err)
	features, err := openapi.NewSupportedFeature("01")
	require.NoError(t, err)
	ctx := &pcf_context.PCFContext{
		PcfSuppFeats: map[models.Nrf_NFMgmt_ServiceName]openapi.SupportedFeature{
			models.Nrf_NFMgmt_ServiceName_NPCF_POLICYAUTHORIZATION: features,
		},
	}
	ctx.UePool.Store(ue.Supi, ue)
	ul, dl := 100.0, 100.0
	policy := &pcf_context.UeSmPolicyData{
		PcfUe: ue, AppSessions: map[string]bool{}, PccRuleIdGenerator: 1, PackFiltIdGenerator: 1,
		PackFiltMapToPccRuleId: map[string]string{}, RemainGbrUL: &ul, RemainGbrDL: &dl,
		PolicyContext:  &models.Pcf_SMPolCtrl_SmPolicyContextData{PduSessionId: 1, Ipv4Address: "10.60.0.1", Dnn: "internet"},
		PolicyDecision: &models.Pcf_SMPolCtrl_SmPolicyDecision{SuppFeat: "01", PccRules: occupiedPrecedences()},
	}
	ue.StoreSmPolicy(aniTestSmPolicyID, policy)
	session := &pcf_context.AppSessionData{
		AppSessionId: "existing", SmPolicyData: policy,
		AppSessionContext: &models.Pcf_PolAuth_AppSessionContext{
			AscReqData: &models.Pcf_PolAuth_AppSessionContextReqData{
				UeIpv4: policy.PolicyContext.Ipv4Address, Dnn: "internet", SuppFeat: "01", AfAppId: "route",
			},
			AscRespData: &models.Pcf_PolAuth_AppSessionContextRespData{SuppFeat: "01"},
		},
	}
	ctx.AppSessionPool.Store(session.AppSessionId, session)
	return &Processor{PCF: &modAppSessionTestPCF{ctx: ctx}}, session
}

func TestPrecedenceFlowAllocation(t *testing.T) {
	_, session := precedenceSession(t)
	policy := session.SmPolicyData
	rules := policy.PolicyDecision.PccRules
	flow := models.Pcf_PolAuth_MediaSubComponent{FDescs: []string{"permit out 17 from 10.100.200.50 5201 to 10.60.0.1"}}
	create := func() (*models.Pcf_SMPolCtrl_PccRule, *models.ProblemDetails) {
		return handleMediaSubComponent(policy, &models.Pcf_PolAuth_MediaComponent{}, &flow, 9, nil)
	}
	rule, pd := create()
	require.Nil(t, rule)
	require.NotNil(t, pd)
	require.Empty(t, policy.PackFiltMapToPccRuleId)
	require.Equal(t, int32(1), policy.PccRuleIdGenerator)
	delete(rules, "existing-123")
	rule, pd = create()
	require.Nil(t, pd)
	require.Equal(t, int32(123), rule.Precedence)
	require.Len(t, rule.FlowInfos, 1)
	require.Equal(t, rule.PccRuleId, policy.PackFiltMapToPccRuleId[rule.FlowInfos[0].PackFiltId])
	same, pd := create()
	require.Nil(t, pd)
	require.Same(t, rule, same)
	require.Equal(t, int32(2), policy.PccRuleIdGenerator)
	require.Equal(t, int32(2), policy.PackFiltIdGenerator)
}

func TestPrecedencePostMedia(t *testing.T) {
	p, session := precedenceSession(t)
	policy := session.SmPolicyData
	req := session.AppSessionContext.AscReqData
	req.MedComponents = map[string]models.Pcf_PolAuth_MediaComponent{
		"1": {MedCompN: 1, AfAppId: "a"},
		"2": {MedCompN: 2, AfAppId: "b"},
	}
	rules := policy.PolicyDecision.PccRules
	delete(rules, "existing-254")
	before := clonePolicyDecision(policy.PolicyDecision)
	_, _, pd := p.postAppSessCtxProcedure(session.AppSessionContext)
	require.NotNil(t, pd)
	require.Equal(t, util.REQUESTED_SERVICE_NOT_AUTHORIZED, pd.Cause)
	require.Equal(t, before, policy.PolicyDecision)
	require.Empty(t, policy.AppSessions)
	require.Equal(t, 100.0, *policy.RemainGbrUL)
	require.Equal(t, int32(1), policy.PccRuleIdGenerator)

	delete(rules, "existing-74")
	resp, _, pd := p.postAppSessCtxProcedure(session.AppSessionContext)
	require.Nil(t, pd)
	require.NotNil(t, resp)
	a, b := util.GetPccRuleByAfAppId(rules, "a"), util.GetPccRuleByAfAppId(rules, "b")
	require.NotNil(t, a)
	require.NotNil(t, b)
	require.ElementsMatch(t, []int32{74, 254}, []int32{a.Precedence, b.Precedence})
	a.RefTcData = []string{"absent"}
	// A full policy can still serve both app IDs without creating another rule.
	_, _, pd = p.postAppSessCtxProcedure(session.AppSessionContext)
	require.Nil(t, pd)
	require.Equal(t, int32(3), policy.PccRuleIdGenerator)
	require.Nil(t, policy.PolicyDecision.TraffContDecs)
	req.MedComponents["2"] = models.Pcf_PolAuth_MediaComponent{MedCompN: 1, AfAppId: "b"}
	_, _, pd = p.postAppSessCtxProcedure(session.AppSessionContext)
	require.NotNil(t, pd)
	require.Equal(t, util.ERROR_REQUEST_PARAMETERS, pd.Cause)
}

func TestPrecedencePostFlowBatch(t *testing.T) {
	p, session := precedenceSession(t)
	policy := session.SmPolicyData
	rules := policy.PolicyDecision.PccRules
	delete(rules, "existing-253")
	session.AppSessionContext.AscReqData.MedComponents = map[string]models.Pcf_PolAuth_MediaComponent{
		"1": {
			MedCompN: 1, MedType: models.Pcf_PolAuth_MediaType_AUDIO, MarBwDl: "10 Kbps", MirBwDl: "10 Kbps",
			MedSubComps: map[string]models.Pcf_PolAuth_MediaSubComponent{
				"1": {FNum: 1, FDescs: []string{"permit out 17 from 10.100.200.50 5201 to 10.60.0.1"}},
				"2": {FNum: 2, FDescs: []string{"permit out 17 from 10.100.200.50 5202 to 10.60.0.1"}},
			},
		},
	}
	before := clonePolicyDecision(policy.PolicyDecision)
	_, _, pd := p.postAppSessCtxProcedure(session.AppSessionContext)
	require.NotNil(t, pd)
	require.Equal(t, util.REQUESTED_SERVICE_NOT_AUTHORIZED, pd.Cause)
	require.Equal(t, before, policy.PolicyDecision)
	require.Empty(t, policy.PackFiltMapToPccRuleId)
	require.Equal(t, 100.0, *policy.RemainGbrDL)
	require.Equal(t, int32(1), policy.PackFiltIdGenerator)
	delete(rules, "existing-254")
	// Two different flows cannot share one ownership key.
	subs := session.AppSessionContext.AscReqData.MedComponents["1"].MedSubComps
	second := subs["2"]
	conflict := second
	conflict.FNum = 1
	subs["2"] = conflict
	before = clonePolicyDecision(policy.PolicyDecision)
	_, _, pd = p.postAppSessCtxProcedure(session.AppSessionContext)
	require.NotNil(t, pd)
	require.Equal(t, util.ERROR_REQUEST_PARAMETERS, pd.Cause)
	require.Equal(t, before, policy.PolicyDecision)
	require.Empty(t, policy.AppSessions)
	require.Empty(t, policy.PackFiltMapToPccRuleId)
	require.Equal(t, int32(1), policy.PackFiltIdGenerator)
	require.Equal(t, int32(1), policy.PccRuleIdGenerator)
	require.Equal(t, 100.0, *policy.RemainGbrDL)
	subs["2"] = second
	_, _, pd = p.postAppSessCtxProcedure(session.AppSessionContext)
	require.Nil(t, pd)
	require.Equal(t, 80.0, *policy.RemainGbrDL)
	require.Len(t, policy.PackFiltMapToPccRuleId, 2)
	require.Len(t, policy.PolicyDecision.QosDecs, 2)
	require.Len(t, policy.PolicyDecision.TraffContDecs, 2)
	require.Len(t, policy.AppSessions, 1)
	for appID := range policy.AppSessions {
		stored, ok := p.Context().AppSessionPool.Load(appID)
		require.True(t, ok)
		owner := stored.(*pcf_context.AppSessionData)
		require.Len(t, owner.RelatedPccRuleIds, 2)
		for _, key := range []string{"1-1", "1-2"} {
			id := owner.RelatedPccRuleIds[key]
			require.Equal(t, key, owner.PccRuleIdMapToCompId[id])
			require.Contains(t, policy.PackFiltMapToPccRuleId, rules[id].FlowInfos[0].PackFiltId)
		}
	}
	var values []int32
	for filter, id := range policy.PackFiltMapToPccRuleId {
		rule := rules[id]
		require.NotNil(t, rule)
		require.Len(t, rule.FlowInfos, 1)
		require.Equal(t, filter, rule.FlowInfos[0].PackFiltId)
		values = append(values, rule.Precedence)
	}
	require.ElementsMatch(t, []int32{253, 254}, values)

	// Reuse both flows at capacity with a dangling traffic-control reference.
	rule := rules[util.GetPccRuleId(1)]
	require.NotNil(t, rule)
	require.Len(t, rule.RefTcData, 1)
	missing := rule.RefTcData[0]
	delete(policy.PolicyDecision.TraffContDecs, missing)
	const endpoint = "http://precedence.invalid/sm-policy"
	transport := &precedenceTransport{}
	cfg := SMPolCtrl.NewConfiguration()
	cfg.SetHTTPClient(&http.Client{Transport: transport})
	sender := &Processor{PCF: p.PCF, smPolicyUpdateClient: SMPolCtrl.NewAPIClient(cfg)}
	policy.PolicyContext.NotificationUri = endpoint

	// Join the asynchronous sender before inspecting the transport, even on rejection.
	synctest.Test(t, func(t *testing.T) {
		_, _, pd = sender.postAppSessCtxProcedure(session.AppSessionContext)
	})
	require.Nil(t, pd)
	require.NotContains(t, policy.PolicyDecision.TraffContDecs, missing)
	require.Equal(t, http.MethodPost, transport.method)
	require.Equal(t, endpoint+"/update", transport.url)
	require.NoError(t, transport.err)
	decision := transport.notification.SmPolicyDecision
	require.NotNil(t, decision)
	reported := decision.PccRules[rule.PccRuleId]
	require.NotNil(t, reported)
	require.Equal(t, []string{missing}, reported.RefTcData)
	require.Len(t, decision.TraffContDecs, 1)
	require.NotContains(t, decision.TraffContDecs, missing)
}

type precedenceTransport struct {
	method, url  string
	notification models.Pcf_SMPolCtrl_SmPolicyNotification
	err          error
}

func (tr *precedenceTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	tr.method, tr.url = r.Method, r.URL.String()
	tr.err = errors.Join(json.NewDecoder(r.Body).Decode(&tr.notification), r.Body.Close())
	return &http.Response{StatusCode: http.StatusNoContent, Body: http.NoBody, Header: make(http.Header), Request: r}, nil
}

func TestPrecedencePostRouting(t *testing.T) {
	p, session := precedenceSession(t)
	req := session.AppSessionContext.AscReqData
	req.AfRoutReq = &models.Pcf_PolAuth_AfRoutingRequirement{}
	policy := session.SmPolicyData
	_, _, pd := p.postAppSessCtxProcedure(session.AppSessionContext)
	require.NotNil(t, pd)
	require.Equal(t, util.REQUESTED_SERVICE_NOT_AUTHORIZED, pd.Cause)
	require.Empty(t, policy.PolicyDecision.TraffContDecs)
	require.Empty(t, policy.AppSessions)
	req.AfAppId = "existing-254"
	existing := policy.PolicyDecision.PccRules[req.AfAppId]
	existing.AppId, existing.FlowInfos = req.AfAppId, nil
	_, _, pd = p.postAppSessCtxProcedure(session.AppSessionContext)
	require.Nil(t, pd)
	require.Len(t, policy.PolicyDecision.TraffContDecs, 1)
	require.Equal(t, int32(1), policy.PccRuleIdGenerator)
	tcID := existing.RefTcData[0]
	req.AfRoutReq.RouteToLocs = []models.RouteToLocation{{Dnai: "changed"}}
	_, _, pd = p.postAppSessCtxProcedure(session.AppSessionContext)
	require.Nil(t, pd)
	require.Same(t, existing, policy.PolicyDecision.PccRules["existing-254"])
	require.Equal(t, "existing-254", existing.PccRuleId)
	require.Equal(t, int32(254), existing.Precedence)
	require.Equal(t, []string{tcID}, existing.RefTcData)
	tc := policy.PolicyDecision.TraffContDecs[tcID]
	require.Equal(t, tcID, tc.TcId)
	require.Equal(t, req.AfRoutReq.RouteToLocs, tc.RouteToLocs)
	require.Equal(t, int32(1), policy.PccRuleIdGenerator)
}

func TestPrecedencePatchMediaAndRoute(t *testing.T) {
	p, session := precedenceSession(t)
	policy := session.SmPolicyData
	var update models.Pcf_PolAuth_AppSessionContextUpdateData
	require.NoError(t, json.Unmarshal([]byte(`{"afRoutReq":{"spVal":{}},"medComponents":{"1":{
"medCompN":1,"medSubComps":{"1":{"fNum":1,"fDescs":["permit out 17 from 10.100.200.50 5201 to 10.60.0.1"]}}
}}}`), &update))
	router := gin.New()
	router.PATCH("/", func(c *gin.Context) { p.HandleModAppSessionContext(c, session.AppSessionId, update) })
	patch := func(status int) {
		t.Helper()
		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodPatch, "/", nil))
		require.Equal(t, status, w.Code, w.Body.String())
		if status == http.StatusForbidden {
			var pd models.ProblemDetails
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &pd))
			require.Equal(t, util.REQUESTED_SERVICE_NOT_AUTHORIZED, pd.Cause)
			require.Equal(t, int32(status), pd.Status)
		}
	}
	rules := policy.PolicyDecision.PccRules
	media, routeReq := update.MedComponents, update.AfRoutReq
	for _, kind := range []string{"route", "flow", "combined"} {
		switch kind {
		case "route":
			update.MedComponents = nil
		case "flow":
			update.MedComponents = media
			update.AfRoutReq = nil
		case "combined":
			update.AfRoutReq = routeReq
			delete(rules, "existing-77")
		}
		before := clonePolicyDecision(policy.PolicyDecision)
		patch(http.StatusForbidden)
		require.Equal(t, before, policy.PolicyDecision)
		require.Nil(t, session.AppSessionContext.AscReqData.AfRoutReq)
		require.Empty(t, session.RelatedPccRuleIds)
		require.Empty(t, policy.PackFiltMapToPccRuleId)
		require.Equal(t, int32(1), policy.PccRuleIdGenerator)
		require.Equal(t, int32(1), policy.PackFiltIdGenerator)
	}
	update.AfRoutReq = nil
	media["1"].MedType = models.Pcf_PolAuth_MediaType_AUDIO
	media["1"].MarBwDl = "10 Kbps"
	media["1"].MirBwDl = "10 Kbps"
	patch(http.StatusOK)
	flow := rules[session.RelatedPccRuleIds["1-1"]]
	require.NotNil(t, flow)
	require.Equal(t, int32(77), flow.Precedence)
	require.Equal(t, 90.0, *policy.RemainGbrDL)
	before := clonePolicyDecision(policy.PolicyDecision)
	update.AfRoutReq = routeReq
	media["1"].MarBwDl = "20 Kbps"
	media["1"].MirBwDl = "20 Kbps"
	patch(http.StatusForbidden)
	require.Equal(t, before, policy.PolicyDecision)
	require.Equal(t, "10 Kbps", session.AppSessionContext.AscReqData.MedComponents["1"].MirBwDl)
	require.Nil(t, session.AppSessionContext.AscReqData.AfRoutReq)
	require.Equal(t, map[string]string{"1-1": flow.PccRuleId}, session.RelatedPccRuleIds)
	require.Equal(t, map[string]string{flow.PccRuleId: "1-1"}, session.PccRuleIdMapToCompId)
	require.Equal(t, map[string]string{flow.FlowInfos[0].PackFiltId: flow.PccRuleId}, policy.PackFiltMapToPccRuleId)
	require.Equal(t, 90.0, *policy.RemainGbrDL)
	update.AfRoutReq = nil
	patch(http.StatusOK)
	replacement := rules[session.RelatedPccRuleIds["1-1"]]
	require.NotNil(t, replacement)
	require.Equal(t, flow.Precedence, replacement.Precedence)
	require.NotContains(t, rules, flow.PccRuleId)

	delete(rules, "existing-78")
	update.AfRoutReq = routeReq
	patch(http.StatusOK)
	flow = rules[session.RelatedPccRuleIds["1-1"]]
	route := rules[session.RelatedPccRuleIds["appID-route"]]
	require.NotNil(t, flow)
	require.NotNil(t, route)
	require.Equal(t, int32(77), flow.Precedence)
	require.Equal(t, int32(78), route.Precedence)
	require.Len(t, route.RefTcData, 1)
	require.Contains(t, policy.PolicyDecision.TraffContDecs, route.RefTcData[0])
	route.RefQosData = []string{"absent"}
	media["1"] = nil
	routeReq.RouteToLocs = []models.RouteToLocation{{Dnai: "updated"}}
	patch(http.StatusOK)
	require.NotContains(t, rules, flow.PccRuleId)
	require.NotContains(t, policy.PolicyDecision.QosDecs, "absent")
	require.Equal(t, routeReq.RouteToLocs, policy.PolicyDecision.TraffContDecs[route.RefTcData[0]].RouteToLocs)
	require.NoError(t, policy.RemovePccRule(route.PccRuleId, nil))
	require.NotContains(t, rules, route.PccRuleId)
	require.Equal(t, 100.0, *policy.RemainGbrDL)
}
