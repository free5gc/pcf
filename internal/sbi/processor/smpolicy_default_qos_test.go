package processor

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/h2non/gock"
	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo/integration/mtest"

	"github.com/free5gc/openapi"
	"github.com/free5gc/openapi/models"
	pcf_context "github.com/free5gc/pcf/internal/context"
	"github.com/free5gc/pcf/internal/util"
)

func TestCreateSmPolicyDefaultPccQoS(t *testing.T) {
	mt := mtest.New(t, mtest.NewOptions().ClientType(mtest.Mock))
	for _, method := range []string{"Offline", "Online", "Absent"} {
		mt.Run(method, func(mt *mtest.T) {
			oldMode := gin.Mode()
			mt.Cleanup(func() { gin.SetMode(oldMode) })
			p, ue, request := allocationTestProcessor(mt.T, mt, 2, 0)
			if method == "Online" {
				request.SubsDefQos = nil
				qos := bson.D{{Key: "qosRef", Value: float64(1)}, {Key: "5qi", Value: float64(8)}}
				flow := bson.D{
					{Key: "filter", Value: "10.70.0.0/16"},
					{Key: "precedence", Value: float64(128)},
					{Key: "qosRef", Value: float64(1)},
					{Key: "chargingRequired", Value: false},
				}
				mt.AddMockResponses(mockFind(qosFlowDataColl, qos), mockFind(flowRuleDataColl, flow))
			} else {
				mt.AddMockResponses(mockFind(qosFlowDataColl), mockFind(flowRuleDataColl))
			}
			if method == "Absent" {
				mt.AddMockResponses(mockFind(chargingDataColl))
			} else {
				seed := chargingSeed()
				for i := range seed {
					if seed[i].Key == "chargingMethod" {
						seed[i].Value = method
					}
				}
				mt.AddMockResponses(mockFind(chargingDataColl, seed))
				mockChargingInsert(mt)
			}

			response := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(response)
			p.HandleCreateSmPolicyRequest(c, request)
			if response.Code != http.StatusCreated {
				mt.Fatalf("HTTP %d: %s", response.Code, response.Body.String())
			}
			var d models.Pcf_SMPolCtrl_SmPolicyDecision
			if err := json.Unmarshal(response.Body.Bytes(), &d); err != nil {
				mt.Fatal(err)
			}
			if method == "Absent" {
				if len(d.PccRules)+len(d.QosDecs)+len(d.ChgDecs) != 0 {
					mt.Fatalf("unexpected default policy: %s", response.Body.String())
				}
				return
			}

			rule := d.PccRules["PccRuleId-1"]
			if rule == nil || rule.PccRuleId != "PccRuleId-1" || rule.Precedence != 255 || len(rule.FlowInfos) != 1 ||
				rule.FlowInfos[0].FlowDescription != "permit out ip from any to assigned" ||
				rule.FlowInfos[0].FlowDirection != models.Pcf_SMPolCtrl_FlowDirectionRm_BIDIRECTIONAL ||
				!rule.FlowInfos[0].PacketFilterUsage || rule.FlowInfos[0].PackFiltId != "PackFiltId-0" ||
				len(rule.RefQosData) != 1 || len(rule.RefChgData) != 1 || rule.RefChgData[0] == "" {
				mt.Fatalf("invalid default rule: %+v", rule)
			}
			id := rule.RefQosData[0]
			if q := d.QosDecs[id]; id == "" || q == nil || q.QosId != id || !q.DefQosFlowIndication {
				mt.Fatalf("invalid default QoS for %q: %+v", id, q)
			}
			chg := d.ChgDecs[rule.RefChgData[0]]
			if chg == nil || chg.ChgId != rule.RefChgData[0] || chg.RatingGroup != 1 ||
				chg.Online != (method == "Online") || chg.Offline != (method == "Offline") {
				mt.Fatalf("invalid charging decision: %+v", chg)
			}
			groups := ue.RatingGroupData[ue.Supi+"-2"]
			if len(groups) != 1 || groups[0] != chg.RatingGroup {
				mt.Fatalf("allocated groups %v disagree with charging decision %+v", groups, chg)
			}
			inserts := 0
			for _, event := range mt.GetAllStartedEvents() {
				if event.CommandName == "insert" && event.Command.Lookup("insert").StringValue() == chargingDataColl {
					inserts++
					docs, err := event.Command.Lookup("documents").Array().Values()
					if err != nil || len(docs) != 1 || docs[0].Document().Lookup("ratingGroup").Int32() != chg.RatingGroup {
						mt.Fatalf("unexpected charging insert: %v", event.Command)
					}
				}
			}
			if inserts != 1 {
				mt.Fatalf("got %d charging inserts, want 1", inserts)
			}
			if method == "Online" {
				service, q := d.PccRules["PccRuleId-2"], d.QosDecs["1"]
				if len(d.QosDecs) != 2 || service == nil || len(service.RefQosData) != 1 ||
					service.RefQosData[0] != "1" || q == nil || q.Var5qi != 8 || q.DefQosFlowIndication {
					mt.Fatalf("configured service QoS changed: %s", response.Body.String())
				}
			} else if sess := d.SessRules["SessRuleId-2"]; len(d.QosDecs) != 1 ||
				sess == nil || sess.AuthDefQos == nil || sess.AuthDefQos.Var5qi != 9 {
				mt.Fatalf("unexpected default session QoS: %s", response.Body.String())
			}
		})
	}
}

func TestModifyDefaultChargingPccPreservesQoS(t *testing.T) {
	mt := mtest.New(t, mtest.NewOptions().ClientType(mtest.Mock))
	mt.Run("create then modify", func(mt *mtest.T) {
		oldMode := gin.Mode()
		mt.Cleanup(func() { gin.SetMode(oldMode) })
		p, ue, request := allocationTestProcessor(mt.T, mt, 2, 0)
		mt.AddMockResponses(mockFind(qosFlowDataColl), mockFind(flowRuleDataColl), mockFind(chargingDataColl, chargingSeed()))
		mockChargingInsert(mt)
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		p.HandleCreateSmPolicyRequest(c, request)
		if w.Code != http.StatusCreated {
			mt.Fatalf("create: HTTP %d: %s", w.Code, w.Body.String())
		}

		policyID := ue.Supi + "-2"
		policy := ue.LoadSmPolicy(policyID)
		const ruleID = "PccRuleId-1"
		rule := policy.PolicyDecision.PccRules[ruleID]
		if rule == nil || len(rule.RefQosData) != 1 {
			mt.Fatalf("missing default binding: %+v", rule)
		}
		id := rule.RefQosData[0]
		dl, ul := 4096.0, 4096.0
		policy.RemainGbrDL, policy.RemainGbrUL = &dl, &ul
		for i, rate := range []string{"1 Mbps", "1 Gbps"} {
			precedence := int32(200 - i)
			w = httptest.NewRecorder()
			c, _ = gin.CreateTestContext(w)
			p.HandleUpdateSmPolicyContextRequest(c, policyID, models.Pcf_SMPolCtrl_SmPolicyUpdateContextData{
				RepPolicyCtrlReqTriggers: []models.Pcf_SMPolCtrl_PolicyControlRequestTrigger{
					models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_RES_MO_RE,
				},
				UeInitResReq: &models.Pcf_SMPolCtrl_UeInitiatedResourceRequest{
					PccRuleId:  ruleID,
					RuleOp:     models.Pcf_SMPolCtrl_RuleOperation_MODIFY_PCC_RULE_WITHOUT_MODIFY_PACKET_FILTERS,
					Precedence: precedence,
					ReqQos:     &models.Pcf_SMPolCtrl_RequestedQos{Var5qi: 1, GbrDl: rate, GbrUl: rate},
				},
			})
			if w.Code != http.StatusOK {
				mt.Fatalf("update %s: HTTP %d: %s", rate, w.Code, w.Body.String())
			}
			got := policy.PolicyDecision.PccRules[ruleID]
			if got == nil || got.Precedence != precedence || len(got.RefQosData) != 1 || got.RefQosData[0] != id {
				mt.Fatalf("unexpected updated rule: %+v", got)
			}
			q := policy.PolicyDecision.QosDecs[id]
			if q == nil || q.QosId != id || !q.DefQosFlowIndication || q.Var5qi != 0 || q.GbrDl != "" || q.GbrUl != "" {
				mt.Fatalf("update %s changed default binding: %+v", rate, q)
			}
			if *policy.RemainGbrDL != 4096 || *policy.RemainGbrUL != 4096 {
				mt.Fatalf("update %s changed remaining GBR", rate)
			}
		}
	})
}

func TestReprioritizedDefaultChargingPccRejectsTrafficInfluence(t *testing.T) {
	mt := mtest.New(t, mtest.NewOptions().ClientType(mtest.Mock))
	for influences, name := range []string{"new route", "refresh charged route"} {
		mt.Run(name, func(mt *mtest.T) {
			oldMode := gin.Mode()
			mt.Cleanup(func() { gin.SetMode(oldMode) })
			p, ue, request := allocationTestProcessor(mt.T, mt, 2, influences)
			mt.AddMockResponses(mockFind(qosFlowDataColl), mockFind(flowRuleDataColl))
			for range 1 + influences {
				mt.AddMockResponses(mockFind(chargingDataColl, chargingSeed()))
				mockChargingInsert(mt)
			}
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			p.HandleCreateSmPolicyRequest(c, request)
			if w.Code != http.StatusCreated {
				mt.Fatalf("create: HTTP %d: %s", w.Code, w.Body.String())
			}

			policyID := ue.Supi + "-2"
			policy := ue.LoadSmPolicy(policyID)
			const baseID = "PccRuleId-1"
			checkCharging := func() {
				mt.Helper()
				d := policy.PolicyDecision
				if len(d.PccRules) != 1+influences || len(d.ChgDecs) != 1+influences {
					mt.Fatalf("unexpected rules or charging decisions: %+v", d)
				}
				base := d.PccRules[baseID]
				if base == nil || len(base.RefChgData) != 1 || base.RefChgData[0] != "ChgId-1" ||
					len(base.RefTcData) != 0 || d.ChgDecs["ChgId-1"] == nil || d.ChgDecs["ChgId-1"].RatingGroup != 1 {
					mt.Fatalf("unexpected catch-all routing or charging: %+v", base)
				}
				if influences == 0 {
					return
				}
				routed := d.PccRules["PccRuleId-2"]
				if routed == nil || len(routed.RefChgData) != 1 || routed.RefChgData[0] != "ChgId-2" ||
					len(routed.RefTcData) != 1 || d.ChgDecs["ChgId-2"] == nil || d.ChgDecs["ChgId-2"].RatingGroup != 2 {
					mt.Fatalf("missing dedicated charging for routed rule: %+v", routed)
				}
				tc := d.TraffContDecs[routed.RefTcData[0]]
				if tc == nil || len(tc.RouteToLocs) != 1 || tc.RouteToLocs[0].Dnai != "mec" {
					mt.Fatalf("unexpected traffic route: %+v", tc)
				}
			}
			checkCharging()
			w = httptest.NewRecorder()
			c, _ = gin.CreateTestContext(w)
			p.HandleUpdateSmPolicyContextRequest(c, policyID, models.Pcf_SMPolCtrl_SmPolicyUpdateContextData{
				RepPolicyCtrlReqTriggers: []models.Pcf_SMPolCtrl_PolicyControlRequestTrigger{
					models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_RES_MO_RE,
				},
				UeInitResReq: &models.Pcf_SMPolCtrl_UeInitiatedResourceRequest{
					PccRuleId: baseID, Precedence: 200,
					RuleOp: models.Pcf_SMPolCtrl_RuleOperation_MODIFY_PCC_RULE_WITHOUT_MODIFY_PACKET_FILTERS,
				},
			})
			if w.Code != http.StatusOK || policy.PolicyDecision.PccRules[baseID].Precedence != 200 {
				mt.Fatalf("reprioritize: HTTP %d: %s", w.Code, w.Body.String())
			}

			w = httptest.NewRecorder()
			c, _ = gin.CreateTestContext(w)
			p.HandleInfluenceDataUpdateNotify(c, ue.Supi, "2", []models.Udr_DR_TrafficInfluDataNotif{{
				ResUri: "/influenceData/ti-0",
				TrafficInfluData: &models.Udr_DR_TrafficInfluData{
					Snssai: request.SliceInfo,
					TrafficFilters: []models.Nef_FlowInfo{{FlowDescriptions: []string{
						"permit out ip from 10.80.0.0/16 to assigned",
					}}},
					TrafficRoutes: []models.RouteToLocation{{Dnai: "new-mec"}},
				},
			}})
			assertProblem(mt.T, w, http.StatusBadRequest, "ERROR_REQUEST_PARAMETERS")
			var problem models.ProblemDetails
			if err := json.Unmarshal(w.Body.Bytes(), &problem); err != nil ||
				problem.Detail != "PCC rule PccRuleId-1 has no authorized QoS reference" {
				mt.Fatalf("unexpected rejection: %s", w.Body.String())
			}
			checkCharging()
		})
	}
}

func captureChargingNotifications(t *testing.T) <-chan models.Pcf_SMPolCtrl_SmPolicyNotification {
	t.Helper()
	openapi.InterceptInnerHttp2Client(t, false)
	t.Cleanup(gock.Off)
	settleBackgroundNotifications(t)
	sent := make(chan models.Pcf_SMPolCtrl_SmPolicyNotification, 3)
	gock.New(aniTestSmfURL).Post("/update").Persist().
		AddMatcher(func(req *http.Request, _ *gock.Request) (bool, error) {
			var n models.Pcf_SMPolCtrl_SmPolicyNotification
			err := json.NewDecoder(req.Body).Decode(&n)
			sent <- n
			return err == nil, err
		}).Reply(http.StatusNoContent)
	return sent
}

func newChargingMediaPolicy(t *testing.T) (*Processor, *pcf_context.UeSmPolicyData) {
	t.Helper()
	ctx := &pcf_context.PCFContext{}
	p := &Processor{PCF: &modAppSessionTestPCF{ctx: ctx}}
	ue, err := ctx.NewPCFUe(aniTestSupi)
	require.NoError(t, err)
	policy := ue.NewUeSmPolicyData(aniTestSmPolicyID, models.Pcf_SMPolCtrl_SmPolicyContextData{
		PduSessionId: 1, Ipv4Address: "10.60.0.1",
	}, &models.Udr_DR_SmPolicyData{})
	d := &models.Pcf_SMPolCtrl_SmPolicyDecision{SuppFeat: "00"}
	policy.PolicyDecision = d
	util.SetPccRuleRelatedData(d, util.CreateDefaultPccRules(1), nil, &models.Pcf_SMPolCtrl_QosData{
		QosId: util.DefaultChargingQosID, DefQosFlowIndication: true,
	}, &models.Pcf_SMPolCtrl_ChargingData{ChgId: "ChgId-1", RatingGroup: 1}, nil)
	policy.PccRuleIdGenerator = 2
	return p, policy
}

func runChargingRequest(t *testing.T, method string, handler gin.HandlerFunc, status int) {
	t.Helper()
	router := gin.New()
	router.Handle(method, "/", handler)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), method, "/", nil))
	require.Equal(t, status, w.Code, w.Body.String())
}

func TestDefaultChargingQoSNotification(t *testing.T) {
	sent := captureChargingNotifications(t)

	for _, path := range []string{"create", "modify", "events"} {
		t.Run(path, func(t *testing.T) {
			p, policy := newChargingMediaPolicy(t)
			d := policy.PolicyDecision
			const serviceFlow = "permit out ip from 10.70.0.1 to assigned"
			service := util.CreatePccRule(2, 100, []models.Pcf_SMPolCtrl_FlowInformation{
				{FlowDescription: serviceFlow},
			}, "")
			util.SetPccRuleRelatedData(d, service, nil, &models.Pcf_SMPolCtrl_QosData{
				QosId: "service", Var5qi: 1, GbrDl: "1 Mbps", GbrUl: "1 Mbps",
			}, nil, nil)
			policy.PccRuleIdGenerator = 3

			sub := models.Pcf_PolAuth_EventsSubscReqData{
				Events:   []models.Pcf_PolAuth_AfEventSubscription{{Event: models.Pcf_PolAuth_AfEvent_QOS_NOTIF}},
				NotifUri: aniTestAfURL,
			}
			req := &models.Pcf_PolAuth_AppSessionContextReqData{
				Supi: aniTestSupi, UeIpv4: policy.PolicyContext.Ipv4Address, SuppFeat: "00",
				MedComponents: map[string]models.Pcf_PolAuth_MediaComponent{
					"1": {MedCompN: 1, MedSubComps: map[string]models.Pcf_PolAuth_MediaSubComponent{
						"1": {FNum: 1, FDescs: []string{"permit in ip from assigned to any"}},
						"2": {FNum: 2, FDescs: []string{serviceFlow}},
					}},
				},
			}
			if path == "create" {
				req.EvSubsc = &sub
				policy.PolicyContext.NotificationUri = aniTestSmfURL
			}
			runChargingRequest(t, http.MethodPost, func(c *gin.Context) {
				p.HandlePostAppSessionsContext(c, models.Pcf_PolAuth_AppSessionContext{AscReqData: req})
			}, http.StatusCreated)
			value, ok := p.Context().AppSessionPool.Load(aniTestAppSessionID)
			require.True(t, ok)
			session := value.(*pcf_context.AppSessionData)
			require.Equal(t, "PccRuleId-1", session.RelatedPccRuleIds["1-1"])
			require.Equal(t, service.PccRuleId, session.RelatedPccRuleIds["1-2"])
			policy.PolicyContext.NotificationUri = aniTestSmfURL
			switch path {
			case "modify":
				runChargingRequest(t, http.MethodPatch, func(c *gin.Context) {
					p.HandleModAppSessionContext(c, session.AppSessionId, models.Pcf_PolAuth_AppSessionContextUpdateData{
						EvSubsc: &models.Pcf_PolAuth_EventsSubscReqDataRm{Events: sub.Events, NotifUri: sub.NotifUri},
					})
				}, http.StatusOK)
			case "events":
				runChargingRequest(t, http.MethodPut, func(c *gin.Context) {
					p.HandleUpdateEventsSubscContext(c, session.AppSessionId, sub)
				}, http.StatusCreated)
			}

			select {
			case notification := <-sent:
				decisions := []*models.Pcf_SMPolCtrl_SmPolicyDecision{policy.PolicyDecision, notification.SmPolicyDecision}
				for _, decision := range decisions {
					require.NotNil(t, decision)
					binding := decision.QosDecs[util.DefaultChargingQosID]
					require.NotNil(t, binding)
					require.True(t, binding.DefQosFlowIndication)
					require.False(t, binding.Qnc)
					require.NotNil(t, decision.QosDecs["service"])
					require.True(t, decision.QosDecs["service"].Qnc)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("missing SMF update")
			}
		})
	}
}

func TestDefaultChargingMediaBandwidth(t *testing.T) {
	sent := captureChargingNotifications(t)
	for _, method := range []string{http.MethodPost, http.MethodPatch} {
		for _, rate := range []string{"1 Mbps", "5 Mbps", "1 Gbps"} {
			t.Run(method+"/"+rate, func(t *testing.T) {
				p, policy := newChargingMediaPolicy(t)
				ul := 4096.0
				policy.RemainGbrUL = &ul
				policy.PolicyContext.NotificationUri = aniTestSmfURL
				req := &models.Pcf_PolAuth_AppSessionContextReqData{
					Supi: aniTestSupi, UeIpv4: policy.PolicyContext.Ipv4Address, SuppFeat: "00",
				}
				media := &models.Pcf_PolAuth_MediaComponentRm{
					MedCompN: 1, MedType: "FUTURE_MEDIA", MirBwUl: rate, MarBwUl: rate,
					MedSubComps: map[string]*models.Pcf_PolAuth_MediaSubComponentRm{
						"1": {FNum: 1, FDescs: []string{"permit in ip from assigned to any"}},
					},
				}
				if rate == "1 Gbps" {
					media.MarBwUl = ""
				}
				if method == http.MethodPost {
					req.MedComponents = map[string]models.Pcf_PolAuth_MediaComponent{
						"1": *transferMedCompRmToMedComp(media),
					}
					runChargingRequest(t, method, func(c *gin.Context) {
						p.HandlePostAppSessionsContext(c, models.Pcf_PolAuth_AppSessionContext{AscReqData: req})
					}, http.StatusCreated)
				} else {
					session := &pcf_context.AppSessionData{
						AppSessionId: aniTestAppSessionID, SmPolicyData: policy,
						AppSessionContext: &models.Pcf_PolAuth_AppSessionContext{
							AscReqData: req, AscRespData: &models.Pcf_PolAuth_AppSessionContextRespData{SuppFeat: "00"},
						},
					}
					policy.AppSessions[aniTestAppSessionID] = true
					p.Context().AppSessionPool.Store(aniTestAppSessionID, session)
					runChargingRequest(t, method, func(c *gin.Context) {
						p.HandleModAppSessionContext(c, aniTestAppSessionID, models.Pcf_PolAuth_AppSessionContextUpdateData{
							MedComponents: map[string]*models.Pcf_PolAuth_MediaComponentRm{"1": media},
						})
					}, http.StatusOK)
				}
				value, ok := p.Context().AppSessionPool.Load(aniTestAppSessionID)
				require.True(t, ok)
				require.Equal(t, "PccRuleId-1", value.(*pcf_context.AppSessionData).RelatedPccRuleIds["1-1"])
				select {
				case n := <-sent:
					require.Equal(t, 4096.0, *policy.RemainGbrUL)
					for _, d := range []*models.Pcf_SMPolCtrl_SmPolicyDecision{policy.PolicyDecision, n.SmPolicyDecision} {
						require.NotNil(t, d)
						require.Equal(t, &models.Pcf_SMPolCtrl_QosData{
							QosId: util.DefaultChargingQosID, DefQosFlowIndication: true,
						}, d.QosDecs[util.DefaultChargingQosID])
					}
				case <-time.After(2 * time.Second):
					t.Fatal("missing SMF update")
				}
			})
		}
	}
}
