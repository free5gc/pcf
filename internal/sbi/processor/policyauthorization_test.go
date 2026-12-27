package processor

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/sirupsen/logrus"
	logrustest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/require"

	"github.com/free5gc/openapi/models"
	pcf_context "github.com/free5gc/pcf/internal/context"
	"github.com/free5gc/pcf/internal/logger"
)

type modAppSessionTestPCF struct {
	PCF
	ctx *pcf_context.PCFContext
}

func (a *modAppSessionTestPCF) Context() *pcf_context.PCFContext { return a.ctx }

func TestTransferMedCompRmToMedComp(t *testing.T) {
	t.Run("nil media component", func(t *testing.T) {
		if got := transferMedCompRmToMedComp(nil); got != nil {
			t.Errorf("expected nil, got %+v", got)
		}
	})

	t.Run("nil media subcomponent is skipped", func(t *testing.T) {
		medCompRm := &models.Pcf_PolAuth_MediaComponentRm{
			MedCompN: 1,
			MedSubComps: map[string]*models.Pcf_PolAuth_MediaSubComponentRm{
				"1": nil,
				"2": {FNum: 2},
			},
		}
		got := transferMedCompRmToMedComp(medCompRm)
		if got == nil {
			t.Fatal("expected non-nil media component")
		}
		if len(got.MedSubComps) != 1 {
			t.Fatalf("expected 1 media subcomponent, got %d", len(got.MedSubComps))
		}
		if _, ok := got.MedSubComps["2"]; !ok {
			t.Errorf("expected media subcomponent \"2\" to be kept")
		}
	})

	t.Run("non-nil media component is converted", func(t *testing.T) {
		got := transferMedCompRmToMedComp(&models.Pcf_PolAuth_MediaComponentRm{MedCompN: 1, AfAppId: "app"})
		if got == nil || got.MedCompN != 1 || got.AfAppId != "app" {
			t.Errorf("unexpected conversion result: %+v", got)
		}
	})
}

// A null media component in a PATCH removes it (JSON Merge Patch, RFC 7396)
// instead of panicking (issue #1236).
func TestHandleModAppSessionContextNullMediaComponent(t *testing.T) {
	gin.SetMode(gin.TestMode)

	var appSessCtx models.Pcf_PolAuth_AppSessionContext
	ascJSON := `{"ascReqData":{"medComponents":{"1":{"medCompN":1,"afAppId":"app-test"}}},` +
		`"ascRespData":{"suppFeat":"01"}}`
	if err := json.Unmarshal([]byte(ascJSON), &appSessCtx); err != nil {
		t.Fatal(err)
	}

	var update models.Pcf_PolAuth_AppSessionContextUpdateData
	if err := json.Unmarshal([]byte(`{"medComponents":{"1":null}}`), &update); err != nil {
		t.Fatal(err)
	}
	if v, ok := update.MedComponents["1"]; !ok || v != nil {
		t.Fatal("expected a null media component entry in the update data")
	}

	const appSessionID = "imsi-208930000000001-1"
	appSession := &pcf_context.AppSessionData{
		AppSessionId:      appSessionID,
		AppSessionContext: &appSessCtx,
		RelatedPccRuleIds: map[string]string{"1": "pccRule-1"},
		SmPolicyData: &pcf_context.UeSmPolicyData{
			PolicyContext:  &models.Pcf_SMPolCtrl_SmPolicyContextData{PduSessionId: 1},
			PolicyDecision: &models.Pcf_SMPolCtrl_SmPolicyDecision{SuppFeat: "01"},
		},
	}
	pcfCtx := &pcf_context.PCFContext{}
	pcfCtx.AppSessionPool.Store(appSessionID, appSession)

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	p := &Processor{PCF: &modAppSessionTestPCF{ctx: pcfCtx}}
	p.HandleModAppSessionContext(c, appSessionID, update)

	if w.Code != http.StatusOK {
		t.Fatalf("expected status %d, got %d: %s", http.StatusOK, w.Code, w.Body.String())
	}
	if _, ok := appSession.AppSessionContext.AscReqData.MedComponents["1"]; ok {
		t.Error("expected media component \"1\" to be removed")
	}
	if _, ok := appSession.RelatedPccRuleIds["1"]; ok {
		t.Error("expected the related PCC rule id of media component \"1\" to be removed")
	}
}

func TestRequestRuleAllocationReports(t *testing.T) {
	event := models.Pcf_PolAuth_AfEvent_SUCCESSFUL_RESOURCES_ALLOCATION
	decision := &models.Pcf_SMPolCtrl_SmPolicyDecision{
		PccRules: map[string]*models.Pcf_SMPolCtrl_PccRule{
			"other": {}, "two": {}, "one": {}, "deleted": nil,
		},
	}
	session := &pcf_context.AppSessionData{
		PccRuleIdMapToCompId: map[string]string{"two": "1-2", "one": "1-1", "deleted": "1-3"},
	}
	require.Same(t, decision, requestRuleAllocationReports(decision, session))
	session.Events = map[models.Pcf_PolAuth_AfEvent]models.Pcf_PolAuth_AfNotifMethod{event: ""}
	update := requestRuleAllocationReports(decision, session)
	require.Empty(t, decision.LastReqRuleData)
	require.Equal(t, []models.Pcf_SMPolCtrl_RequestedRuleData{{
		RefPccRuleIds: []string{"one", "two"},
		ReqData:       []models.Pcf_SMPolCtrl_RequestedRuleDataType{models.Pcf_SMPolCtrl_RequestedRuleDataType_SUCC_RES_ALLO},
	}}, update.LastReqRuleData)
}

func TestRequestRuleAllocationReportsPreservesAccessNetworkInfo(t *testing.T) {
	ani := models.Pcf_SMPolCtrl_RequestedRuleData{
		RefPccRuleIds: []string{"location-rule"},
		ReqData: []models.Pcf_SMPolCtrl_RequestedRuleDataType{
			models.Pcf_SMPolCtrl_RequestedRuleDataType_USER_LOC_INFO,
		},
	}
	decision := &models.Pcf_SMPolCtrl_SmPolicyDecision{
		PccRules:        map[string]*models.Pcf_SMPolCtrl_PccRule{"qos-rule": {}},
		LastReqRuleData: []models.Pcf_SMPolCtrl_RequestedRuleData{ani},
	}
	session := &pcf_context.AppSessionData{
		PccRuleIdMapToCompId: map[string]string{"qos-rule": "1-7"},
		Events: map[models.Pcf_PolAuth_AfEvent]models.Pcf_PolAuth_AfNotifMethod{
			models.Pcf_PolAuth_AfEvent_SUCCESSFUL_RESOURCES_ALLOCATION: "",
		},
	}
	update := requestRuleAllocationReports(decision, session)
	require.Equal(t, []models.Pcf_SMPolCtrl_RequestedRuleData{
		ani,
		{
			RefPccRuleIds: []string{"qos-rule"},
			ReqData: []models.Pcf_SMPolCtrl_RequestedRuleDataType{
				models.Pcf_SMPolCtrl_RequestedRuleDataType_SUCC_RES_ALLO,
			},
		},
	}, update.LastReqRuleData)
	decision.LastReqRuleData[0].RefPccRuleIds[0] = "other"
	decision.LastReqRuleData[0].ReqData[0] = models.Pcf_SMPolCtrl_RequestedRuleDataType_MS_TIME_ZONE
	require.Equal(t, []string{"location-rule"}, update.LastReqRuleData[0].RefPccRuleIds)
	require.Equal(t, []models.Pcf_SMPolCtrl_RequestedRuleDataType{
		models.Pcf_SMPolCtrl_RequestedRuleDataType_USER_LOC_INFO,
	}, update.LastReqRuleData[0].ReqData)
}

func TestN5FlowDescriptionsUseDownlinkOrientationOnN7(t *testing.T) {
	for _, tc := range []struct {
		name, input, want string
		direction         models.Pcf_SMPolCtrl_FlowDirection
	}{
		{
			"downlink", "permit out 17 from 192.0.2.1 5201 to 10.60.0.1 40000",
			"permit out 17 from 192.0.2.1 5201 to 10.60.0.1 40000", models.Pcf_SMPolCtrl_FlowDirection_DOWNLINK,
		},
		{
			"uplink", "permit in 17 from 10.60.0.1 40000 to 192.0.2.1 5201",
			"permit out 17 from 192.0.2.1 5201 to 10.60.0.1 40000", models.Pcf_SMPolCtrl_FlowDirection_UPLINK,
		},
		{
			"uplink wildcard", "permit in ip from assigned to any",
			"permit out ip from any to assigned", models.Pcf_SMPolCtrl_FlowDirection_UPLINK,
		},
		{
			"bidirectional", "permit inout 17 from 192.0.2.1 5201 to 10.60.0.1",
			"permit out 17 from 192.0.2.1 5201 to 10.60.0.1", models.Pcf_SMPolCtrl_FlowDirection_BIDIRECTIONAL,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			actual, direction, err := flowDescFromN5toN7(tc.input)
			require.NoError(t, err)
			require.Equal(t, tc.want, actual)
			require.Equal(t, tc.direction, direction)
		})
	}
	for _, invalid := range []string{
		"", "permit inward ip from any to assigned", "permit in 17 from",
		"deny in 17 from 10.60.0.1 40000 to 192.0.2.1 5201",
		"deny out 17 from 192.0.2.1 5201 to 10.60.0.1 40000",
		"deny inout ip from any to assigned",
	} {
		_, _, err := flowDescFromN5toN7(invalid)
		require.Error(t, err, invalid)
	}
}

// Follow media replacement all the way to the N7 notification, then delete the AF session.
func TestMediaReplacementReportsRemovedRules(t *testing.T) {
	resendSubscription := true

	notifications := make(chan models.Pcf_SMPolCtrl_SmPolicyNotification, 8)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var notification models.Pcf_SMPolCtrl_SmPolicyNotification
		if err := json.NewDecoder(r.Body).Decode(&notification); err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		notifications <- notification
		w.WriteHeader(http.StatusNoContent)
	}))
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetUnencryptedHTTP2(true)
	server.Config.Protocols = protocols
	server.Start()
	t.Cleanup(server.Close)
	p, session := newAniTestSession(t, noNetLocSuppFeat, noNetLocSuppFeat)
	policy := session.SmPolicyData
	policy.PolicyContext.NotificationUri = server.URL
	ul, dl := 100.0, 100.0
	policy.RemainGbrUL, policy.RemainGbrDL = &ul, &dl
	policy.PccRuleIdGenerator = 1
	policy.PackFiltMapToPccRuleId = make(map[string]string)
	session.RelatedPccRuleIds = make(map[string]string)
	session.PccRuleIdMapToCompId = make(map[string]string)

	media := func(flow int32, port int) *models.Pcf_PolAuth_MediaComponentRm {
		return &models.Pcf_PolAuth_MediaComponentRm{
			MedCompN: 1, MedType: models.Pcf_PolAuth_MediaType_AUDIO,
			MarBwUl: "80 Kbps", MirBwUl: "80 Kbps", MarBwDl: "80 Kbps", MirBwDl: "80 Kbps",
			MedSubComps: map[string]*models.Pcf_PolAuth_MediaSubComponentRm{
				strconv.Itoa(int(flow)): {FNum: flow, FDescs: []string{
					fmt.Sprintf("permit in 17 from 10.60.0.1 to 10.100.200.50 %d", port),
					fmt.Sprintf("permit out 17 from 10.100.200.50 %d to 10.60.0.1", port),
				}},
			},
		}
	}
	// Seed an existing media/PCC rule, as created by the initial AF request.
	initial := transferMedCompRmToMedComp(media(7, 5201))
	flow := initial.MedSubComps["7"]
	rule, problem := handleMediaSubComponent(policy, initial, &flow, 1, nil)
	require.Nil(t, problem)
	session.AppSessionContext.AscReqData.MedComponents = map[string]models.Pcf_PolAuth_MediaComponent{"1": *initial}
	session.RelatedPccRuleIds["1-7"] = rule.PccRuleId
	session.PccRuleIdMapToCompId[rule.PccRuleId] = "1-7"
	// Seed the AF's existing subscription as if it arrived with session creation.
	subscription := &models.Pcf_PolAuth_EventsSubscReqData{
		NotifUri: "http://af.example/allocation",
		Events: []models.Pcf_PolAuth_AfEventSubscription{
			{Event: models.Pcf_PolAuth_AfEvent_SUCCESSFUL_RESOURCES_ALLOCATION},
			{Event: models.Pcf_PolAuth_AfEvent_FAILED_RESOURCES_ALLOCATION},
		},
	}
	session.AppSessionContext.AscReqData.EvSubsc = subscription
	session.EventUri = subscription.NotifUri
	session.Events = map[models.Pcf_PolAuth_AfEvent]models.Pcf_PolAuth_AfNotifMethod{
		models.Pcf_PolAuth_AfEvent_SUCCESSFUL_RESOURCES_ALLOCATION: models.Pcf_PolAuth_AfNotifMethod_EVENT_DETECTION,
		models.Pcf_PolAuth_AfEvent_FAILED_RESOURCES_ALLOCATION:     models.Pcf_PolAuth_AfNotifMethod_EVENT_DETECTION,
	}
	policy.PolicyDecision.PolicyCtrlReqTriggers = []models.Pcf_SMPolCtrl_PolicyControlRequestTrigger{
		models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_SUCC_RES_ALLO,
	}
	previous := rule.PccRuleId
	receive := func() *models.Pcf_SMPolCtrl_SmPolicyDecision {
		t.Helper()
		select {
		case notification := <-notifications:
			return notification.SmPolicyDecision
		case <-time.After(3 * time.Second):
			t.Fatal("missing N7 update notification")
			return nil
		}
	}
	modify := func(component *models.Pcf_PolAuth_MediaComponentRm) *models.Pcf_SMPolCtrl_SmPolicyDecision {
		t.Helper()
		response := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(response)
		update := models.Pcf_PolAuth_AppSessionContextUpdateData{
			MedComponents: map[string]*models.Pcf_PolAuth_MediaComponentRm{"1": component},
		}
		if resendSubscription {
			update.EvSubsc = &models.Pcf_PolAuth_EventsSubscReqDataRm{Events: subscription.Events}
		}
		p.HandleModAppSessionContext(c, aniTestAppSessionID, update)
		require.Equal(t, http.StatusOK, response.Code, response.Body.String())
		return receive()
	}
	for _, id := range []int32{8, 9} {
		resendSubscription = id == 8 // The second replacement omits evSubsc.
		decision := modify(media(id, 5200+int(id)))
		require.Contains(t, decision.PccRules, previous, "omission would retain the old SMF rule")
		require.Nil(t, decision.PccRules[previous])
		require.NotContains(t, policy.PolicyDecision.PccRules, previous, "tombstones belong only in notifications")
		key := "1-" + strconv.Itoa(int(id))
		current := session.RelatedPccRuleIds[key]
		require.NotEmpty(t, current)
		require.Equal(t, key, session.PccRuleIdMapToCompId[current])
		require.NotContains(t, session.PccRuleIdMapToCompId, previous)
		require.Equal(t, 20.0, ul)
		require.Equal(t, 20.0, dl)
		require.NotNil(t, decision.PccRules[current])
		require.Same(t, subscription, session.AppSessionContext.AscReqData.EvSubsc)
		require.Equal(t, subscription.NotifUri, session.EventUri)
		require.Contains(t, session.Events, models.Pcf_PolAuth_AfEvent_SUCCESSFUL_RESOURCES_ALLOCATION)
		require.Contains(t, session.Events, models.Pcf_PolAuth_AfEvent_FAILED_RESOURCES_ALLOCATION)
		require.Contains(t, decision.PolicyCtrlReqTriggers, models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_SUCC_RES_ALLO)
		require.Equal(t, []models.Pcf_SMPolCtrl_RequestedRuleData{{
			RefPccRuleIds: []string{current},
			ReqData: []models.Pcf_SMPolCtrl_RequestedRuleDataType{
				models.Pcf_SMPolCtrl_RequestedRuleDataType_SUCC_RES_ALLO,
			},
		}}, decision.LastReqRuleData, "replacement rule still needs its own allocation report")
		require.Len(t, policy.PolicyDecision.PccRules, 1)
		require.Contains(t, session.AppSessionContext.AscReqData.MedComponents["1"].MedSubComps, strconv.Itoa(int(id)))
		previous = current
	}
	decision := modify(nil)
	require.Equal(t, 100.0, ul)
	require.Equal(t, 100.0, dl)
	require.Contains(t, decision.PccRules, previous)
	require.Nil(t, decision.PccRules[previous])
	require.Empty(t, policy.PolicyDecision.PccRules)
	require.Empty(t, session.RelatedPccRuleIds)
	require.NotContains(t, session.AppSessionContext.AscReqData.MedComponents, "1")
	// Reinstall, then exercise the ordinary AF DELETE after a replacement history.
	modify(media(10, 5210))
	current := session.RelatedPccRuleIds["1-10"]
	require.NotEmpty(t, current)
	// Omission preserves the subscription; DELETE explicitly withdraws it.
	deleted := httptest.NewRecorder()
	deleteContext, _ := gin.CreateTestContext(deleted)
	p.HandleDeleteEventsSubscContext(deleteContext, aniTestAppSessionID)
	require.Equal(t, http.StatusNoContent, deleteContext.Writer.Status())
	decision = receive()
	require.NotContains(t, decision.PolicyCtrlReqTriggers, models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_SUCC_RES_ALLO)
	require.Nil(t, session.AppSessionContext.AscReqData.EvSubsc)
	require.Empty(t, session.Events)
	require.Empty(t, session.EventUri)
	resendSubscription = false
	decision = modify(media(11, 5211))
	require.Empty(t, decision.LastReqRuleData, "media-only PATCH must not recreate a deleted subscription")
	current = session.RelatedPccRuleIds["1-11"]
	require.NotEmpty(t, current)
	response := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(response)
	p.HandleDeleteAppSessionContext(c, aniTestAppSessionID, nil)
	require.Contains(t, []int{http.StatusOK, http.StatusNoContent}, response.Code, response.Body.String())
	decision = receive()
	require.Contains(t, decision.PccRules, current)
	require.Nil(t, decision.PccRules[current])
	require.Empty(t, policy.PolicyDecision.PccRules)
}

func TestPatchEventSubscriptionPresence(t *testing.T) {
	for _, tc := range []struct {
		name, body              string
		shared, removed, notify bool
		status                  int
	}{
		{"omitted", `{"ascReqData":{}}`, false, false, true, 200},
		{"object", `{"ascReqData":{"evSubsc":{"events":[{"event":"SUCCESSFUL_RESOURCES_ALLOCATION"}],` +
			`"notifUri":"http://af.example/new"}}}`, false, false, true, 200},
		{"null", `{"ascReqData":{"evSubsc":null}}`, false, true, true, 200},
		{"shared null", `{"ascReqData":{"evSubsc":null}}`, true, true, false, 200},
		{
			"rejected null", `{"ascReqData":{"evSubsc":null,"medComponents":{"1":{"medCompN":1,"afRoutReq":{}}}}}`,
			false, false, false, 400,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			notifications := make(chan models.Pcf_SMPolCtrl_SmPolicyNotification, 2)
			server := newAllocationTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var notification models.Pcf_SMPolCtrl_SmPolicyNotification
				require.NoError(t, json.NewDecoder(r.Body).Decode(&notification))
				notifications <- notification
				w.WriteHeader(http.StatusNoContent)
			}))
			p, session := newAniTestSession(t, netLocSuppFeat, netLocSuppFeat)
			policy := session.SmPolicyData
			policy.PolicyContext.NotificationUri = server.URL
			policy.PolicyDecision.PccRules = map[string]*models.Pcf_SMPolCtrl_PccRule{"PccRuleId-1": {}}
			policy.PolicyDecision.PolicyCtrlReqTriggers = []models.Pcf_SMPolCtrl_PolicyControlRequestTrigger{
				models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_SUCC_RES_ALLO,
				models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_SE_AMBR_CH,
			}
			policy.AddAccessNetworkInfoRequest(
				[]models.Pcf_SMPolCtrl_RequestedRuleDataType{models.Pcf_SMPolCtrl_RequestedRuleDataType_MS_TIME_ZONE},
				[]string{"PccRuleId-1"})
			subscription := aniSubscription(models.Pcf_PolAuth_RequiredAccessInfo_UE_TIME_ZONE)
			subscription.Events = append(subscription.Events, models.Pcf_PolAuth_AfEventSubscription{
				Event: models.Pcf_PolAuth_AfEvent_SUCCESSFUL_RESOURCES_ALLOCATION,
			})
			session.AppSessionContext.AscReqData.EvSubsc = &subscription
			session.EventUri = subscription.NotifUri
			session.Events = map[models.Pcf_PolAuth_AfEvent]models.Pcf_PolAuth_AfNotifMethod{
				models.Pcf_PolAuth_AfEvent_ANI_REPORT:                      models.Pcf_PolAuth_AfNotifMethod_ONE_TIME,
				models.Pcf_PolAuth_AfEvent_SUCCESSFUL_RESOURCES_ALLOCATION: models.Pcf_PolAuth_AfNotifMethod_EVENT_DETECTION,
			}
			session.PccRuleIdMapToCompId = map[string]string{"PccRuleId-1": "1"}
			var other *pcf_context.AppSessionData
			if tc.shared {
				other = addAniTestSession(t, session, aniTestAppSessionID+"-other", "PccRuleId-2")
				other.Events = session.Events
				other.AppSessionContext.AscReqData.EvSubsc = &subscription
				other.EventUri = subscription.NotifUri
			}
			var patch models.Pcf_PolAuth_AppSessionContextUpdateDataPatch
			require.NoError(t, json.Unmarshal([]byte(tc.body), &patch))
			response := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(response)
			c.Set(gin.BodyBytesKey, []byte(tc.body))
			p.HandleModAppSessionContext(c, aniTestAppSessionID, *patch.AscReqData)
			require.Equal(t, tc.status, response.Code, response.Body.String())
			require.Len(t, policy.PolicyDecision.PccRules, 1, "unsubscribing must not delete media/PCC rules")
			if tc.removed {
				require.Nil(t, session.AppSessionContext.AscReqData.EvSubsc)
				require.Empty(t, session.Events)
				require.Empty(t, session.EventUri)
			} else {
				require.NotNil(t, session.AppSessionContext.AscReqData.EvSubsc)
				require.Contains(t, session.Events, models.Pcf_PolAuth_AfEvent_SUCCESSFUL_RESOURCES_ALLOCATION)
				if tc.name == "object" {
					require.Equal(t, "http://af.example/new", session.EventUri)
				} else {
					require.Equal(t, aniTestAfURL, session.EventUri)
				}
			}
			if tc.shared {
				require.Contains(t, other.Events, models.Pcf_PolAuth_AfEvent_SUCCESSFUL_RESOURCES_ALLOCATION)
				require.Contains(t, policy.PolicyDecision.PolicyCtrlReqTriggers,
					models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_SUCC_RES_ALLO)
				require.NotEmpty(t, policy.PolicyDecision.LastReqRuleData, "other AF still waits for ANI")
			}
			if tc.notify {
				select {
				case notification := <-notifications:
					decision := notification.SmPolicyDecision
					require.Contains(t, decision.PolicyCtrlReqTriggers, models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_SE_AMBR_CH)
					if tc.removed {
						require.NotContains(t, decision.PolicyCtrlReqTriggers,
							models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_SUCC_RES_ALLO)
						require.NotContains(t, decision.PolicyCtrlReqTriggers,
							models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_AN_INFO)
						require.Empty(t, decision.LastReqRuleData)
					}
				case <-time.After(3 * time.Second):
					t.Fatal("missing N7 subscription update")
				}
			}
		})
	}
}

// TS 29.514 §4.2.3.2: exceeding the subscribed guaranteed bandwidth rejects
// the PATCH, not the previously authorized media (free5gc/free5gc#1435).
func TestRejectedMediaReplacementPreservesPolicy(t *testing.T) {
	p, session := newAniTestSession(t, noNetLocSuppFeat, noNetLocSuppFeat)
	policy := session.SmPolicyData
	policy.PccRuleIdGenerator = 1
	policy.PackFiltMapToPccRuleId = make(map[string]string)
	ul, dl := 100.0, 100.0
	policy.RemainGbrUL, policy.RemainGbrDL = &ul, &dl
	media := &models.Pcf_PolAuth_MediaComponentRm{
		MedCompN: 1, MedType: models.Pcf_PolAuth_MediaType_AUDIO,
		MarBwUl: "80 Kbps", MirBwUl: "80 Kbps", MarBwDl: "80 Kbps", MirBwDl: "80 Kbps",
		MedSubComps: map[string]*models.Pcf_PolAuth_MediaSubComponentRm{
			"7": {FNum: 7, FDescs: []string{
				"permit in 17 from 10.60.0.1 to 10.100.200.50 5201",
				"permit out 17 from 10.100.200.50 5201 to 10.60.0.1",
			}},
		},
	}
	initial := transferMedCompRmToMedComp(media)
	flow := initial.MedSubComps["7"]
	rule, problem := handleMediaSubComponent(policy, initial, &flow, 1, nil)
	require.Nil(t, problem)
	require.Equal(t, 20.0, ul)
	require.Equal(t, 20.0, dl)
	session.AppSessionContext.AscReqData.MedComponents = map[string]models.Pcf_PolAuth_MediaComponent{"1": *initial}
	session.RelatedPccRuleIds = map[string]string{"1-7": rule.PccRuleId}
	session.PccRuleIdMapToCompId = map[string]string{rule.PccRuleId: "1-7"}
	before, err := json.Marshal(policy.PolicyDecision)
	require.NoError(t, err)
	ids := snapshotPolicyAuth(policy)

	for _, partial := range []bool{false, true} {
		if partial {
			// Each flow fits alone. Whichever is processed first, the next
			// one is rejected after a new PCC rule has already been staged.
			media.MarBwDl, media.MirBwDl = "80 Kbps", "80 Kbps"
			media.MedSubComps["8"] = &models.Pcf_PolAuth_MediaSubComponentRm{
				FNum: 8, FDescs: []string{
					"permit in 17 from 10.60.0.1 to 10.100.200.50 5202",
					"permit out 17 from 10.100.200.50 5202 to 10.60.0.1",
				},
			}
		} else {
			media.MarBwDl, media.MirBwDl = "120 Kbps", "120 Kbps"
		}
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		p.HandleModAppSessionContext(c, aniTestAppSessionID, models.Pcf_PolAuth_AppSessionContextUpdateData{
			MedComponents: map[string]*models.Pcf_PolAuth_MediaComponentRm{"1": media},
		})
		require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
		require.Contains(t, w.Body.String(), "REQUESTED_SERVICE_NOT_AUTHORIZED")
		after, err := json.Marshal(policy.PolicyDecision)
		require.NoError(t, err)
		require.JSONEq(t, string(before), string(after))
		require.Equal(t, ids, snapshotPolicyAuth(policy))
		require.Equal(t, 20.0, ul)
		require.Equal(t, 20.0, dl)
		require.Equal(t, *initial, session.AppSessionContext.AscReqData.MedComponents["1"])
		require.Equal(t, rule.PccRuleId, session.RelatedPccRuleIds["1-7"])
		require.Equal(t, "1-7", session.PccRuleIdMapToCompId[rule.PccRuleId])
		require.Len(t, policy.PackFiltMapToPccRuleId, len(rule.FlowInfos))
		for _, info := range rule.FlowInfos {
			require.Equal(t, rule.PccRuleId, policy.PackFiltMapToPccRuleId[info.PackFiltId])
		}
	}
}

func TestMediaCommitKeepsUnrelatedPolicyChanges(t *testing.T) {
	_, session := newAniTestSession(t, noNetLocSuppFeat, noNetLocSuppFeat)
	policy := session.SmPolicyData
	policy.PackFiltMapToPccRuleId = make(map[string]string)
	staged := stageMediaUpdate(session)
	staged.SmPolicyData.PolicyDecision.PccRules = map[string]*models.Pcf_SMPolCtrl_PccRule{
		"media": {PccRuleId: "media"},
	}
	// A different operation updates the same SM policy after staging.
	peer := &models.Pcf_SMPolCtrl_PccRule{PccRuleId: "peer"}
	policy.PolicyDecision.PccRules = map[string]*models.Pcf_SMPolCtrl_PccRule{"peer": peer}
	policy.PackFiltMapToPccRuleId["peer-filter"] = "peer"
	policy.TrafficInfluence = &pcf_context.TrafficInfluenceState{RuleSources: map[string]string{"derived": "peer"}}
	policy.PolicyDecision.PolicyCtrlReqTriggers = []models.Pcf_SMPolCtrl_PolicyControlRequestTrigger{
		models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_SUCC_RES_ALLO,
	}
	commitMediaUpdate(session, staged, nil, map[string]string{"1": "media"}, nil)
	require.Same(t, peer, policy.PolicyDecision.PccRules["peer"])
	require.Contains(t, policy.PolicyDecision.PccRules, "media")
	require.Equal(t, "peer", policy.PackFiltMapToPccRuleId["peer-filter"])
	require.NotNil(t, policy.TrafficInfluence)
	require.Equal(t, "peer", policy.TrafficInfluence.RuleSources["derived"])
	require.Contains(t, policy.PolicyDecision.PolicyCtrlReqTriggers,
		models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_SUCC_RES_ALLO)
}

func TestConcurrentMediaAndSubscriptionUpdates(t *testing.T) {
	p, session := newAniTestSession(t, noNetLocSuppFeat, noNetLocSuppFeat)
	policy := session.SmPolicyData
	policy.PccRuleIdGenerator = 1
	policy.PackFiltMapToPccRuleId = make(map[string]string)
	session.RelatedPccRuleIds = nil
	start := make(chan struct{})
	done := make(chan int, 3)
	for n := 1; n <= 2; n++ {
		go func() {
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			component := &models.Pcf_PolAuth_MediaComponentRm{
				MedCompN: int32(n), MedType: models.Pcf_PolAuth_MediaType_DATA,
				MedSubComps: map[string]*models.Pcf_PolAuth_MediaSubComponentRm{
					"1": {FNum: 1, FDescs: []string{fmt.Sprintf("permit in 17 from 10.60.0.1 to 10.100.200.50 %d", 5200+n)}},
				},
			}
			<-start
			p.HandleModAppSessionContext(c, aniTestAppSessionID, models.Pcf_PolAuth_AppSessionContextUpdateData{
				MedComponents: map[string]*models.Pcf_PolAuth_MediaComponentRm{strconv.Itoa(n): component},
			})
			done <- w.Code
		}()
	}
	event := models.Pcf_PolAuth_AfEvent_SUCCESSFUL_RESOURCES_ALLOCATION
	go func() {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		<-start
		p.HandleUpdateEventsSubscContext(c, aniTestAppSessionID, models.Pcf_PolAuth_EventsSubscReqData{
			Events:   []models.Pcf_PolAuth_AfEventSubscription{{Event: event}},
			NotifUri: "http://af.example/allocation",
		})
		done <- w.Code
	}()
	close(start)
	require.ElementsMatch(t, []int{200, 200, 201}, []int{<-done, <-done, <-done})
	require.Contains(t, session.Events, event)
	require.Len(t, policy.PolicyDecision.PccRules, 2)
	require.Len(t, policy.PackFiltMapToPccRuleId, 2)
	for _, key := range []string{"1-1", "2-1"} {
		id := session.RelatedPccRuleIds[key]
		require.NotNil(t, policy.PolicyDecision.PccRules[id])
		require.Equal(t, key, session.PccRuleIdMapToCompId[id])
	}
}

// createMediaTestSession creates an AF session with medComponents (JSON) on an SM policy without PCC
// rules.
func createMediaTestSession(t *testing.T, afAppID, medComponents string) (*Processor, *pcf_context.AppSessionData) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	const supi, address = "imsi-208930000000077", "10.60.0.77"
	pcfCtx := pcf_context.GetSelf()
	ue, err := pcfCtx.NewPCFUe(supi)
	require.NoError(t, err)
	t.Cleanup(func() { pcfCtx.UePool.Delete(supi) })
	ue.StoreSmPolicy(supi+"-1", &pcf_context.UeSmPolicyData{
		PcfUe:                  ue,
		AppSessions:            make(map[string]bool),
		PackFiltMapToPccRuleId: make(map[string]string),
		PolicyContext:          &models.Pcf_SMPolCtrl_SmPolicyContextData{PduSessionId: 1, Ipv4Address: address},
		PolicyDecision:         &models.Pcf_SMPolCtrl_SmPolicyDecision{},
		PccRuleIdGenerator:     1,
	})

	request := &models.Pcf_PolAuth_AppSessionContextReqData{UeIpv4: address, AfAppId: afAppID, SuppFeat: "0"}
	require.NoError(t, json.Unmarshal([]byte(medComponents), &request.MedComponents))
	p := &Processor{PCF: &modAppSessionTestPCF{ctx: pcfCtx}}
	_, location, problem := p.postAppSessCtxProcedure(&models.Pcf_PolAuth_AppSessionContext{AscReqData: request})
	require.Nil(t, problem)
	id := location[strings.LastIndex(location, "/")+1:]
	t.Cleanup(func() { pcfCtx.AppSessionPool.Delete(id) })
	session, ok := pcfCtx.AppSessionPool.Load(id)
	require.True(t, ok)
	return p, session.(*pcf_context.AppSessionData)
}

// testRemovedVideo is media component 1 (JSON), a video media line with port 0.
const testRemovedVideo = `"1":{"medCompN":1,"medType":"VIDEO","fStatus":"REMOVED"}`

// testAudioComponent is media component 2 for audio (JSON), with a media subcomponent for RTP and one
// for RTCP with rtcpStatus. An empty status is the same as none.
func testAudioComponent(fStatus, rtcpStatus string) string {
	return fmt.Sprintf(`"2":{"medCompN":2,"medType":"AUDIO","fStatus":%q,"marBwUl":"64 Kbps","marBwDl":"64 Kbps",`+
		`"medSubComps":{"1":{"fNum":1,"fDescs":["permit out 17 from 10.100.200.50 5200 to 10.60.0.77 5200"]},`+
		`"2":{"fNum":2,"flowUsage":"RTCP","fStatus":%q,`+
		`"fDescs":["permit out 17 from 10.100.200.50 5201 to 10.60.0.77 5201"]}}}`,
		fStatus, rtcpStatus)
}

// requireMediaRules checks that the media subcomponents keys, and no others, have a PCC rule with a flow and a
// maximum bit rate.
func requireMediaRules(t *testing.T, session *pcf_context.AppSessionData, keys ...string) {
	t.Helper()
	decision := session.SmPolicyData.PolicyDecision
	require.Len(t, decision.PccRules, len(keys))
	require.Len(t, session.RelatedPccRuleIds, len(keys))
	for _, key := range keys {
		rule := decision.PccRules[session.RelatedPccRuleIds[key]]
		require.NotNil(t, rule, key)
		require.Len(t, rule.FlowInfos, 1)
		require.Len(t, rule.RefQosData, 1)
		require.NotEmpty(t, decision.QosDecs[rule.RefQosData[0]].MaxbrDl)
	}
}

// TS 29.514 clause 5.6.3.12: a media component or subcomponent with fStatus REMOVED, e.g. for an SDP
// media line with port 0 (TS 29.513 table 7.2.3-1), has no service data flow and gets no PCC rule. The
// fStatus of a media subcomponent takes precedence over the one of its media component (clause 5.6.2.8).
func TestCreateAppSessionWithRemovedMedia(t *testing.T) {
	for name, tc := range map[string]struct {
		medComponents string
		rules         []string
	}{
		"component and subcomponent":  {testRemovedVideo + "," + testAudioComponent("ENABLED", "REMOVED"), []string{"2-1"}},
		"component, one flow enabled": {testRemovedVideo + "," + testAudioComponent("REMOVED", "ENABLED"), []string{"2-2"}},
		"all components":              {testRemovedVideo + "," + testAudioComponent("REMOVED", ""), nil},
	} {
		for _, afAppID := range []string{"", "app-test"} {
			t.Run(fmt.Sprintf("%s, afAppId %q", name, afAppID), func(t *testing.T) {
				_, session := createMediaTestSession(t, afAppID, "{"+tc.medComponents+"}")
				requireMediaRules(t, session, tc.rules...)
			})
		}
	}
}

// modifyMediaTestSession sends a PATCH with medComponents (JSON) for session.
func modifyMediaTestSession(t *testing.T, p *Processor, session *pcf_context.AppSessionData, medComponents string) {
	t.Helper()
	var update models.Pcf_PolAuth_AppSessionContextUpdateData
	require.NoError(t, json.Unmarshal([]byte(`{"medComponents":{`+medComponents+`}}`), &update))
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	p.HandleModAppSessionContext(c, session.AppSessionId, update)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
}

// A PATCH with fStatus REMOVED removes the PCC rules of the media component or subcomponent, also if
// it repeats the flow descriptions.
func TestModifyAppSessionRemovesMedia(t *testing.T) {
	for name, tc := range map[string]struct {
		component string
		rules     []string
	}{
		"component":                   {testAudioComponent("REMOVED", ""), nil},
		"component, one flow enabled": {testAudioComponent("REMOVED", "ENABLED"), []string{"2-2"}},
		"subcomponent":                {testAudioComponent("ENABLED", "REMOVED"), []string{"2-1"}},
	} {
		t.Run(name, func(t *testing.T) {
			p, session := createMediaTestSession(t, "", `{`+testAudioComponent("ENABLED", "ENABLED")+`}`)
			requireMediaRules(t, session, "2-1", "2-2")
			modifyMediaTestSession(t, p, session, tc.component)
			requireMediaRules(t, session, tc.rules...)
		})
	}
}

// A rejected SDP media line stays in all later offers and answers, so an AF repeats a removed media component
// in each PATCH. It has no PCC rule to remove, and that is nothing to warn about.
func TestModifyAppSessionRepeatsRemovedMedia(t *testing.T) {
	log := logger.PolicyAuthLog.Logger
	hooks := log.ReplaceHooks(make(logrus.LevelHooks))
	t.Cleanup(func() { log.ReplaceHooks(hooks) })
	hook := logrustest.NewLocal(log)

	medComponents := testRemovedVideo + "," + testAudioComponent("ENABLED", "REMOVED")
	p, session := createMediaTestSession(t, "", "{"+medComponents+"}")
	for range 2 {
		modifyMediaTestSession(t, p, session, medComponents)
		requireMediaRules(t, session, "2-1")
	}
	for _, entry := range hook.AllEntries() {
		require.NotContains(t, entry.Message, "can't find the pccRuleId")
	}
}
