package processor

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/h2non/gock"
	"github.com/mohae/deepcopy"
	"github.com/stretchr/testify/require"

	"github.com/free5gc/openapi"
	"github.com/free5gc/openapi/models"
	pcf_context "github.com/free5gc/pcf/internal/context"
)

// smPolicyUpdateState is what an SM policy update request may change in the SM policy.
type smPolicyUpdateState struct {
	context          models.Pcf_SMPolCtrl_SmPolicyContextData
	decision         models.Pcf_SMPolCtrl_SmPolicyDecision
	packFiltIdGen    int32
	pccRuleIdGen     int32
	packFiltToRule   map[string]string
	remainGbrUL      float64
	remainGbrDL      float64
	relatedPccRuleId map[string]string
}

func smPolicyUpdateStateOf(smPolicy *pcf_context.UeSmPolicyData,
	appSession *pcf_context.AppSessionData,
) smPolicyUpdateState {
	return smPolicyUpdateState{
		context:          *deepcopy.Copy(smPolicy.PolicyContext).(*models.Pcf_SMPolCtrl_SmPolicyContextData),
		decision:         *deepcopy.Copy(smPolicy.PolicyDecision).(*models.Pcf_SMPolCtrl_SmPolicyDecision),
		packFiltIdGen:    smPolicy.PackFiltIdGenerator,
		pccRuleIdGen:     smPolicy.PccRuleIdGenerator,
		packFiltToRule:   deepcopy.Copy(smPolicy.PackFiltMapToPccRuleId).(map[string]string),
		remainGbrUL:      *smPolicy.RemainGbrUL,
		remainGbrDL:      *smPolicy.RemainGbrDL,
		relatedPccRuleId: deepcopy.Copy(appSession.RelatedPccRuleIds).(map[string]string),
	}
}

// newUpdateAtomicTestSession returns an SM policy with a session rule and a GBR PCC rule, bound to
// an AF session subscribed to PLMN_CHG and ACCESS_TYPE_CHANGE.
func newUpdateAtomicTestSession(t *testing.T) (*Processor, *pcf_context.UeSmPolicyData,
	*pcf_context.AppSessionData,
) {
	t.Helper()
	p, appSession := newAniTestSession(t, netLocSuppFeat, netLocSuppFeat)
	smPolicy := appSession.SmPolicyData
	smPolicy.PolicyContext.ServingNetwork = &models.PlmnIdNid{Mcc: "208", Mnc: "93"}
	smPolicy.PolicyContext.AccessType = models.AccessType_3_GPP_ACCESS
	smPolicy.PolicyContext.SubsSessAmbr = &models.Ambr{Uplink: "100 Mbps", Downlink: "100 Mbps"}
	smPolicy.PolicyDecision.SessRules = map[string]*models.Pcf_SMPolCtrl_SessionRule{
		"SessRuleId-1": {
			SessRuleId:   "SessRuleId-1",
			AuthSessAmbr: &models.Ambr{Uplink: "100 Mbps", Downlink: "100 Mbps"},
		},
	}
	smPolicy.PolicyDecision.PccRules = map[string]*models.Pcf_SMPolCtrl_PccRule{
		"PccRuleId-1": {
			PccRuleId:  "PccRuleId-1",
			Precedence: 100,
			FlowInfos:  []models.Pcf_SMPolCtrl_FlowInformation{{PackFiltId: "PackFiltId-0"}},
			RefQosData: []string{"QosId-1"},
		},
	}
	smPolicy.PolicyDecision.QosDecs = map[string]*models.Pcf_SMPolCtrl_QosData{
		"QosId-1": {QosId: "QosId-1", Var5qi: 1, GbrUl: "1 Mbps", GbrDl: "1 Mbps"},
	}
	smPolicy.PackFiltIdGenerator = 1
	smPolicy.PccRuleIdGenerator = 2
	smPolicy.PackFiltMapToPccRuleId = map[string]string{"PackFiltId-0": "PccRuleId-1"}
	remainUL, remainDL := 4096.0, 4096.0 // Kbps, i.e. 4 Mbps
	smPolicy.RemainGbrUL, smPolicy.RemainGbrDL = &remainUL, &remainDL

	appSession.Events = map[models.Pcf_PolAuth_AfEvent]models.Pcf_PolAuth_AfNotifMethod{
		models.Pcf_PolAuth_AfEvent_PLMN_CHG:           models.Pcf_PolAuth_AfNotifMethod_EVENT_DETECTION,
		models.Pcf_PolAuth_AfEvent_ACCESS_TYPE_CHANGE: models.Pcf_PolAuth_AfNotifMethod_EVENT_DETECTION,
	}
	appSession.EventUri = aniTestAfURL
	return p, smPolicy, appSession
}

// interceptAfNotifications mocks one event notification to the AF: gock.IsDone tells whether it
// was sent.
func interceptAfNotifications(t *testing.T) {
	t.Helper()
	openapi.InterceptInnerHttp2Client(t, false)
	t.Cleanup(gock.Off)
	gock.New(aniTestAfURL).Post("/notify").Reply(http.StatusNoContent)
}

func updateSmPolicy(p *Processor, request models.Pcf_SMPolCtrl_SmPolicyUpdateContextData) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	p.HandleUpdateSmPolicyContextRequest(c, aniTestSmPolicyID, request)
	return w
}

func requireProblemCause(t *testing.T, w *httptest.ResponseRecorder, status int, cause string) {
	t.Helper()
	require.Equal(t, status, w.Code, w.Body.String())
	var problem models.ProblemDetails
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &problem))
	require.Equal(t, cause, problem.Cause)
}

// TS 29.512 clause 4.2.4.2: a rejected SM policy update leaves the SM policy unchanged and is not
// notified to the AF, whichever policy control request trigger of the request is erroneous.
func TestUpdateSmPolicyRejectedTriggersLeavePolicyUnchanged(t *testing.T) {
	newPlmn := &models.PlmnIdNid{Mcc: "466", Mnc: "92"}
	newAmbr := &models.Ambr{Uplink: "200 Mbps", Downlink: "200 Mbps"}
	const (
		plmnCh   = models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_PLMN_CH
		seAmbrCh = models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_SE_AMBR_CH
		acTyCh   = models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_AC_TY_CH
		resMoRe  = models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_RES_MO_RE
		ueTzCh   = models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_UE_TZ_CH
	)
	testCases := []struct {
		name    string
		request models.Pcf_SMPolCtrl_SmPolicyUpdateContextData
		status  int
		cause   string
	}{
		{
			name: "valid PLMN_CH then SE_AMBR_CH without subsSessAmbr",
			request: models.Pcf_SMPolCtrl_SmPolicyUpdateContextData{
				RepPolicyCtrlReqTriggers: []models.Pcf_SMPolCtrl_PolicyControlRequestTrigger{plmnCh, seAmbrCh},
				ServingNetwork:           newPlmn,
			},
			status: http.StatusBadRequest,
			cause:  "ERROR_TRIGGER_EVENT",
		},
		{
			name: "SE_AMBR_CH without subsSessAmbr then valid PLMN_CH",
			request: models.Pcf_SMPolCtrl_SmPolicyUpdateContextData{
				RepPolicyCtrlReqTriggers: []models.Pcf_SMPolCtrl_PolicyControlRequestTrigger{seAmbrCh, plmnCh},
				ServingNetwork:           newPlmn,
			},
			status: http.StatusBadRequest,
			cause:  "ERROR_TRIGGER_EVENT",
		},
		{
			name: "valid SE_AMBR_CH then PLMN_CH without servingNetwork",
			request: models.Pcf_SMPolCtrl_SmPolicyUpdateContextData{
				RepPolicyCtrlReqTriggers: []models.Pcf_SMPolCtrl_PolicyControlRequestTrigger{seAmbrCh, plmnCh},
				SubsSessAmbr:             newAmbr,
			},
			status: http.StatusBadRequest,
			cause:  "ERROR_TRIGGER_EVENT",
		},
		{
			name: "valid AC_TY_CH then RES_MO_RE exceeding the remaining GBR",
			request: models.Pcf_SMPolCtrl_SmPolicyUpdateContextData{
				RepPolicyCtrlReqTriggers: []models.Pcf_SMPolCtrl_PolicyControlRequestTrigger{acTyCh, resMoRe},
				AccessType:               models.AccessType_NON_3_GPP_ACCESS,
				UeInitResReq: &models.Pcf_SMPolCtrl_UeInitiatedResourceRequest{
					RuleOp:       models.Pcf_SMPolCtrl_RuleOperation_CREATE_PCC_RULE,
					Precedence:   50,
					PackFiltInfo: []models.Pcf_SMPolCtrl_PacketFilterInfo{{PackFiltCont: "permit out ip from any to any"}},
					ReqQos:       &models.Pcf_SMPolCtrl_RequestedQos{Var5qi: 1, GbrUl: "1 Mbps", GbrDl: "1 Gbps"},
				},
			},
			status: http.StatusForbidden,
			cause:  "ERROR_TRAFFIC_MAPPING_INFO_REJECTED",
		},
		{
			name: "RES_MO_RE modifying the GBR beyond the remaining GBR",
			request: models.Pcf_SMPolCtrl_SmPolicyUpdateContextData{
				RepPolicyCtrlReqTriggers: []models.Pcf_SMPolCtrl_PolicyControlRequestTrigger{resMoRe},
				UeInitResReq: &models.Pcf_SMPolCtrl_UeInitiatedResourceRequest{
					PccRuleId:  "PccRuleId-1",
					RuleOp:     models.Pcf_SMPolCtrl_RuleOperation_MODIFY_PCC_RULE_WITHOUT_MODIFY_PACKET_FILTERS,
					Precedence: 10,
					// DL fits in the remaining GBR, UL does not
					ReqQos: &models.Pcf_SMPolCtrl_RequestedQos{Var5qi: 1, GbrUl: "1 Gbps", GbrDl: "2 Mbps"},
				},
			},
			status: http.StatusForbidden,
			cause:  "ERROR_TRAFFIC_MAPPING_INFO_REJECTED",
		},
		{
			name: "valid RES_MO_RE deleting a PCC rule then UE_TZ_CH without ueTimeZone",
			request: models.Pcf_SMPolCtrl_SmPolicyUpdateContextData{
				RepPolicyCtrlReqTriggers: []models.Pcf_SMPolCtrl_PolicyControlRequestTrigger{resMoRe, ueTzCh},
				UeInitResReq: &models.Pcf_SMPolCtrl_UeInitiatedResourceRequest{
					PccRuleId: "PccRuleId-1",
					RuleOp:    models.Pcf_SMPolCtrl_RuleOperation_DELETE_PCC_RULE,
				},
			},
			status: http.StatusBadRequest,
			cause:  "ERROR_TRIGGER_EVENT",
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			p, smPolicy, appSession := newUpdateAtomicTestSession(t)
			interceptAfNotifications(t)
			before := smPolicyUpdateStateOf(smPolicy, appSession)

			w := updateSmPolicy(p, tc.request)

			requireProblemCause(t, w, tc.status, tc.cause)
			require.Equal(t, before, smPolicyUpdateStateOf(smPolicy, appSession))
			require.False(t, gock.IsDone(), "the AF must not be notified of a rejected update")
		})
	}
}

// The same triggers, all valid: the update is applied and notified to the AF.
func TestUpdateSmPolicyValidTriggersApplied(t *testing.T) {
	p, smPolicy, appSession := newUpdateAtomicTestSession(t)
	interceptAfNotifications(t)
	newPlmn := &models.PlmnIdNid{Mcc: "466", Mnc: "92"}
	newAmbr := &models.Ambr{Uplink: "200 Mbps", Downlink: "200 Mbps"}

	w := updateSmPolicy(p, models.Pcf_SMPolCtrl_SmPolicyUpdateContextData{
		RepPolicyCtrlReqTriggers: []models.Pcf_SMPolCtrl_PolicyControlRequestTrigger{
			models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_PLMN_CH,
			models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_SE_AMBR_CH,
		},
		ServingNetwork: newPlmn,
		SubsSessAmbr:   newAmbr,
	})

	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.True(t, gock.IsDone(), "expected a PLMN_CHG notification to the AF")
	require.Equal(t, newPlmn, smPolicy.PolicyContext.ServingNetwork)
	require.Equal(t, newAmbr, smPolicy.PolicyContext.SubsSessAmbr)
	require.Equal(t, *newAmbr, *smPolicy.PolicyDecision.SessRules["SessRuleId-1"].AuthSessAmbr)
	var updated models.Pcf_SMPolCtrl_SmPolicyDecision
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &updated))
	require.Equal(t, *newAmbr, *updated.SessRules["SessRuleId-1"].AuthSessAmbr,
		"the response carries the updated policies")
	require.Equal(t, map[string]string{"1": "PccRuleId-1"}, appSession.RelatedPccRuleIds)
}

// A PCC rule removed by an accepted update is no longer referred to by its AF session.
func TestUpdateSmPolicyDeletedPccRuleUnlinkedFromAppSession(t *testing.T) {
	p, smPolicy, appSession := newUpdateAtomicTestSession(t)
	interceptAfNotifications(t)
	remainDL := *smPolicy.RemainGbrDL

	w := updateSmPolicy(p, models.Pcf_SMPolCtrl_SmPolicyUpdateContextData{
		RepPolicyCtrlReqTriggers: []models.Pcf_SMPolCtrl_PolicyControlRequestTrigger{
			models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_RES_MO_RE,
		},
		UeInitResReq: &models.Pcf_SMPolCtrl_UeInitiatedResourceRequest{
			PccRuleId: "PccRuleId-1",
			RuleOp:    models.Pcf_SMPolCtrl_RuleOperation_DELETE_PCC_RULE,
		},
	})

	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.NotContains(t, smPolicy.PolicyDecision.PccRules, "PccRuleId-1")
	require.Empty(t, smPolicy.PackFiltMapToPccRuleId)
	require.Equal(t, remainDL+1024, *smPolicy.RemainGbrDL, "the GBR of the removed rule is released")
	require.Nil(t, appSession.RelatedPccRuleIds)
}

// The PCC rule reports of a rejected SM policy update are handled all the same (TS 29.512 clause
// 4.2.4.15): the failed PCC rule is removed and notified to the AF, while the rejected policy
// control request trigger changes nothing.
func TestUpdateSmPolicyRejectedTriggersRuleReportsHandled(t *testing.T) {
	openapi.InterceptInnerHttp2Client(t, false)
	gock.Flush()
	t.Cleanup(gock.Off)
	p, smPolicy, appSession := newRuleReportTestPCF(t)
	af := interceptAfRequests(t)
	contextBefore := *deepcopy.Copy(smPolicy.PolicyContext).(*models.Pcf_SMPolCtrl_SmPolicyContextData)

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	p.HandleUpdateSmPolicyContextRequest(c, ruleReportPolicyID, models.Pcf_SMPolCtrl_SmPolicyUpdateContextData{
		RepPolicyCtrlReqTriggers: []models.Pcf_SMPolCtrl_PolicyControlRequestTrigger{
			models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_PLMN_CH, // without servingNetwork
		},
		RuleReports: []models.Pcf_SMPolCtrl_RuleReport{inactiveRuleReport(ruleReportPccRule)},
	})

	requireProblemCause(t, w, http.StatusBadRequest, "ERROR_TRIGGER_EVENT")
	require.Equal(t, contextBefore, *smPolicy.PolicyContext)
	require.Equal(t, []string{"/notify/notify", "/terminate"}, af.received())
	require.Equal(t, []models.Pcf_PolAuth_ResourcesAllocationInfo{{
		McResourcStatus: models.Pcf_PolAuth_MediaComponentResourcesStatus_INACTIVE,
		Flows:           []models.Pcf_PolAuth_Flows{{MedCompN: 1}},
	}}, af.notification.FailedResourcAllocReports)
	require.NotContains(t, smPolicy.PolicyDecision.PccRules, ruleReportPccRule)
	require.Empty(t, appSession.PccRuleIdMapToCompId)
}

// An influence data notification removing PCC rules while an SM policy update is staged waits for
// the update to be committed: the update does not restore the removed PCC rules.
func TestInfluenceNotificationWaitsForStagedSmPolicyUpdate(t *testing.T) {
	processor, policy := newTrafficInfluenceTestProcessor(t)
	removed := trafficInfluenceGeneratedIDs(policy, "first")
	require.NotEmpty(t, removed)

	// An SM policy update between staging and commit, as in HandleUpdateSmPolicyContextRequest
	policy.ReportsMu.Lock()
	staged := policy.StageUpdate()

	notified := make(chan int)
	go func() {
		response := httptest.NewRecorder()
		ctx, _ := gin.CreateTestContext(response)
		processor.HandleInfluenceDataUpdateNotify(ctx, "imsi-test", "1",
			[]models.Udr_DR_TrafficInfluDataNotif{{ResUri: "/influenceData/first"}})
		ctx.Writer.WriteHeaderNow()
		notified <- response.Code
	}()
	select {
	case <-notified:
		t.Fatal("the influence data notification did not wait for the staged SM policy update")
	case <-time.After(100 * time.Millisecond):
	}

	policy.CommitUpdate(staged, true)
	policy.ReportsMu.Unlock()
	select {
	case code := <-notified:
		require.Equal(t, http.StatusNoContent, code)
	case <-time.After(2 * time.Second):
		t.Fatal("the influence data notification is blocked after the SM policy update")
	}
	for _, id := range removed {
		require.NotContains(t, policy.PolicyDecision.PccRules, id)
	}
	require.Empty(t, trafficInfluenceGeneratedIDs(policy, "first"))
}

// An SM policy update and an influence data notification handled concurrently both take effect,
// whichever is committed first. Run with -race.
func TestSmPolicyUpdateConcurrentWithInfluenceNotification(t *testing.T) {
	newAmbr := models.Ambr{Uplink: "200 Mbps", Downlink: "200 Mbps"}
	for range 50 {
		processor, policy := newTrafficInfluenceTestProcessor(t)
		policy.PolicyContext.PduSessionId = 1
		policy.PolicyDecision.SessRules = map[string]*models.Pcf_SMPolCtrl_SessionRule{
			"SessRuleId-1": {
				SessRuleId:   "SessRuleId-1",
				AuthSessAmbr: &models.Ambr{Uplink: "100 Mbps", Downlink: "100 Mbps"},
			},
		}
		removed := trafficInfluenceGeneratedIDs(policy, "first")

		var wg sync.WaitGroup
		var updateCode, notifyCode int
		start := make(chan struct{})
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			processor.HandleUpdateSmPolicyContextRequest(c, "imsi-test-1",
				models.Pcf_SMPolCtrl_SmPolicyUpdateContextData{
					RepPolicyCtrlReqTriggers: []models.Pcf_SMPolCtrl_PolicyControlRequestTrigger{
						models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_SE_AMBR_CH,
					},
					SubsSessAmbr: &newAmbr,
				})
			updateCode = w.Code
		}()
		go func() {
			defer wg.Done()
			<-start
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			processor.HandleInfluenceDataUpdateNotify(c, "imsi-test", "1",
				[]models.Udr_DR_TrafficInfluDataNotif{{ResUri: "/influenceData/first"}})
			c.Writer.WriteHeaderNow()
			notifyCode = w.Code
		}()
		close(start)
		wg.Wait()

		require.Equal(t, http.StatusOK, updateCode)
		require.Equal(t, http.StatusNoContent, notifyCode)
		require.Equal(t, newAmbr, *policy.PolicyDecision.SessRules["SessRuleId-1"].AuthSessAmbr)
		for _, id := range removed {
			require.NotContains(t, policy.PolicyDecision.PccRules, id)
		}
	}
}

// An update that does not change the policy decision leaves it as it is now, changes made
// meanwhile included; one that changes it never takes the identifier generators back.
func TestCommitUpdateKeepsConcurrentChanges(t *testing.T) {
	_, policy := newTrafficInfluenceTestProcessor(t)
	staged := policy.StageUpdate()
	staged.PolicyContext.UeTimeZone = "+08:00"

	// Changes made meanwhile by another procedure
	added := &models.Pcf_SMPolCtrl_PccRule{PccRuleId: "PccRuleId-99"}
	policy.PolicyDecision.PccRules[added.PccRuleId] = added
	policy.PccRuleIdGenerator += 5
	generator := policy.PccRuleIdGenerator

	policy.CommitUpdate(staged, false)
	require.Equal(t, "+08:00", policy.PolicyContext.UeTimeZone)
	require.Same(t, added, policy.PolicyDecision.PccRules[added.PccRuleId])
	require.Equal(t, generator, policy.PccRuleIdGenerator)

	staged.PccRuleIdGenerator++
	policy.CommitUpdate(staged, true)
	require.Equal(t, generator, policy.PccRuleIdGenerator, "an identifier generator went back")
}

// An SM policy update of the SMF and a media update of the AF handled concurrently both take
// effect, whichever is committed first. Run with -race.
func TestSmPolicyUpdateConcurrentWithMediaUpdate(t *testing.T) {
	newAmbr := models.Ambr{Uplink: "200 Mbps", Downlink: "200 Mbps"}
	for range 50 {
		p, policy, appSession := newUpdateAtomicTestSession(t)
		appSession.RelatedPccRuleIds = nil
		appSession.Events = nil

		var updateCode, mediaCode int
		var wg sync.WaitGroup
		start := make(chan struct{})
		wg.Go(func() {
			<-start
			updateCode = updateSmPolicy(p, models.Pcf_SMPolCtrl_SmPolicyUpdateContextData{
				RepPolicyCtrlReqTriggers: []models.Pcf_SMPolCtrl_PolicyControlRequestTrigger{
					models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_SE_AMBR_CH,
				},
				SubsSessAmbr: &newAmbr,
			}).Code
		})
		wg.Go(func() {
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			<-start
			p.HandleModAppSessionContext(c, aniTestAppSessionID, models.Pcf_PolAuth_AppSessionContextUpdateData{
				MedComponents: map[string]*models.Pcf_PolAuth_MediaComponentRm{"1": {
					MedCompN: 1, MedType: models.Pcf_PolAuth_MediaType_DATA,
					MedSubComps: map[string]*models.Pcf_PolAuth_MediaSubComponentRm{
						"1": {FNum: 1, FDescs: []string{"permit in 17 from 10.60.0.1 to 10.100.200.50 5201"}},
					},
				}},
			})
			mediaCode = w.Code
		})
		close(start)
		wg.Wait()

		require.Equal(t, http.StatusOK, updateCode)
		require.Equal(t, http.StatusOK, mediaCode)
		require.Equal(t, newAmbr, *policy.PolicyDecision.SessRules["SessRuleId-1"].AuthSessAmbr)
		require.Contains(t, policy.PolicyDecision.PccRules, "PccRuleId-1")
		require.NotEmpty(t, appSession.RelatedPccRuleIds["1-1"])
		require.Contains(t, policy.PolicyDecision.PccRules, appSession.RelatedPccRuleIds["1-1"])
	}
}
