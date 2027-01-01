package processor

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/h2non/gock"
	"github.com/stretchr/testify/require"

	"github.com/free5gc/openapi"
	"github.com/free5gc/openapi/models"
	pcf_context "github.com/free5gc/pcf/internal/context"
)

func TestSMPolicyUpdateQncReports(t *testing.T) {
	openapi.InterceptInnerHttp2Client(t, false)
	gock.Flush()
	t.Cleanup(gock.Off)
	p, _, session := newRuleReportTestPCF(t, "whole", "audio", "video")
	session.Events[models.Pcf_PolAuth_AfEvent_QOS_NOTIF] = models.Pcf_PolAuth_AfNotifMethod_EVENT_DETECTION
	session.PccRuleIdMapToCompId = map[string]string{"whole": "1", "audio": "5-2", "video": "5-7"}
	session.RelatedPccRuleIds = reverseStringMap(session.PccRuleIdMapToCompId)
	af := interceptAfRequests(t)

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	p.HandleUpdateSmPolicyContextRequest(c, ruleReportPolicyID, models.Pcf_SMPolCtrl_SmPolicyUpdateContextData{
		RepPolicyCtrlReqTriggers: []models.Pcf_SMPolCtrl_PolicyControlRequestTrigger{
			models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_QOS_NOTIF,
		},
		QncReports: []models.Pcf_SMPolCtrl_QosNotificationControlInfo{
			{NotifType: "NOT_GUARANTEED", RefPccRuleIds: []string{"audio", "other", "video", "audio", "whole"}},
			{NotifType: "GUARANTEED", RefPccRuleIds: []string{"other"}},
			{NotifType: "GUARANTEED", RefPccRuleIds: []string{"video"}},
		},
	})

	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.Equal(t, []string{"/notify/notify"}, af.received())
	require.Equal(t, []models.Pcf_PolAuth_AfEventNotification{{Event: "QOS_NOTIF"}}, af.notification.EvNotifs)
	require.Equal(t, []models.Pcf_PolAuth_QosNotificationControlInfo{
		{NotifType: "NOT_GUARANTEED", Flows: []models.Pcf_PolAuth_Flows{{MedCompN: 5, FNums: []int32{2, 7}}, {MedCompN: 1}}},
		{NotifType: "GUARANTEED", Flows: []models.Pcf_PolAuth_Flows{{MedCompN: 5, FNums: []int32{7}}}},
	}, af.notification.QncReports)
}

func TestQncReportsFilteredPerSession(t *testing.T) {
	p, policy, session := newRuleReportTestPCF(t, "first")
	session.Events[models.Pcf_PolAuth_AfEvent_QOS_NOTIF] = models.Pcf_PolAuth_AfNotifMethod_EVENT_DETECTION
	other := &pcf_context.AppSessionData{
		AppSessionId:         "other-qnc-session",
		Events:               session.Events,
		PccRuleIdMapToCompId: map[string]string{"second": "8-3", "app": "appID-example", "bad": "2-x"},
	}
	policy.AppSessions[other.AppSessionId] = true
	p.Context().AppSessionPool.Store(other.AppSessionId, other)
	t.Cleanup(func() { p.Context().AppSessionPool.Delete(other.AppSessionId) })
	policy.ReportsMu.Lock()
	defer policy.ReportsMu.Unlock()
	notification := models.Pcf_PolAuth_EventsNotification{
		EvNotifs: []models.Pcf_PolAuth_AfEventNotification{{Event: "QOS_NOTIF"}},
	}
	reports := []models.Pcf_SMPolCtrl_QosNotificationControlInfo{
		{NotifType: "GUARANTEED", RefPccRuleIds: []string{"first", "app", "bad"}},
	}
	got := p.smPolicyRelatedAppSessionNotifications(policy, notification, nil, reports, nil, nil)
	require.Len(t, got, 1)
	require.Same(t, session, got[0].appSession)
	reports[0].RefPccRuleIds = []string{"first", "second"}
	got = p.smPolicyRelatedAppSessionNotifications(policy, notification, nil, reports, nil, nil)
	require.Len(t, got, 2)
	for _, n := range got {
		require.Len(t, n.notification.QncReports, 1)
		want := models.Pcf_PolAuth_Flows{MedCompN: 1}
		if n.appSession == other {
			want = models.Pcf_PolAuth_Flows{MedCompN: 8, FNums: []int32{3}}
		}
		require.Equal(t, []models.Pcf_PolAuth_Flows{want}, n.notification.QncReports[0].Flows)
	}
}
