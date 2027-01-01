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
)

func TestSMPolicyUpdateQncSharedRule(t *testing.T) {
	openapi.InterceptInnerHttp2Client(t, false)
	gock.Flush()
	t.Cleanup(gock.Off)
	p, _, session := newRuleReportTestPCF(t, "shared", "unaffected")
	session.Events[models.Pcf_PolAuth_AfEvent_QOS_NOTIF] = models.Pcf_PolAuth_AfNotifMethod_EVENT_DETECTION
	session.RelatedPccRuleIds = map[string]string{"5-2": "shared", "5-7": "shared", "5-9": "unaffected"}
	session.PccRuleIdMapToCompId = reverseStringMap(session.RelatedPccRuleIds)
	af := interceptAfRequests(t)

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	p.HandleUpdateSmPolicyContextRequest(c, ruleReportPolicyID, models.Pcf_SMPolCtrl_SmPolicyUpdateContextData{
		RepPolicyCtrlReqTriggers: []models.Pcf_SMPolCtrl_PolicyControlRequestTrigger{
			models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_QOS_NOTIF,
		},
		QncReports: []models.Pcf_SMPolCtrl_QosNotificationControlInfo{
			{NotifType: "NOT_GUARANTEED", RefPccRuleIds: []string{"shared"}},
		},
	})

	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.Equal(t, []string{"/notify/notify"}, af.received())
	require.Equal(t, []models.Pcf_PolAuth_QosNotificationControlInfo{
		{NotifType: "NOT_GUARANTEED", Flows: []models.Pcf_PolAuth_Flows{{MedCompN: 5, FNums: []int32{2, 7}}}},
	}, af.notification.QncReports)
}
