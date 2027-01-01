package processor

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/h2non/gock"
	"github.com/stretchr/testify/require"

	"github.com/free5gc/openapi"
	"github.com/free5gc/openapi/models"
)

func TestSMPolicyUpdateQncComponentZeroJSON(t *testing.T) {
	openapi.InterceptInnerHttp2Client(t, false)
	gock.Flush()
	t.Cleanup(gock.Off)
	p, _, session := newRuleReportTestPCF(t, "whole", "sub", "other")
	session.Events[models.Pcf_PolAuth_AfEvent_QOS_NOTIF] = models.Pcf_PolAuth_AfNotifMethod_EVENT_DETECTION
	session.RelatedPccRuleIds = map[string]string{"0": "whole", "0-7": "sub", "3": "other"}
	session.PccRuleIdMapToCompId = reverseStringMap(session.RelatedPccRuleIds)

	var callback struct {
		Reports json.RawMessage `json:"qncReports"`
		Events  json.RawMessage `json:"evNotifs"`
	}
	gock.New(ruleReportAfURL).Post("/notify/notify").
		AddMatcher(func(req *http.Request, _ *gock.Request) (bool, error) {
			return true, json.NewDecoder(req.Body).Decode(&callback)
		}).Reply(http.StatusNoContent)

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	p.HandleUpdateSmPolicyContextRequest(c, ruleReportPolicyID, models.Pcf_SMPolCtrl_SmPolicyUpdateContextData{
		RepPolicyCtrlReqTriggers: []models.Pcf_SMPolCtrl_PolicyControlRequestTrigger{
			models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_QOS_NOTIF,
		},
		QncReports: []models.Pcf_SMPolCtrl_QosNotificationControlInfo{
			{NotifType: "NOT_GUARANTEED", RefPccRuleIds: []string{"whole"}},
			{NotifType: "GUARANTEED", RefPccRuleIds: []string{"sub", "other"}},
		},
	})

	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.JSONEq(t, `[{"event":"QOS_NOTIF"}]`, string(callback.Events))
	require.JSONEq(t, `[
		{"notifType":"NOT_GUARANTEED","flows":[{"medCompN":0}]},
		{"notifType":"GUARANTEED","flows":[{"medCompN":0,"fNums":[7]},{"medCompN":3}]}
	]`, string(callback.Reports))
}
