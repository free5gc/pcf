package processor

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"

	"github.com/free5gc/openapi/models"
	pcf_context "github.com/free5gc/pcf/internal/context"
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
	for _, invalid := range []string{"", "permit inward ip from any to assigned", "permit in 17 from"} {
		_, _, err := flowDescFromN5toN7(invalid)
		require.Error(t, err)
	}
}
