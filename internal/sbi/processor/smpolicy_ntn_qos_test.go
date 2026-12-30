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

func TestIsNtnSlice(t *testing.T) {
	ntnSlice := &models.Snssai{Sst: ntnSliceSst, Sd: ntnSliceSd}

	testCases := []struct {
		name  string
		slice *models.Snssai
		dnn   string
		want  bool
	}{
		{"ntn slice and dnn", ntnSlice, ntnSliceDnn, true},
		{"ntn slice, non-ntn dnn", ntnSlice, "internet", false},
		{"non-ntn slice, ntn dnn", &models.Snssai{Sst: 1}, ntnSliceDnn, false},
		{"nil slice", nil, ntnSliceDnn, false},
		{"different sd", &models.Snssai{Sst: ntnSliceSst, Sd: "ffffff"}, ntnSliceDnn, false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isNtnSlice(tc.slice, tc.dnn); got != tc.want {
				t.Errorf("isNtnSlice(%+v, %q) = %v, want %v", tc.slice, tc.dnn, got, tc.want)
			}
		})
	}
}

func TestNeedsNtnDefault5Qi(t *testing.T) {
	ntnSlice := &models.Snssai{Sst: ntnSliceSst, Sd: ntnSliceSd}
	otherSlice := &models.Snssai{Sst: 1}

	testCases := []struct {
		name     string
		slice    *models.Snssai
		dnn      string
		backhaul models.SatelliteBackhaulCategory
		want     bool
	}{
		{"geo backhaul on a regular slice", otherSlice, "internet", models.SatelliteBackhaulCategory_GEO, true},
		{"geo backhaul without slice info", nil, "", models.SatelliteBackhaulCategory_GEO, true},
		{"ntn slice without backhaul info", ntnSlice, ntnSliceDnn, "", true},
		{"ntn slice on non-satellite backhaul", ntnSlice, ntnSliceDnn, models.SatelliteBackhaulCategory_NON_SATELLITE, true},
		{"leo backhaul keeps the subscribed default", otherSlice, "internet", models.SatelliteBackhaulCategory_LEO, false},
		{"meo backhaul keeps the subscribed default", otherSlice, "internet", models.SatelliteBackhaulCategory_MEO, false},
		{
			"other satellite keeps the subscribed default", otherSlice, "internet",
			models.SatelliteBackhaulCategory_OTHER_SAT, false,
		},
		{
			"non-satellite backhaul on a regular slice", otherSlice, "internet",
			models.SatelliteBackhaulCategory_NON_SATELLITE, false,
		},
		{"nothing reported", otherSlice, "internet", "", false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			if got := needsNtnDefault5Qi(tc.slice, tc.dnn, tc.backhaul); got != tc.want {
				t.Errorf("needsNtnDefault5Qi(%+v, %q, %q) = %v, want %v", tc.slice, tc.dnn, tc.backhaul, got, tc.want)
			}
		})
	}
}

// SatBackhaulCategoryChg is feature 53: bit 52 of the supported features (TS 29.571 clause 5.2.2).
const satFeat = "10000000003fff"

func TestSatBackhaulCategoryChgSupported(t *testing.T) {
	require.True(t, satBackhaulCategoryChgSupported(satFeat))
	require.True(t, satBackhaulCategoryChgSupported("10000000000000"))
	require.False(t, satBackhaulCategoryChgSupported("3fff"))
	require.False(t, satBackhaulCategoryChgSupported("0"))
	require.False(t, satBackhaulCategoryChgSupported(""))
	require.False(t, satBackhaulCategoryChgSupported("zz"))
}

func TestArmSatBackhaulCategoryChg(t *testing.T) {
	sat := models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_SAT_CATEGORY_CHG

	armed := &models.Pcf_SMPolCtrl_SmPolicyDecision{SuppFeat: satFeat}
	armSatBackhaulCategoryChg(armed)
	armSatBackhaulCategoryChg(armed) // not provisioned twice
	require.Equal(t, []models.Pcf_SMPolCtrl_PolicyControlRequestTrigger{sat}, armed.PolicyCtrlReqTriggers)

	notNegotiated := &models.Pcf_SMPolCtrl_SmPolicyDecision{SuppFeat: "3fff"}
	armSatBackhaulCategoryChg(notNegotiated)
	require.Empty(t, notNegotiated.PolicyCtrlReqTriggers)
}

func TestDefault5Qi(t *testing.T) {
	subscribed := &models.SubscribedDefaultQos{Var5qi: 9}
	regular := &models.Snssai{Sst: 1}
	ntn := &models.Snssai{Sst: ntnSliceSst, Sd: ntnSliceSd}

	tests := []struct {
		name     string
		policy   models.Pcf_SMPolCtrl_SmPolicyContextData
		suppFeat string
		want     int32
	}{
		{"regular session", models.Pcf_SMPolCtrl_SmPolicyContextData{
			SliceInfo: regular, Dnn: "internet", SubsDefQos: subscribed,
		}, satFeat, 9},
		{"ntn slice", models.Pcf_SMPolCtrl_SmPolicyContextData{
			SliceInfo: ntn, Dnn: ntnSliceDnn, SubsDefQos: subscribed,
		}, "3fff", 10},
		{"geo with the feature negotiated", models.Pcf_SMPolCtrl_SmPolicyContextData{
			SliceInfo: regular, Dnn: "internet", SubsDefQos: subscribed,
			SatBackhaulCategory: models.SatelliteBackhaulCategory_GEO,
		}, satFeat, 10},
		{"geo without the feature negotiated", models.Pcf_SMPolCtrl_SmPolicyContextData{
			SliceInfo: regular, Dnn: "internet", SubsDefQos: subscribed,
			SatBackhaulCategory: models.SatelliteBackhaulCategory_GEO,
		}, "3fff", 9},
		{"leo with the feature negotiated", models.Pcf_SMPolCtrl_SmPolicyContextData{
			SliceInfo: regular, Dnn: "internet", SubsDefQos: subscribed,
			SatBackhaulCategory: models.SatelliteBackhaulCategory_LEO,
		}, satFeat, 9},
		{"no subscribed default QoS", models.Pcf_SMPolCtrl_SmPolicyContextData{
			SliceInfo: regular, Dnn: "internet",
		}, satFeat, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, default5Qi(&tt.policy, tt.suppFeat))
		})
	}
}

const satTestSessRuleID = "SessRuleId-1"

// newSatBackhaulTestPCF returns a PCF with an SM policy for a session of the regular slice with subscribed
// default 5QI 9, whose SM policy decision negotiated suppFeat.
func newSatBackhaulTestPCF(t *testing.T, suppFeat string) (*Processor, *pcf_context.UeSmPolicyData) {
	t.Helper()
	p, smPolicy, _ := newRuleReportTestPCF(t)
	smPolicy.PolicyContext.SliceInfo = &models.Snssai{Sst: 1}
	smPolicy.PolicyContext.Dnn = "internet"
	smPolicy.PolicyContext.SubsDefQos = &models.SubscribedDefaultQos{Var5qi: 9}
	smPolicy.PolicyDecision.SuppFeat = suppFeat
	smPolicy.PolicyDecision.SessRules = map[string]*models.Pcf_SMPolCtrl_SessionRule{
		satTestSessRuleID: {SessRuleId: satTestSessRuleID, AuthDefQos: &models.Pcf_SMPolCtrl_AuthorizedDefaultQos{Var5qi: 9}},
	}
	return p, smPolicy
}

func updateSatSmPolicy(
	t *testing.T, p *Processor, update models.Pcf_SMPolCtrl_SmPolicyUpdateContextData,
) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	p.HandleUpdateSmPolicyContextRequest(c, ruleReportPolicyID, update)
	return w
}

func satCategoryUpdate(category models.SatelliteBackhaulCategory) models.Pcf_SMPolCtrl_SmPolicyUpdateContextData {
	return models.Pcf_SMPolCtrl_SmPolicyUpdateContextData{
		RepPolicyCtrlReqTriggers: []models.Pcf_SMPolCtrl_PolicyControlRequestTrigger{
			models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_SAT_CATEGORY_CHG,
		},
		SatBackhaulCategory: category,
	}
}

// A change to a GEO backhaul selects 5QI 10, and the change back to a terrestrial backhaul restores the
// subscribed default; the response carries the updated session rule only.
func TestSMPolicyUpdateSatCategoryChgFollowsBackhaul(t *testing.T) {
	openapi.InterceptInnerHttp2Client(t, false)
	gock.Flush()
	t.Cleanup(gock.Off)
	p, smPolicy := newSatBackhaulTestPCF(t, satFeat)

	w := updateSatSmPolicy(t, p, satCategoryUpdate(models.SatelliteBackhaulCategory_GEO))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.Equal(t, ntnDefault5Qi, smPolicy.PolicyDecision.SessRules[satTestSessRuleID].AuthDefQos.Var5qi)
	require.Equal(t, models.SatelliteBackhaulCategory_GEO, smPolicy.PolicyContext.SatBackhaulCategory)
	require.JSONEq(t, `{"sessRules":{"`+satTestSessRuleID+`":{"sessRuleId":"`+satTestSessRuleID+
		`","authDefQos":{"5qi":10}}}}`, w.Body.String())

	w = updateSatSmPolicy(t, p, satCategoryUpdate(models.SatelliteBackhaulCategory_NON_SATELLITE))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.Equal(t, int32(9), smPolicy.PolicyDecision.SessRules[satTestSessRuleID].AuthDefQos.Var5qi)

	// LEO keeps the subscribed default: nothing to update
	w = updateSatSmPolicy(t, p, satCategoryUpdate(models.SatelliteBackhaulCategory_LEO))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.JSONEq(t, `{}`, w.Body.String())
}

func TestSMPolicyUpdateSatCategoryChgNotNegotiatedIsRejected(t *testing.T) {
	openapi.InterceptInnerHttp2Client(t, false)
	gock.Flush()
	t.Cleanup(gock.Off)
	p, smPolicy := newSatBackhaulTestPCF(t, "3fff")

	w := updateSatSmPolicy(t, p, satCategoryUpdate(models.SatelliteBackhaulCategory_GEO))

	require.GreaterOrEqual(t, w.Code, http.StatusBadRequest)
	require.Equal(t, int32(9), smPolicy.PolicyDecision.SessRules[satTestSessRuleID].AuthDefQos.Var5qi)
	require.Empty(t, smPolicy.PolicyContext.SatBackhaulCategory)
}

// A change of the subscribed default QoS keeps 5QI 10 on a GEO backhaul.
func TestSMPolicyUpdateDefQosChgKeepsGeoDefault(t *testing.T) {
	openapi.InterceptInnerHttp2Client(t, false)
	gock.Flush()
	t.Cleanup(gock.Off)
	p, smPolicy := newSatBackhaulTestPCF(t, satFeat)
	require.Equal(t, http.StatusOK, updateSatSmPolicy(t, p, satCategoryUpdate(models.SatelliteBackhaulCategory_GEO)).Code)

	w := updateSatSmPolicy(t, p, models.Pcf_SMPolCtrl_SmPolicyUpdateContextData{
		RepPolicyCtrlReqTriggers: []models.Pcf_SMPolCtrl_PolicyControlRequestTrigger{
			models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_DEF_QOS_CH,
		},
		SubsDefQos: &models.SubscribedDefaultQos{Var5qi: 8},
	})

	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.Equal(t, ntnDefault5Qi, smPolicy.PolicyDecision.SessRules[satTestSessRuleID].AuthDefQos.Var5qi)
	require.Equal(t, int32(8), smPolicy.PolicyContext.SubsDefQos.Var5qi)
}

// The AMF reports NR(LEO), NR(MEO), NR(GEO) and NR(OTHERSAT) as the RAT type (TS 23.501 5.4.10); the PCF keeps it as
// reported.
func TestSMPolicyUpdateKeepsSatelliteRatType(t *testing.T) {
	for _, rat := range []models.RatType{
		models.RatType_NR_LEO, models.RatType_NR_MEO, models.RatType_NR_GEO, models.RatType_NR_OTHER_SAT,
	} {
		t.Run(string(rat), func(t *testing.T) {
			p, smPolicy := newSatBackhaulTestPCF(t, satFeat)

			w := updateSatSmPolicy(t, p, models.Pcf_SMPolCtrl_SmPolicyUpdateContextData{
				RepPolicyCtrlReqTriggers: []models.Pcf_SMPolCtrl_PolicyControlRequestTrigger{
					models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_RAT_TY_CH,
				},
				RatType: rat,
			})

			require.Less(t, w.Code, http.StatusBadRequest, w.Body.String())
			require.Equal(t, rat, smPolicy.PolicyContext.RatType)
		})
	}
}
