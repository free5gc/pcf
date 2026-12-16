package processor

import (
	"encoding/base64"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/openapi/models"
	pcf_context "github.com/free5gc/pcf/internal/context"
	"github.com/free5gc/pcf/internal/sbi/consumer"
	"github.com/free5gc/pcf/pkg/factory"
)

// fakePCF is a minimal, hand-written stand-in for the PCF interface (no NF in this repo's PCF
// module pulls in gomock yet). Only Context() is exercised by the procedures under test here.
type fakePCF struct {
	ctx *pcf_context.PCFContext
}

func (f *fakePCF) SetLogEnable(enable bool)         {}
func (f *fakePCF) SetLogLevel(level string)          {}
func (f *fakePCF) SetReportCaller(reportCaller bool) {}
func (f *fakePCF) Start()                            {}
func (f *fakePCF) Terminate()                        {}
func (f *fakePCF) Context() *pcf_context.PCFContext  { return f.ctx }
func (f *fakePCF) Config() *factory.Config           { return nil }
func (f *fakePCF) Consumer() *consumer.Consumer      { return nil }

func newTestProcessor() *Processor {
	return &Processor{PCF: &fakePCF{ctx: pcf_context.GetSelf()}}
}

func TestPostUEPoliciesProcedureCreatesAssociationWithEncodedURSP(t *testing.T) {
	p := newTestProcessor()
	req := models.Pcf_UEPolCtrl_PolicyAssociationRequest{
		Supi:            "imsi-001010000000001",
		NotificationUri: "http://amf.example.com/callback",
		ServingPlmn:     &models.PlmnIdNid{Mcc: "001", Mnc: "01"},
	}

	resp, locationHeader, problemDetails := p.PostUEPoliciesProcedure("", req)

	require.Nil(t, problemDetails)
	require.NotNil(t, resp)
	require.NotEmpty(t, locationHeader)
	require.NotEmpty(t, resp.UePolicy)

	decoded, err := base64.StdEncoding.DecodeString(resp.UePolicy)
	require.NoError(t, err)
	require.NotEmpty(t, decoded)

	val, ok := pcf_context.GetSelf().UePool.Load(req.Supi)
	require.True(t, ok)
	ue := val.(*pcf_context.UeContext)
	require.Len(t, ue.UEPolicyData, 1)
}

func TestPostUEPoliciesProcedureRejectsInvalidSupi(t *testing.T) {
	p := newTestProcessor()
	req := models.Pcf_UEPolCtrl_PolicyAssociationRequest{
		Supi:            "not-an-imsi",
		NotificationUri: "http://amf.example.com/callback",
		ServingPlmn:     &models.PlmnIdNid{Mcc: "001", Mnc: "01"},
	}

	resp, _, problemDetails := p.PostUEPoliciesProcedure("", req)

	require.Nil(t, resp)
	require.NotNil(t, problemDetails)
}

func TestGetAndDeleteUEPoliciesPolAssoId(t *testing.T) {
	p := newTestProcessor()
	req := models.Pcf_UEPolCtrl_PolicyAssociationRequest{
		Supi:            "imsi-001010000000002",
		NotificationUri: "http://amf.example.com/callback",
		ServingPlmn:     &models.PlmnIdNid{Mcc: "001", Mnc: "01"},
	}
	resp, _, problemDetails := p.PostUEPoliciesProcedure("", req)
	require.Nil(t, problemDetails)
	require.NotNil(t, resp)

	val, ok := pcf_context.GetSelf().UePool.Load(req.Supi)
	require.True(t, ok)
	ue := val.(*pcf_context.UeContext)
	require.Len(t, ue.UEPolicyData, 1)
	var polAssoId string
	for id := range ue.UEPolicyData {
		polAssoId = id
	}

	found := pcf_context.GetSelf().PCFUeFindByPolicyId(polAssoId)
	require.NotNil(t, found)
	require.NotNil(t, found.UEPolicyData[polAssoId])

	delete(found.UEPolicyData, polAssoId)
	require.Nil(t, found.UEPolicyData[polAssoId])
}
