package consumer

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/openapi/models"
	pcf_context "github.com/free5gc/pcf/internal/context"
)

func TestBuildTrafficInfluSubAnyUE(t *testing.T) {
	c := newTestConsumer(t, &pcf_context.PCFContext{
		UriScheme: "http", RegisterIPv4: "127.0.0.7", SBIPort: 8000,
	})
	snssai := models.Snssai{Sst: 1}
	// Spare capacity detects accidental appends into the session's backing array.
	groups := []string{"group1", "sentinel"}
	for _, tc := range []struct {
		name   string
		groups []string
		want   []string
	}{
		{"no groups", nil, []string{"AnyUE"}},
		{"UE group", groups[:1], []string{"group1", "AnyUE"}},
		{"already subscribed", []string{"AnyUE", "group1"}, []string{"AnyUE", "group1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := models.Pcf_SMPolCtrl_SmPolicyContextData{
				Supi:         "imsi-208930000000001",
				PduSessionId: 4,
				Dnn:          "internet",
				SliceInfo:    &snssai,
				InterGrpIds:  tc.groups,
			}

			sub := c.buildTrafficInfluSub(req)
			require.Equal(t, tc.want, sub.InternalGroupIds)
			require.Equal(t, []string{req.Supi}, sub.Supis)
			require.Equal(t, []string{req.Dnn}, sub.Dnns)
			require.Equal(t, []models.Snssai{snssai}, sub.Snssais)
			require.Equal(t, "sentinel", groups[1])
		})
	}
}
