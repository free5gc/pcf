package processor

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/openapi/models"
)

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
