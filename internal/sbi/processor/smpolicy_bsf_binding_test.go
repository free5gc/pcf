package processor

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/openapi/models"
	pcf_context "github.com/free5gc/pcf/internal/context"
)

// TS 29.521 clauses 4.1.3 and 4.2.5.2: the PCF binding is updated with the changed UE address
// information only, a released address set to null along with its IPv4 address domain, and
// removed once all the UE address information is released.
func TestPCFBindingAddressPatch(t *testing.T) {
	const (
		ipv4     = "10.60.0.1"
		newIpv4  = "10.60.0.2"
		ipv6     = "2001:db8:1::/64"
		ipDomain = "domain-1"
	)
	dualStack := models.Pcf_SMPolCtrl_SmPolicyContextData{
		Ipv4Address: ipv4, IpDomain: ipDomain, Ipv6AddressPrefix: ipv6,
	}
	testCases := []struct {
		name     string
		before   models.Pcf_SMPolCtrl_SmPolicyContextData
		after    models.Pcf_SMPolCtrl_SmPolicyContextData
		patch    string
		released bool
	}{
		{
			name:   "no address change",
			before: dualStack,
			after:  dualStack,
			patch:  `{}`,
		},
		{
			name:   "IPv4 released, IPv6 kept",
			before: dualStack,
			after:  models.Pcf_SMPolCtrl_SmPolicyContextData{IpDomain: ipDomain, Ipv6AddressPrefix: ipv6},
			patch:  `{"ipv4Addr":null,"ipDomain":null}`,
		},
		{
			name:   "IPv4 without domain released",
			before: models.Pcf_SMPolCtrl_SmPolicyContextData{Ipv4Address: ipv4, Ipv6AddressPrefix: ipv6},
			after:  models.Pcf_SMPolCtrl_SmPolicyContextData{Ipv6AddressPrefix: ipv6},
			patch:  `{"ipv4Addr":null}`,
		},
		{
			name:   "IPv6 released, IPv4 kept",
			before: dualStack,
			after:  models.Pcf_SMPolCtrl_SmPolicyContextData{Ipv4Address: ipv4, IpDomain: ipDomain},
			patch:  `{"ipv6Prefix":null}`,
		},
		{
			name:   "IPv4 released and replaced",
			before: dualStack,
			after: models.Pcf_SMPolCtrl_SmPolicyContextData{
				Ipv4Address: newIpv4, IpDomain: ipDomain, Ipv6AddressPrefix: ipv6,
			},
			patch: `{"ipv4Addr":"` + newIpv4 + `"}`,
		},
		{
			name:   "IPv4 allocated",
			before: models.Pcf_SMPolCtrl_SmPolicyContextData{Ipv6AddressPrefix: ipv6},
			after:  dualStack,
			patch:  `{"ipv4Addr":"` + ipv4 + `","ipDomain":"` + ipDomain + `"}`,
		},
		{
			name:     "all addresses released",
			before:   dualStack,
			after:    models.Pcf_SMPolCtrl_SmPolicyContextData{IpDomain: ipDomain},
			released: true,
		},
		{
			name:   "no address before or after",
			before: models.Pcf_SMPolCtrl_SmPolicyContextData{},
			after:  models.Pcf_SMPolCtrl_SmPolicyContextData{},
			patch:  `{}`,
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			patch, released := pcfBindingAddressPatch(&tc.before, &tc.after)
			require.Equal(t, tc.released, released)
			if tc.released {
				require.Nil(t, patch)
				return
			}
			encoded, err := json.Marshal(patch)
			require.NoError(t, err)
			require.JSONEq(t, tc.patch, string(encoded))
		})
	}

	patch, released := pcfBindingAddressPatch(nil, &dualStack)
	require.Nil(t, patch)
	require.False(t, released)
}

// TS 29.521 clause 4.1.3: an SM policy without PCF binding registers one once the UE is allocated
// an address; one with a PCF binding updates it.
func TestPCFBindingUpdateOf(t *testing.T) {
	const ipv4 = "10.60.0.1"
	policyWith := func(bindingId string, policyContext models.Pcf_SMPolCtrl_SmPolicyContextData,
	) *pcf_context.UeSmPolicyData {
		return &pcf_context.UeSmPolicyData{BsfBindingId: bindingId, PolicyContext: &policyContext}
	}
	allocated := models.Pcf_SMPolCtrl_SmPolicyContextData{Supi: "imsi-208930000000001", Ipv4Address: ipv4}

	t.Run("allocated without binding", func(t *testing.T) {
		staged := policyWith("", allocated)
		update := pcfBindingUpdateOf(policyWith("", models.Pcf_SMPolCtrl_SmPolicyContextData{}), staged)
		require.NotNil(t, update.register)
		require.Equal(t, allocated, *update.register.PolicyContext)
		staged.PolicyContext.Ipv4Address = "10.60.0.9"
		require.Equal(t, ipv4, update.register.PolicyContext.Ipv4Address, "the policy context is a copy")
	})
	t.Run("allocated with binding", func(t *testing.T) {
		update := pcfBindingUpdateOf(policyWith("binding-1", models.Pcf_SMPolCtrl_SmPolicyContextData{}),
			policyWith("binding-1", allocated))
		require.Nil(t, update.register)
		require.Equal(t, "binding-1", update.bindingId)
		require.Equal(t, map[string]any{"ipv4Addr": ipv4}, update.patch)
	})
	t.Run("released without binding", func(t *testing.T) {
		update := pcfBindingUpdateOf(policyWith("", allocated),
			policyWith("", models.Pcf_SMPolCtrl_SmPolicyContextData{}))
		require.Nil(t, update.register)
		require.True(t, update.released)
	})
	t.Run("unchanged without binding", func(t *testing.T) {
		update := pcfBindingUpdateOf(policyWith("", allocated), policyWith("", allocated))
		require.Nil(t, update.register)
		require.Empty(t, update.patch)
	})
}
