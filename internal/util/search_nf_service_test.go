package util_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/openapi/models"
	"github.com/free5gc/pcf/internal/util"
)

func testProfile(id string, priority int32, ip, apiPrefix string) models.Nrf_NFDisc_NFProfile {
	return models.Nrf_NFDisc_NFProfile{
		NfInstanceId: id,
		Priority:     priority,
		NfServices: []models.Nrf_NFDisc_NFService{{
			ServiceName:     models.Nrf_NFMgmt_ServiceName_NAMF_COMM,
			Scheme:          models.UriScheme_HTTP,
			NfServiceStatus: models.Nrf_NFMgmt_NFServiceStatus_REGISTERED,
			ApiPrefix:       apiPrefix,
			IpEndPoints:     []models.Nrf_NFMgmt_IpEndPoint{{Ipv4Address: ip, Port: 8000}},
		}},
	}
}

// An NF of free5GC v4.3.0 (NF v1.4.6, util v1.4.0) registers a full URL as apiPrefix
// together with valid ipEndPoints. Such a service is skipped, also when it has
// the higher priority.
func TestSearchNFServiceUriSkipsAbsoluteAPIPrefix(t *testing.T) {
	legacy := testProfile("legacy", 1, "10.0.0.9", "http://10.0.0.9:8000")
	current := testProfile("current", 2, "10.0.0.2", "")

	name := models.Nrf_NFMgmt_ServiceName_NAMF_COMM
	require.Equal(t, "http://10.0.0.2:8000",
		util.SearchNFServiceUri([]models.Nrf_NFDisc_NFProfile{legacy, current}, name))
	require.Empty(t, util.SearchNFServiceUri([]models.Nrf_NFDisc_NFProfile{legacy}, name))
}
