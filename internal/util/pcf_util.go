package util

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"time"

	"github.com/free5gc/openapi"
	"github.com/free5gc/openapi/amf/Comm"
	"github.com/free5gc/openapi/bsf/Mgmt"
	"github.com/free5gc/openapi/models"
	"github.com/free5gc/openapi/pcf/AMPolCtrl"
	"github.com/free5gc/openapi/pcf/PolAuth"
	"github.com/free5gc/openapi/pcf/SMPolCtrl"
	"github.com/free5gc/openapi/udr/DR"
	"github.com/free5gc/pcf/internal/context"
	"github.com/free5gc/pcf/internal/logger"
)

const TimeFormat = time.RFC3339

var (
	PCF_BASIC_PATH                               = "https://localhost:29507"
	ERROR_REQUEST_PARAMETERS                     = "ERROR_REQUEST_PARAMETERS"
	USER_UNKNOWN                                 = "USER_UNKNOWN"
	CONTEXT_NOT_FOUND                            = "CONTEXT_NOT_FOUND"
	ERROR_INITIAL_PARAMETERS                     = "ERROR_INITIAL_PARAMETERS"
	POLICY_CONTEXT_DENIED                        = "POLICY_CONTEXT_DENIED"
	ERROR_TRIGGER_EVENT                          = "ERROR_TRIGGER_EVENT"
	ERROR_TRAFFIC_MAPPING_INFO_REJECTED          = "ERROR_TRAFFIC_MAPPING_INFO_REJECTED"
	BDT_POLICY_NOT_FOUND                         = "BDT_POLICY_NOT_FOUND"
	REQUESTED_SERVICE_NOT_AUTHORIZED             = "REQUESTED_SERVICE_NOT_AUTHORIZED"
	REQUESTED_SERVICE_TEMPORARILY_NOT_AUTHORIZED = "REQUESTED_SERVICE_TEMPORARILY_NOT_AUTHORIZED" // NWDAF
	UNAUTHORIZED_SPONSORED_DATA_CONNECTIVITY     = "UNAUTHORIZED_SPONSORED_DATA_CONNECTIVITY"
	PDU_SESSION_NOT_AVAILABLE                    = "PDU_SESSION_NOT_AVAILABLE"
	APPLICATION_SESSION_CONTEXT_NOT_FOUND        = "APPLICATION_SESSION_CONTEXT_NOT_FOUND"
	INSUFFICIENT_RESOURCES                       = "INSUFFICIENT_RESOURCES"
	SYSTEM_FAILURE                               = "SYSTEM_FAILURE"
	ERROR_IDGENERATOR                            = "ERROR_IDGENERATOR"
	PcpErrHttpStatusMap                          = map[string]int32{
		INSUFFICIENT_RESOURCES:                       http.StatusInternalServerError,
		SYSTEM_FAILURE:                               http.StatusInternalServerError,
		ERROR_REQUEST_PARAMETERS:                     http.StatusBadRequest,
		USER_UNKNOWN:                                 http.StatusBadRequest,
		ERROR_INITIAL_PARAMETERS:                     http.StatusBadRequest,
		ERROR_TRIGGER_EVENT:                          http.StatusBadRequest,
		POLICY_CONTEXT_DENIED:                        http.StatusForbidden,
		ERROR_TRAFFIC_MAPPING_INFO_REJECTED:          http.StatusForbidden,
		REQUESTED_SERVICE_NOT_AUTHORIZED:             http.StatusForbidden,
		REQUESTED_SERVICE_TEMPORARILY_NOT_AUTHORIZED: http.StatusForbidden,
		UNAUTHORIZED_SPONSORED_DATA_CONNECTIVITY:     http.StatusForbidden,
		CONTEXT_NOT_FOUND:                            http.StatusNotFound,
		BDT_POLICY_NOT_FOUND:                         http.StatusNotFound,
		APPLICATION_SESSION_CONTEXT_NOT_FOUND:        http.StatusNotFound,
		PDU_SESSION_NOT_AVAILABLE:                    http.StatusInternalServerError,
	}
)

func GetNpcfAMPolicyCallbackClient() *AMPolCtrl.APIClient {
	configuration := AMPolCtrl.NewConfiguration()
	client := AMPolCtrl.NewAPIClient(configuration)
	return client
}

func GetNpcfSMPolicyCallbackClient() *SMPolCtrl.APIClient {
	configuration := SMPolCtrl.NewConfiguration()
	client := SMPolCtrl.NewAPIClient(configuration)
	return client
}

func GetNpcfPolicyAuthorizationCallbackClient() *PolAuth.APIClient {
	configuration := PolAuth.NewConfiguration()
	client := PolAuth.NewAPIClient(configuration)
	return client
}

func GetNudrClient(uri string) *DR.APIClient {
	configuration := DR.NewConfiguration()
	configuration.SetBasePath(uri)
	client := DR.NewAPIClient(configuration)
	return client
}

// TODO: implement Nbsf
func GetNbsfClient(uri string) *Mgmt.APIClient {
	configuration := Mgmt.NewConfiguration()
	configuration.SetBasePath(uri)
	client := Mgmt.NewAPIClient(configuration)
	return client
}

func GetNamfClient(uri string) *Comm.APIClient {
	configuration := Comm.NewConfiguration()
	configuration.SetBasePath(uri)
	client := Comm.NewAPIClient(configuration)
	return client
}

func GetDefaultDataRate() models.Nef_UsageThreshold {
	var usageThreshold models.Nef_UsageThreshold
	usageThreshold.DownlinkVolume = 1024 * 1024 / 8 // 1 Mbps
	usageThreshold.UplinkVolume = 1024 * 1024 / 8   // 1 Mbps
	return usageThreshold
}

func GetDefaultTime() models.Nef_TimeWindow {
	var timeWindow models.Nef_TimeWindow
	startTime, err := time.Parse(time.RFC3339, time.Now().Format(time.RFC3339))
	if err != nil {
		logger.UtilLog.Errorf("startTime parsing error: %+v", err)
	}
	timeWindow.StartTime = &startTime
	lease, err := time.ParseDuration("720h")
	if err != nil {
		logger.UtilLog.Errorf("ParseDuration error: %+v", err)
	}
	stopTime, err := time.Parse(time.RFC3339, time.Now().Add(lease).Format(time.RFC3339))
	if err != nil {
		logger.UtilLog.Errorf("stopTime parsing error: %+v", err)
	}
	timeWindow.StopTime = &stopTime
	return timeWindow
}

func CheckStopTime(StopTime time.Time) bool {
	if StopTime.Before(time.Now()) {
		return false
	} else {
		return true
	}
}

// Convert int data rate bytes to string data rate bits
func Convert(bytes int64) (DateRate string) {
	BitDateRate := float64(bytes) * 8
	if BitDateRate/1024 > 0 && BitDateRate/1024/1024 < 0 {
		DateRate = fmt.Sprintf("%.2f", BitDateRate/1024) + " Kbps"
	} else if BitDateRate/1024/1024 > 0 {
		DateRate = fmt.Sprintf("%.2f", BitDateRate/1024/1024) + " Mbps"
	} else {
		DateRate = fmt.Sprintf("%.2f", BitDateRate) + " bps"
	}
	return DateRate
}

// Return ProblemDatail, errString represent Detail, cause represent Cause of the fields
func GetProblemDetail(errString, cause string) models.ProblemDetails {
	status, ok := PcpErrHttpStatusMap[cause]
	if !ok { // gin ignores the status 0 and would answer 200 OK
		status = http.StatusInternalServerError
	}
	return models.ProblemDetails{
		Status: status,
		Detail: errString,
		Cause:  cause,
	}
}

// GetSMPolicyDnnData returns SMPolicyDnnData derived from SmPolicy data which snssai and dnn match
func GetSMPolicyDnnData(
	data models.Udr_DR_SmPolicyData, snssai *models.Snssai, dnn string) (result *models.Udr_DR_SmPolicyDnnData,
) {
	if snssai == nil || dnn == "" || data.SmPolicySnssaiData == nil {
		return
	}
	var matched *models.Udr_DR_SmPolicySnssaiData
	for _, snssaiData := range data.SmPolicySnssaiData {
		if snssaiData.Snssai == nil {
			logger.UtilLog.Warn("SM policy entry is missing snssai")
			continue
		}
		if !openapi.SnssaiEqualFold(*snssaiData.Snssai, *snssai) {
			continue
		}
		if matched != nil {
			logger.UtilLog.Warn("Multiple SM policy entries match the requested S-NSSAI")
			return nil
		}
		entry := snssaiData
		matched = &entry
	}
	if matched != nil {
		if dnnInfo, exist := matched.SmPolicyDnnData[dnn]; exist {
			result = &dnnInfo
		}
	}
	return
}

// MarshToJsonString returns value which can put into NewInterface()
func MarshToJsonString(v interface{}) (result []string) {
	types := reflect.TypeOf(v)
	val := reflect.ValueOf(v)
	if types.Kind() == reflect.Slice {
		for i := 0; i < val.Len(); i++ {
			tmp, err := json.Marshal(val.Index(i).Interface())
			if err != nil {
				logger.UtilLog.Errorf("Marshal error: %+v", err)
			}
			result = append(result, string(tmp))
		}
	} else {
		tmp, err := json.Marshal(v)
		if err != nil {
			logger.UtilLog.Errorf("Marshal error: %+v", err)
		}
		result = append(result, string(tmp))
	}
	return
}

// do AND on two byte array
func AndBytes(bytes1, bytes2 []byte) []byte {
	if bytes1 != nil && len(bytes1) == len(bytes2) {
		bytes3 := []byte{}
		for i, b := range bytes1 {
			bytes3 = append(bytes3, b&bytes2[i])
		}
		return bytes3
	}
	return nil
}

// Negotiate Support Feture with PCF
func GetNegotiateSuppFeat(suppFeat string, serviceSuppFeat []byte) string {
	if serviceSuppFeat == nil {
		return ""
	}
	bytes, err := hex.DecodeString(suppFeat)
	if err != nil {
		logger.UtilLog.Errorf("DecodeString error: %+v", err)
	}
	negoSuppFeat := AndBytes(bytes, serviceSuppFeat)
	return hex.EncodeToString(negoSuppFeat)
}

var serviceUriMap = map[models.Nrf_NFMgmt_ServiceName]string{
	models.Nrf_NFMgmt_ServiceName_NPCF_AM_POLICY_CONTROL:   "policies",
	models.Nrf_NFMgmt_ServiceName_NPCF_SMPOLICYCONTROL:     "sm-policies",
	models.Nrf_NFMgmt_ServiceName_NPCF_BDTPOLICYCONTROL:    "bdtpolicies",
	models.Nrf_NFMgmt_ServiceName_NPCF_POLICYAUTHORIZATION: "app-sessions",
}

// Get Resource Uri (location Header) with param id string
func GetResourceUri(name models.Nrf_NFMgmt_ServiceName, id string) string {
	return fmt.Sprintf("%s/%s/%s", context.GetUri(name), serviceUriMap[name], id)
}

// Check if Feature is Supported or not
func CheckSuppFeat(suppFeat string, number int) bool {
	bytes, err := hex.DecodeString(suppFeat)
	if err != nil || len(bytes) < 1 {
		return false
	}
	index := len(bytes) - ((number - 1) / 8) - 1
	shift := uint8((number - 1) % 8)
	if index < 0 {
		return false
	}
	if bytes[index]&(0x01<<shift) > 0 {
		return true
	}
	return false
}

func CheckPolicyControlReqTrig(
	triggers []models.Pcf_SMPolCtrl_PolicyControlRequestTrigger, reqTrigger models.Pcf_SMPolCtrl_PolicyControlRequestTrigger, //nolint:lll
) bool {
	for _, trigger := range triggers {
		if trigger == reqTrigger {
			return true
		}
	}
	return false
}
