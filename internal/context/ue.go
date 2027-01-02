package context

import (
	"errors"
	"fmt"
	"math"
	"math/big"
	"reflect"
	"strconv"
	"strings"
	"sync"

	"github.com/free5gc/openapi/models"
	"github.com/free5gc/pcf/internal/logger"
	"github.com/free5gc/util/idgenerator"
)

// key is supi
type UeContext struct {
	// AMPolicyMu protects AMPolicyData and its policies, association ID allocation, UdrUri, Gpsi, Pei, and GroupIds.
	AMPolicyMu sync.RWMutex
	// Ue Context
	Supi                      string
	Gpsi                      string
	Pei                       string
	GroupIds                  []string
	PolAssociationIDGenerator uint32
	AMPolicyData              map[string]*UeAMPolicyData // use PolAssoId(ue.Supi-numPolId) as key

	// Udr Ref
	UdrUri string
	// SMPolicy
	// SmPolicyMu protects the SmPolicyData map: storing, deleting and looking
	// up SM policies. It does not protect the fields of the policies.
	SmPolicyMu   sync.RWMutex
	SmPolicyData map[string]*UeSmPolicyData // use smPolicyId(ue.Supi-pduSessionId) as key
	// App Session Related
	// AppSessionIDGenerator uint64
	AppSessionIDGenerator *idgenerator.IDGenerator
	// PolicyAuth
	AfRoutReq *models.Pcf_PolAuth_AfRoutingRequirement
	AspId     string
	// Policy Decision
	AppSessionIdStore           *AppSessionIdStore
	PolicyDataSubscriptionStore *models.Udr_DR_PolicyDataSubscription
	PolicyDataChangeStore       *models.Udr_DR_PolicyDataChangeNotification

	// ChargingRatingGroup
	RatingGroupData map[string][]int32 // use smPolicyId(ue.Supi-pduSessionId) as key
}

type UeAMPolicyData struct {
	PolAssoId         string
	AccessType        models.AccessType
	NotificationUri   string
	ServingPlmn       *models.PlmnIdNid
	AltNotifIpv4Addrs []string
	AltNotifIpv6Addrs []string
	// TODO: AMF Status Change
	AmfStatusUri string
	Guami        *models.Guami
	ServiceName  models.Nrf_NFMgmt_ServiceName
	// TraceReq *TraceData
	// Policy Association
	Triggers    []models.Pcf_AMPolCtrl_RequestTrigger
	ServAreaRes *models.ServiceAreaRestriction
	Rfsp        int32
	UserLoc     *models.UserLocation
	TimeZone    string
	SuppFeat    string
	// about AF request
	Pras map[string]models.PresenceInfo
	// related to UDR Subscription Data
	AmPolicyData *models.Udr_DR_AmPolicyData // Svbscription Data
	// Corresponding UE
	PcfUe *UeContext
}

type UeSmPolicyData struct {
	InfluenceDataMu sync.Mutex
	// ReportsMu serializes PCC rule and AF-session changes for an established
	// policy (N5, N7 updates/reports and TI). The N7 updates and TI stage the
	// policy and commit it under the lock. Release it before callbacks and
	// ANI waits. If both locks are needed, take InfluenceDataMu first.
	ReportsMu sync.Mutex

	// PduSessionId    int32
	// DNN             string
	// NotificationUri string
	// Snssai                 models.Snssai
	// PduSessionType         models.PduSessionType
	// IPAddress              models.IpAddress
	// IPDomain               string
	// Var3gppPsDataOffStatus bool
	// SmfId                  string
	// TraceReq *TraceData
	// RecoveryTime     *time.Time
	PackFiltIdGenerator int32
	PccRuleIdGenerator  int32
	ChargingIdGenerator int32

	// FlowMapsToPackFiltIds  map[string][]string // use Flow Description(in TS 29214) as key map to pcc rule ids
	PackFiltMapToPccRuleId map[string]string // use PackFiltId as Key
	// Related to GBR
	RemainGbrUL *float64
	RemainGbrDL *float64
	// related to UDR Subscription Data
	SmPolicyData *models.Udr_DR_SmPolicyData // Svbscription Data
	// related to Policy
	PolicyContext  *models.Pcf_SMPolCtrl_SmPolicyContextData
	PolicyDecision *models.Pcf_SMPolCtrl_SmPolicyDecision
	// related to AppSession
	AppSessions map[string]bool // related appSessionId
	// Corresponding UE
	PcfUe            *UeContext
	TrafficInfluence *TrafficInfluenceState
	SubscriptionID   string
	// BSF Integration
	BsfBindingId string
}

// Caller must hold AMPolicyMu while creating and initializing the policy.
// NewUeAMPolicyData returns created UeAMPolicyData data and insert this data to Ue.AMPolicyData with assolId as key
func (ue *UeContext) NewUeAMPolicyData(
	assolId string,
	req models.Pcf_AMPolCtrl_PolicyAssociationRequest,
) *UeAMPolicyData {
	ue.Gpsi = req.Gpsi
	ue.Pei = req.Pei
	ue.GroupIds = req.GroupIds
	ue.AMPolicyData[assolId] = &UeAMPolicyData{
		PolAssoId:         assolId,
		ServAreaRes:       req.ServAreaRes,
		AltNotifIpv4Addrs: req.AltNotifIpv4Addrs,
		AltNotifIpv6Addrs: req.AltNotifIpv6Addrs,
		AccessType:        req.AccessType,
		NotificationUri:   req.NotificationUri,
		ServingPlmn:       req.ServingPlmn,
		TimeZone:          req.TimeZone,
		Rfsp:              req.Rfsp,
		Guami:             req.Guami,
		UserLoc:           req.UserLoc,
		ServiceName:       req.ServiveName, // upstream field is spelled "ServiveName"
		PcfUe:             ue,
	}
	ue.AMPolicyData[assolId].Pras = make(map[string]models.PresenceInfo)
	return ue.AMPolicyData[assolId]
}

// returns UeSmPolicyData and insert related info to Ue with smPolId
func (ue *UeContext) NewUeSmPolicyData(
	key string, request models.Pcf_SMPolCtrl_SmPolicyContextData, smData *models.Udr_DR_SmPolicyData,
) *UeSmPolicyData {
	if smData == nil {
		return nil
	}
	data := UeSmPolicyData{}
	data.PolicyContext = &request
	// data.DNN = request.Dnn
	// data.Snssai = *request.SliceInfo
	// data.PduSessionId = request.PduSessionId
	// data.PduSessionType = request.PduSessionType
	// switch request.PduSessionType {
	// case models.PduSessionType_IPV4:
	// 	data.IPAddress.Ipv4Addr = request.Ipv4Address
	// 	data.IPDomain = request.IpDomain
	// case models.PduSessionType_IPV6:
	// 	data.IPAddress.Ipv6Prefix = request.Ipv6AddressPrefix
	// case models.PduSessionType_IPV4_V6:
	// 	data.IPAddress.Ipv4Addr = request.Ipv4Address
	// 	data.IPAddress.Ipv6Prefix = request.Ipv6AddressPrefix
	// 	data.IPDomain = request.IpDomain
	// }
	// data.NotificationUri = request.NotificationUri
	// data.SmfId = request.SmfId
	// data.Var3gppPsDataOffStatus = request.Var3gppPsDataOffStatus
	data.SmPolicyData = smData
	data.PackFiltIdGenerator = 1
	data.PackFiltMapToPccRuleId = make(map[string]string)
	data.AppSessions = make(map[string]bool)
	// data.RefToAmPolicy = amData
	data.PccRuleIdGenerator = 1
	data.ChargingIdGenerator = 1

	data.PcfUe = ue
	ue.StoreSmPolicy(key, &data)
	return &data
}

// LoadSmPolicy returns the SM policy stored under smPolicyID, or nil.
func (ue *UeContext) LoadSmPolicy(smPolicyID string) *UeSmPolicyData {
	if ue == nil {
		return nil
	}
	ue.SmPolicyMu.RLock()
	defer ue.SmPolicyMu.RUnlock()
	return ue.SmPolicyData[smPolicyID]
}

// StoreSmPolicy stores policy under smPolicyID.
func (ue *UeContext) StoreSmPolicy(smPolicyID string, policy *UeSmPolicyData) {
	ue.SmPolicyMu.Lock()
	defer ue.SmPolicyMu.Unlock()
	ue.SmPolicyData[smPolicyID] = policy
}

// DeleteSmPolicy deletes the SM policy stored under smPolicyID.
func (ue *UeContext) DeleteSmPolicy(smPolicyID string) {
	ue.SmPolicyMu.Lock()
	defer ue.SmPolicyMu.Unlock()
	delete(ue.SmPolicyData, smPolicyID)
}

// Remove Pcc rule which PccRuleId in the policy
func (
	policy *UeSmPolicyData) RemovePccRule(pccRuleId string, deletedSmPolicyDec *models.Pcf_SMPolCtrl_SmPolicyDecision,
) error {
	decision := policy.PolicyDecision
	if decision == nil {
		return fmt.Errorf("can't find the Policy Decision")
	}
	if rule, exist := decision.PccRules[pccRuleId]; exist {
		if policy.TrafficInfluence != nil {
			if refs, ok := policy.TrafficInfluence.OriginalRoutes[pccRuleId]; ok &&
				len(rule.RefTcData) == 1 && IsTrafficInfluenceRoute(pccRuleId, rule.RefTcData[0]) {
				for _, id := range rule.RefTcData {
					if !policy.dataReferencedByOtherRule(pccRuleId, id, "Tc") {
						delete(decision.TraffContDecs, id)
					}
				}
				rule.RefTcData = refs
			}
		}
		// Derived TI rules cannot outlive the service authorization they preserve.
		var derived []string
		for id, source := range policy.trafficInfluenceRuleSources() {
			if source == pccRuleId {
				derived = append(derived, id)
			}
		}
		for _, id := range derived {
			if err := policy.RemovePccRule(id, deletedSmPolicyDec); err != nil {
				return err
			}
		}
		if deletedSmPolicyDec != nil {
			if deletedSmPolicyDec.PccRules == nil {
				deletedSmPolicyDec.PccRules = make(map[string]*models.Pcf_SMPolCtrl_PccRule)
			}
			deletedSmPolicyDec.PccRules[pccRuleId] = nil
		}
		for _, info := range rule.FlowInfos {
			if policy.PackFiltMapToPccRuleId[info.PackFiltId] == pccRuleId {
				delete(policy.PackFiltMapToPccRuleId, info.PackFiltId)
			}
		}
		for _, id := range rule.RefQosData {
			if policy.qosReferencedByOtherRule(pccRuleId, id) {
				continue
			}
			if decision.QosDecs != nil {
				policy.IncreaseRemainGBR(id)
				delete(decision.QosDecs, id)
				if len(decision.QosDecs) == 0 {
					decision.QosDecs = nil
				}
			} else {
				break
			}
		}
		if rule.RefCondData != "" && !policy.dataReferencedByOtherRule(pccRuleId, rule.RefCondData, "Cond") {
			if decision.Conds != nil {
				delete(decision.Conds, rule.RefCondData)
				if len(decision.Conds) == 0 {
					decision.Conds = nil
				}
				if deletedSmPolicyDec != nil {
					if deletedSmPolicyDec.Conds == nil {
						deletedSmPolicyDec.Conds = make(map[string]*models.Pcf_SMPolCtrl_ConditionData)
					}
					deletedSmPolicyDec.Conds[rule.RefCondData] = nil
				}
			}
		}
		for _, id := range rule.RefChgData {
			if policy.dataReferencedByOtherRule(pccRuleId, id, "Chg") {
				continue
			}
			if decision.ChgDecs != nil {
				delete(decision.ChgDecs, id)
				if len(decision.ChgDecs) == 0 {
					decision.ChgDecs = nil
				}
				if deletedSmPolicyDec != nil {
					if deletedSmPolicyDec.ChgDecs == nil {
						deletedSmPolicyDec.ChgDecs = make(map[string]*models.Pcf_SMPolCtrl_ChargingData)
					}
					deletedSmPolicyDec.ChgDecs[id] = nil
				}
			} else {
				break
			}
		}
		for _, id := range rule.RefTcData {
			if policy.dataReferencedByOtherRule(pccRuleId, id, "Tc") {
				continue
			}
			if decision.TraffContDecs != nil {
				delete(decision.TraffContDecs, id)
				if len(decision.TraffContDecs) == 0 {
					decision.TraffContDecs = nil
				}
				if deletedSmPolicyDec != nil {
					if deletedSmPolicyDec.TraffContDecs == nil {
						deletedSmPolicyDec.TraffContDecs = make(map[string]*models.Pcf_SMPolCtrl_TrafficControlData)
					}
					deletedSmPolicyDec.TraffContDecs[id] = nil
				}
			} else {
				break
			}
		}
		for _, id := range rule.RefUmData {
			if policy.dataReferencedByOtherRule(pccRuleId, id, "Um") {
				continue
			}
			if decision.UmDecs != nil {
				delete(decision.UmDecs, id)
				if len(decision.UmDecs) == 0 {
					decision.UmDecs = nil
				}
				if deletedSmPolicyDec != nil {
					if deletedSmPolicyDec.UmDecs == nil {
						deletedSmPolicyDec.UmDecs = make(map[string]*models.Pcf_SMPolCtrl_UsageMonitoringData)
					}
					deletedSmPolicyDec.UmDecs[id] = nil
				}
			} else {
				break
			}
		}
		delete(decision.PccRules, pccRuleId)
		policy.removeAppSessionPccRuleRefs(pccRuleId)

		if policy.TrafficInfluence != nil {
			delete(policy.TrafficInfluence.RuleSources, pccRuleId)
			delete(policy.TrafficInfluence.OriginalRoutes, pccRuleId)
			for i := range policy.TrafficInfluence.Requests {
				for sourceID, id := range policy.TrafficInfluence.Requests[i].RuleIDs {
					if id == pccRuleId || sourceID == pccRuleId {
						delete(policy.TrafficInfluence.Requests[i].RuleIDs, sourceID)
					}
				}
			}
		}
	} else {
		return fmt.Errorf("can't find the pccRuleId[%s] in Session[%d]", pccRuleId, policy.PolicyContext.PduSessionId)
	}
	return nil
}

// removeAppSessionPccRuleRefs prunes the references of the AF sessions of the SM policy to the
// removed PCC rule pccRuleId.
func (policy *UeSmPolicyData) removeAppSessionPccRuleRefs(pccRuleId string) {
	for appSessionId := range policy.AppSessions {
		if val, ok := GetSelf().AppSessionPool.Load(appSessionId); ok {
			appSession := val.(*AppSessionData)
			if appSession.RelatedPccRuleIds != nil {
				for key, relatedId := range appSession.RelatedPccRuleIds {
					if relatedId == pccRuleId {
						delete(appSession.RelatedPccRuleIds, key)
					}
				}
				if len(appSession.RelatedPccRuleIds) == 0 {
					appSession.RelatedPccRuleIds = nil
				}
			}
			if appSession.PccRuleIdMapToCompId != nil {
				delete(appSession.PccRuleIdMapToCompId, pccRuleId)
				if len(appSession.PccRuleIdMapToCompId) == 0 {
					appSession.PccRuleIdMapToCompId = nil
				}
			}
		}
	}
}

// Check if the afEvent exists in smPolicy
func (policy *UeSmPolicyData) CheckRelatedAfEvent(event models.Pcf_PolAuth_AfEvent) (found bool) {
	for appSessionId := range policy.AppSessions {
		if val, ok := GetSelf().AppSessionPool.Load(appSessionId); ok {
			appSession := val.(*AppSessionData)
			for afEvent := range appSession.Events {
				if afEvent == event {
					return true
				}
			}
		}
	}
	return false
}

// Arrange Exist Event policy Sm policy about afevents and return if it changes or not and
func (policy *UeSmPolicyData) ArrangeExistEventSubscription() (changed bool) {
	triggers := []models.Pcf_SMPolCtrl_PolicyControlRequestTrigger{}
	for _, trigger := range policy.PolicyDecision.PolicyCtrlReqTriggers {
		var afEvent models.Pcf_PolAuth_AfEvent
		switch trigger {
		case models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_PLMN_CH: // PLMN Change
			afEvent = models.Pcf_PolAuth_AfEvent_PLMN_CHG
		case models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_QOS_NOTIF:
			// SMF notify PCF when receiving from RAN that QoS can/can't be guaranteed (subsclause 4.2.4.20 in TS29512) (always)
			afEvent = models.Pcf_PolAuth_AfEvent_QOS_NOTIF
		case models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_SUCC_RES_ALLO:
			// Successful resource allocation (subsclause 4.2.6.5.5, 4.2.4.14 in TS29512)
			afEvent = models.Pcf_PolAuth_AfEvent_SUCCESSFUL_RESOURCES_ALLOCATION
		case models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_AC_TY_CH: // Change of RatType
			afEvent = models.Pcf_PolAuth_AfEvent_ACCESS_TYPE_CHANGE
		case models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_US_RE: // UMC
			afEvent = models.Pcf_PolAuth_AfEvent_USAGE_REPORT
		case models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_AN_INFO: // NetLoc
			afEvent = models.Pcf_PolAuth_AfEvent_ANI_REPORT
		}
		if afEvent != "" && !policy.CheckRelatedAfEvent(afEvent) {
			changed = true
		} else {
			triggers = append(triggers, trigger)
		}
	}
	policy.PolicyDecision.PolicyCtrlReqTriggers = triggers
	// Withdraw a pending access network information request no AF session waits for anymore.
	if !policy.CheckRelatedAfEvent(models.Pcf_PolAuth_AfEvent_ANI_REPORT) && policy.RemoveAccessNetworkInfoRequest() {
		changed = true
	}
	return changed
}

// Increase remain GBR of this policy and returns original UL DL GBR for resume case
func (policy *UeSmPolicyData) IncreaseRemainGBR(qosId string) (origUl, origDl *float64) {
	decision := policy.PolicyDecision
	if decision == nil {
		return
	}
	if qos, exist := decision.QosDecs[qosId]; exist {
		if qos.Var5qi <= 4 {
			// Add GBR
			origUl = IncreaseRamainBitRate(policy.RemainGbrUL, qos.GbrUl)
			origDl = IncreaseRamainBitRate(policy.RemainGbrDL, qos.GbrDl)
		}
	}
	return
}

// Increase remain Bit Rate and returns original Bit Rate
func IncreaseRamainBitRate(remainBitRate *float64, reqBitRate string) (orig *float64) {
	if remainBitRate != nil && reqBitRate != "" {
		bitRate, err := ConvertBitRateToKbps(reqBitRate)
		if err == nil {
			orig = new(float64)
			*orig = *remainBitRate
			*remainBitRate += bitRate
		}
	}
	return
}

// Decrease remain GBR of this policy and returns UL DL GBR
func (
	policy *UeSmPolicyData) DecreaseRemainGBR(req *models.Pcf_SMPolCtrl_RequestedQos) (gbrDl, gbrUl string, err error,
) {
	if req == nil {
		return "", "", nil
	}
	if req.Var5qi <= 4 {
		err = DecreaseRamainBitRate(policy.RemainGbrDL, req.GbrDl)
		if err != nil {
			return
		}
		gbrDl = req.GbrDl
		err = DecreaseRamainBitRate(policy.RemainGbrUL, req.GbrUl)
		if err != nil {
			return
		}
		gbrUl = req.GbrUl
	}
	return
}

// Decrease remain Bit Rate
func DecreaseRamainBitRate(remainBitRate *float64, reqBitRate string) error {
	if reqBitRate != "" {
		bitRate, err := ConvertBitRateToKbps(reqBitRate)
		if err != nil {
			return err
		}
		if remainBitRate != nil {
			if *remainBitRate < bitRate {
				return fmt.Errorf("request BitRate exceed Dnn Aggregate BitRate of UE")
			}
			*remainBitRate -= bitRate
		}
	}
	return nil
}

// Returns remin Bit rate string and decrease ir to zero
func DecreaseRamainBitRateToZero(remainBitRate *float64) string {
	if remainBitRate != nil {
		bitRate := ConvertBitRateToString(*remainBitRate)
		*remainBitRate = 0
		return bitRate
	}
	return ""
}

// returns AM Policy which AccessType and plmnId match
func (ue *UeContext) FindAMPolicy(anType models.AccessType, plmnId *models.PlmnIdNid) *UeAMPolicyData {
	if ue == nil || plmnId == nil {
		return nil
	}
	ue.AMPolicyMu.RLock()
	defer ue.AMPolicyMu.RUnlock()
	for _, amPolicy := range ue.AMPolicyData {
		if amPolicy == nil || amPolicy.ServingPlmn == nil {
			logger.CtxLog.Warnln("AM Policy or ServingPlmn is nil")
			continue
		}
		if amPolicy.AccessType == anType && reflect.DeepEqual(*amPolicy.ServingPlmn, *plmnId) {
			return amPolicy
		}
	}
	return nil
}

// Return App Session Id with format "ue.Supi-%d" which be allocated
func (ue *UeContext) AllocUeAppSessionId(context *PCFContext) string {
	var allocID int64
	var err error
	if allocID, err = ue.AppSessionIDGenerator.Allocate(); err != nil {
		logger.CtxLog.Warnf("Allocate AppSessionId error: %+v", err)
		return ""
	}
	appSessionID := fmt.Sprintf("%s-%d", ue.Supi, allocID)
	return appSessionID
}

// returns SM Policy by IPv4
func (ue *UeContext) SMPolicyFindByIpv4(v4 string) *UeSmPolicyData {
	ue.SmPolicyMu.RLock()
	defer ue.SmPolicyMu.RUnlock()
	for _, smPolicy := range ue.SmPolicyData {
		if smPolicy.PolicyContext.Ipv4Address == v4 {
			return smPolicy
		}
	}
	return nil
}

// returns SM Policy by IPv6
func (ue *UeContext) SMPolicyFindByIpv6(v6 string) *UeSmPolicyData {
	ue.SmPolicyMu.RLock()
	defer ue.SmPolicyMu.RUnlock()
	for _, smPolicy := range ue.SmPolicyData {
		if smPolicy.PolicyContext.Ipv6AddressPrefix == v6 {
			return smPolicy
		}
	}
	return nil
}

// returns SM Policy by IPv4
func (ue *UeContext) SMPolicyFindByIdentifiersIpv4(
	v4 string, sNssai *models.Snssai, dnn string, ipDomain string,
) *UeSmPolicyData {
	ue.SmPolicyMu.RLock()
	defer ue.SmPolicyMu.RUnlock()
	for _, smPolicy := range ue.SmPolicyData {
		policyContext := smPolicy.PolicyContext
		if policyContext.Ipv4Address == v4 {
			if dnn != "" && policyContext.Dnn != dnn {
				continue
			}
			if ipDomain != "" && policyContext.IpDomain != "" && policyContext.IpDomain != ipDomain {
				continue
			}
			if sNssai != nil && !reflect.DeepEqual(sNssai, policyContext.SliceInfo) {
				continue
			}
			return smPolicy
		}
	}
	return nil
}

// returns SM Policy by IPv6
func (ue *UeContext) SMPolicyFindByIdentifiersIpv6(v6 string, sNssai *models.Snssai, dnn string) *UeSmPolicyData {
	ue.SmPolicyMu.RLock()
	defer ue.SmPolicyMu.RUnlock()
	for _, smPolicy := range ue.SmPolicyData {
		policyContext := smPolicy.PolicyContext
		if policyContext.Ipv6AddressPrefix == v6 {
			if dnn != "" && policyContext.Dnn != dnn {
				continue
			}
			if sNssai != nil && !reflect.DeepEqual(sNssai, policyContext.SliceInfo) {
				continue
			}
			return smPolicy
		}
	}
	return nil
}

// AppSessionIdStore -
type AppSessionIdStore struct {
	AppSessionId      string
	AppSessionContext models.Pcf_PolAuth_AppSessionContext
}

var AppSessionContextStore []AppSessionIdStore

// BdtPolicyData_store -
var (
	BdtPolicyData_store    []models.Pcf_BDTPolCtrl_BdtPolicyData
	CreateFailBdtDateStore []models.Udr_DR_BdtData
)

// Convert bitRate string to float64 with uint Kbps
func ConvertBitRateToKbps(bitRate string) (kBitRate float64, err error) {
	list := strings.Split(bitRate, " ")
	if len(list) != 2 {
		err = fmt.Errorf("bitRate format error")
		return 0, err
	}
	// TS 29.571 BitRate uses decimal SI prefixes.
	var exp int
	switch list[1] {
	case "Tbps":
		exp = 9
	case "Gbps":
		exp = 6
	case "Mbps":
		exp = 3
	case "Kbps":
		exp = 0
	case "bps":
		exp = -3
	default:
		err = fmt.Errorf("bitRate format error")
		return 0, err
	}
	// Check syntax first. A long number can exceed ParseFloat's exponent
	// limit, so determine its range only after normalization.
	kBitRate, err = strconv.ParseFloat(list[0], 64)
	if err != nil && !errors.Is(err, strconv.ErrRange) {
		return 0, err
	}
	if err == nil && (math.IsInf(kBitRate, 0) || math.IsNaN(kBitRate)) {
		return kBitRate, nil
	}

	number := strings.ReplaceAll(strings.TrimLeft(list[0], "+-"), "_", "")
	markers, step := "eE", int64(1)
	if strings.HasPrefix(number, "0x") || strings.HasPrefix(number, "0X") {
		// Each hexadecimal digit shifts the binary exponent by four.
		number, markers, step = number[2:], "pP", 4
	}
	exponent := "0"
	if i := strings.IndexAny(number, markers); i >= 0 {
		number, exponent = number[:i], number[i+1:]
	}
	whole, fraction, _ := strings.Cut(number, ".")
	digits := whole + fraction
	significant := strings.TrimLeft(digits, "0")
	if significant == "" {
		return kBitRate, nil
	}

	// Beyond this bound no point position or unit can offset the exponent.
	inputExp, err := strconv.ParseInt(exponent, 10, 64)
	bound := int64(len(digits))*step + 1200
	if err != nil || inputExp > bound || inputExp < -bound {
		if inputExp < 0 {
			return math.Copysign(0, kBitRate), nil
		}
		return 0, &strconv.NumError{Func: "ParseFloat", Num: list[0], Err: strconv.ErrRange}
	}
	leadingZeros := len(digits) - len(significant)
	scale := int64(len(whole)-leadingZeros-1)*step + inputExp
	if step == 4 {
		return scaleHexBitRate(list[0], significant, scale, exp, kBitRate)
	}
	mantissa := significant[:1] + "." + significant[1:] + "e"
	unscaled, err := strconv.ParseFloat(mantissa+strconv.FormatInt(scale, 10), 64)
	if err != nil {
		return 0, &strconv.NumError{Func: "ParseFloat", Num: list[0], Err: strconv.ErrRange}
	}
	if exp == 0 {
		return math.Copysign(unscaled, kBitRate), nil
	}

	// Scale before rounding. Only overflow caused by scaling yields infinity.
	scaled, scaleErr := strconv.ParseFloat(mantissa+strconv.FormatInt(scale+int64(exp), 10), 64)
	if scaleErr != nil && !math.IsInf(scaled, 0) {
		return 0, scaleErr
	}
	return math.Copysign(scaled, kBitRate), nil
}

// scaleHexBitRate keeps the hexadecimal value exact until after SI scaling.
func scaleHexBitRate(input, significant string, scale int64, exp int, sign float64) (float64, error) {
	// The leading hex digit is in [1, 15]. Outside these bounds even
	// the largest unit cannot rescue underflow, or the input overflows.
	if scale < -1108 {
		return math.Copysign(0, sign), nil
	}
	if scale > 1023 {
		return 0, &strconv.NumError{Func: "ParseFloat", Num: input, Err: strconv.ErrRange}
	}
	significant = strings.TrimRight(significant, "0")
	n, ok := new(big.Int).SetString(significant, 16)
	if !ok {
		return 0, &strconv.NumError{Func: "ParseFloat", Num: input, Err: strconv.ErrSyntax}
	}
	shift := scale - 4*int64(len(significant)-1)
	d := big.NewInt(1)
	if shift < 0 {
		d.Lsh(d, uint(-shift))
	} else {
		n.Lsh(n, uint(shift))
	}
	rate := new(big.Rat).SetFrac(n, d)
	if original, _ := rate.Float64(); math.IsInf(original, 0) {
		return 0, &strconv.NumError{Func: "ParseFloat", Num: input, Err: strconv.ErrRange}
	}
	factor := big.NewRat(int64(math.Pow10(max(exp, 0))), int64(math.Pow10(max(-exp, 0))))
	scaled, _ := rate.Mul(rate, factor).Float64()
	return math.Copysign(scaled, sign), nil
}

// Convert bitRate from float64 to String
func ConvertBitRateToString(kBitRate float64) (bitRate string) {
	return fmt.Sprintf("%f Kbps", kBitRate)
}
