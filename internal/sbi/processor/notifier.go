package processor

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/mohae/deepcopy"
	"go.mongodb.org/mongo-driver/bson"

	"github.com/free5gc/openapi/models"
	pcf_context "github.com/free5gc/pcf/internal/context"
	"github.com/free5gc/pcf/internal/logger"
	"github.com/free5gc/pcf/internal/util"
	"github.com/free5gc/util/metrics/sbi"
	"github.com/free5gc/util/mongoapi"
)

func (p *Processor) HandleAmfStatusChangeNotify(
	c *gin.Context,
	amfStatusChangeNotification models.Amf_Comm_AmfStatusChangeNotification,
) {
	logger.CallbackLog.Warnf("[PCF] Handle Amf Status Change Notify is not implemented.")

	// TODO: handle AMF Status Change Notify
	logger.CallbackLog.Debugf("receive AMF status change notification[%+v]", amfStatusChangeNotification)

	c.Status(http.StatusNoContent)
}

func (p *Processor) HandlePolicyDataChangeNotify(
	c *gin.Context,
	supi string,
	notifications []*models.Udr_DR_PolicyDataChangeNotification,
) {
	logger.CallbackLog.Warnf("[PCF] Handle Policy Data Change Notify is not implemented.")

	PolicyDataChangeNotifyProcedure(supi, notifications)

	c.JSON(http.StatusNotImplemented, gin.H{})
}

// TODO: handle Policy Data Change Notify
func PolicyDataChangeNotifyProcedure(supi string, notifications []*models.Udr_DR_PolicyDataChangeNotification) {
}

func (p *Processor) HandleInfluenceDataUpdateNotify(
	c *gin.Context,
	supi string,
	pduSessionId string,
	trafficInfluDataNotif []models.Udr_DR_TrafficInfluDataNotif,
) {
	logger.CallbackLog.Infof("[PCF] Handle Influence Data Update Notify")

	smPolicyID := fmt.Sprintf("%s-%s", supi, pduSessionId)
	ue := p.Context().PCFUeFindByPolicyId(smPolicyID)
	storedPolicy := ue.LoadSmPolicy(smPolicyID)
	if storedPolicy == nil {
		problemDetail := util.GetProblemDetail("smPolicyID not found in PCF", util.CONTEXT_NOT_FOUND)
		logger.CallbackLog.Error(problemDetail.Detail)
		c.Set(sbi.IN_PB_DETAILS_CTX_STR, problemDetail.Cause)
		c.JSON(int(problemDetail.Status), problemDetail)
		return
	}
	storedPolicy.InfluenceDataMu.Lock()
	defer storedPolicy.InfluenceDataMu.Unlock()
	// The policy is staged and committed under ReportsMu, as for an SM policy update, so that
	// neither commits over the changes of the other. It is released before the SMF is notified,
	// which may be waiting for an SM policy update to be answered.
	storedPolicy.ReportsMu.Lock()
	policyLocked := true
	defer func() {
		if policyLocked {
			storedPolicy.ReportsMu.Unlock()
		}
	}()

	// Commit the routing policy only after the entire notification batch succeeds.
	smPolicy := &pcf_context.UeSmPolicyData{
		PolicyContext:       storedPolicy.PolicyContext,
		PolicyDecision:      deepcopy.Copy(storedPolicy.PolicyDecision).(*models.Pcf_SMPolCtrl_SmPolicyDecision),
		PccRuleIdGenerator:  storedPolicy.PccRuleIdGenerator,
		ChargingIdGenerator: storedPolicy.ChargingIdGenerator,
		TrafficInfluence:    deepcopy.Copy(storedPolicy.TrafficInfluence).(*pcf_context.TrafficInfluenceState),
	}
	var reservations []influenceReservation
	transferred := 0
	defer func() {
		for _, item := range reservations[transferred:] {
			p.Context().RatingGroupIdGenerator.FreeID(item.id)
		}
	}()

	for _, notification := range trafficInfluDataNotif {
		influenceID := getInfluenceID(notification.ResUri)
		if influenceID == "" {
			continue
		}
		// notifying deletion
		if notification.TrafficInfluData == nil {
			var err error
			_, err = util.RemoveTrafficInfluencePolicy(smPolicy, influenceID)
			if err != nil {
				logger.CallbackLog.Errorf("Remove TI rules: %v", err)
				c.Status(http.StatusInternalServerError)
				return
			}
		} else {
			var chgData *models.Pcf_SMPolCtrl_ChargingData

			trafficInfluData := *notification.TrafficInfluData
			if trafficInfluData.Snssai == nil {
				problemDetail := util.GetProblemDetail(
					"Errorneous/Missing Mandotory IE: trafficInfluData.snssai",
					util.ERROR_REQUEST_PARAMETERS,
				)
				logger.CallbackLog.Warnf("Influence data notify validation failed: %+v", problemDetail)
				c.Set(sbi.IN_PB_DETAILS_CTX_STR, problemDetail.Cause)
				c.JSON(int(problemDetail.Status), problemDetail)
				return
			}

			needsDefault, err := util.TrafficInfluenceNeedsDefault(smPolicy, trafficInfluData)
			if err != nil {
				problem := util.GetProblemDetail(err.Error(), util.ERROR_REQUEST_PARAMETERS)
				c.Set(sbi.IN_PB_DETAILS_CTX_STR, problem.Cause)
				c.JSON(int(problem.Status), problem)
				return
			}
			if needsDefault {
				filterCharging := bson.M{
					"ueId":   ue.Supi,
					"snssai": util.SnssaiModelsToHex(*trafficInfluData.Snssai),
					"dnn":    "",
					"filter": "",
				}
				chargingInterface, online, err := loadChargingTemplate(filterCharging, 2)
				if err != nil {
					sendChargingDataError(c, err)
					return
				}
				if chargingInterface != nil {
					rg, err1 := allocateUnusedRatingGroup(p.Context().RatingGroupIdGenerator, ue.Supi, chargingQueryStrength)
					if err1 != nil {
						logger.SmPolicyLog.Error("rating group allocate error")
						problemDetails := util.GetProblemDetail("rating group allocate error", util.INSUFFICIENT_RESOURCES)
						c.Set(sbi.IN_PB_DETAILS_CTX_STR, problemDetails.Cause)
						c.JSON(int(problemDetails.Status), problemDetails)
						return
					}
					reservations = append(reservations, influenceReservation{id: rg, charging: chargingInterface})
					chgData = &models.Pcf_SMPolCtrl_ChargingData{
						ChgId:          util.GetChgId(smPolicy.ChargingIdGenerator),
						RatingGroup:    int32(rg),
						ReportingLevel: models.Pcf_SMPolCtrl_ReportingLevel_RAT_GR_LEVEL,
						MeteringMethod: models.Pcf_SMPolCtrl_MeteringMethod_VOLUME,
						Online:         online,
						Offline:        !online,
					}

					chargingInterface["ratingGroup"] = chgData.RatingGroup
					smPolicy.ChargingIdGenerator++
				}
			}

			_, err = util.SetTrafficInfluencePolicy(smPolicy, influenceID, trafficInfluData, chgData)
			if err != nil {
				problem := util.GetProblemDetail(err.Error(), util.ERROR_REQUEST_PARAMETERS)
				logger.CallbackLog.Warnf("Cannot apply TI routing policy: %v", err)
				c.Set(sbi.IN_PB_DETAILS_CTX_STR, problem.Cause)
				c.JSON(int(problem.Status), problem)
				return
			}
		}
	}
	decision := util.TrafficInfluencePolicyChanges(storedPolicy.PolicyDecision, smPolicy.PolicyDecision)
	// Write every session charging copy before publishing any rating group: a
	// rating group without its copy would make CHF fail every charging request.
	var written []bson.M
	for _, item := range reservations {
		logger.SmPolicyLog.Tracef("put ratingGroup[%d] for [%s] to MongoDB", item.id, ue.Supi)
		copyFilter, err := insertSessionChargingData(ue.Supi, item.charging, int32(item.id), 2)
		written = append(written, copyFilter)
		if err != nil {
			logger.SmPolicyLog.Errorf("Fail to put charging data to mongoDB err: %+v", err)
			p.rollbackInfluenceChargingData(written, &reservations)
			sendChargingDataError(c, err)
			return
		}
	}
	for _, item := range reservations {
		if ue.RatingGroupData == nil {
			ue.RatingGroupData = make(map[string][]int32)
		}
		ue.RatingGroupData[smPolicyID] = append(ue.RatingGroupData[smPolicyID], int32(item.id))
		transferred++
	}
	*storedPolicy.PolicyDecision = *smPolicy.PolicyDecision
	storedPolicy.PccRuleIdGenerator = smPolicy.PccRuleIdGenerator
	storedPolicy.ChargingIdGenerator = smPolicy.ChargingIdGenerator
	storedPolicy.TrafficInfluence = smPolicy.TrafficInfluence
	notificationUri := storedPolicy.PolicyContext.NotificationUri
	policyLocked = false
	storedPolicy.ReportsMu.Unlock()
	smPolicyNotification := models.Pcf_SMPolCtrl_SmPolicyNotification{
		ResourceUri:      util.GetResourceUri(models.Nrf_NFMgmt_ServiceName_NPCF_SMPOLICYCONTROL, smPolicyID),
		SmPolicyDecision: decision,
	}
	if len(decision.PccRules) != 0 || len(decision.TraffContDecs) != 0 ||
		len(decision.QosDecs) != 0 || len(decision.ChgDecs) != 0 {
		p.SendSMPolicyUpdateNotification(notificationUri, &smPolicyNotification)
	}
	c.Status(http.StatusNoContent)
}

// influenceReservation is a rating group allocated by one influence notification
// together with the charging template copied for it.
type influenceReservation struct {
	id       int64
	charging map[string]interface{}
}

// rollbackInfluenceChargingData removes the session charging copies written by
// a failed influence notification batch. Rating groups whose copy may still
// exist (failed or unacknowledged delete) are dropped from reservations so the
// deferred cleanup does not free them for reuse.
func (p *Processor) rollbackInfluenceChargingData(written []bson.M, reservations *[]influenceReservation) {
	unsafe := make(map[int64]struct{})
	for i, filter := range written {
		group := int64(filter["ratingGroup"].(int32))
		if err := mongoapi.RestfulAPIDeleteOne(chargingDataColl, filter); err != nil {
			logger.SmPolicyLog.Errorf("Failed to clean up charging data after influence notify failure: %v", err)
			unsafe[group] = struct{}{}
		}
		// The last write failed: it may still apply later, or another document
		// already owns this rating group.
		if i == len(written)-1 {
			unsafe[group] = struct{}{}
		}
	}
	kept := (*reservations)[:0]
	for _, item := range *reservations {
		if _, skip := unsafe[item.id]; !skip {
			kept = append(kept, item)
		}
	}
	*reservations = kept
}

func getInfluenceID(resUri string) string {
	temp := strings.Split(resUri, "/")
	return temp[len(temp)-1]
}
