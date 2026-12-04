package processor

import (
	"fmt"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/bson/primitive"

	pcf_context "github.com/free5gc/pcf/internal/context"
	"github.com/free5gc/pcf/internal/logger"
	"github.com/free5gc/util/idgenerator"
	"github.com/free5gc/util/mongoapi"
)

// smPolicyCreation owns only resources acquired by one create request. In
// particular, a failed replacement must not free another session's rating groups.
type smPolicyCreation struct {
	ue                  *pcf_context.UeContext
	policyID            string
	previousPolicy      *pcf_context.UeSmPolicyData
	previousGroups      []int32
	hadGroups           bool
	generator           *idgenerator.IDGenerator
	allocated           []int64
	chargingCopies      []bson.M
	retainedRatingGroup int64
	committed           bool
}

func newSmPolicyCreation(ue *pcf_context.UeContext, policyID string,
	generator *idgenerator.IDGenerator,
) *smPolicyCreation {
	groups, exists := ue.RatingGroupData[policyID]
	return &smPolicyCreation{
		ue: ue, policyID: policyID, previousPolicy: ue.LoadSmPolicy(policyID),
		previousGroups: append([]int32(nil), groups...), hadGroups: exists, generator: generator,
	}
}

func (creation *smPolicyCreation) allocateRatingGroup() (int64, error) {
	id, err := allocateUnusedRatingGroup(creation.generator, creation.ue.Supi, chargingQueryStrength)
	if err == nil {
		creation.allocated = append(creation.allocated, id)
	}
	return id, err
}

const (
	// chargingQueryStrength is the collation strength used for charging data
	// queries: 2 means case-insensitive.
	chargingQueryStrength = 2
	// maxRatingGroupProbes bounds how many rating groups one allocation may skip
	// because a session charging copy already owns them.
	maxRatingGroupProbes = 1024
)

// allocateUnusedRatingGroup allocates a rating group that has no session
// charging copy for supi in MongoDB.
//
// The generator lives in memory and restarts from its minimum value, while
// session charging copies persist: they are kept on subscriber deletion, and a
// core network stopped without releasing its sessions leaves them behind. CHF
// looks a copy up by ueId and ratingGroup, so reusing such a group would make
// the new copy collide with the old one. A group found in use stays allocated,
// so this PCF never offers it again.
//
// A failed lookup does not block allocation: the insert that follows checks
// for an existing copy again and reports the collision.
func allocateUnusedRatingGroup(generator *idgenerator.IDGenerator, supi string, strength int) (int64, error) {
	for range maxRatingGroupProbes {
		id, err := generator.Allocate()
		if err != nil {
			return 0, err
		}
		existing, err := mongoapi.RestfulAPIGetOne(chargingDataColl, bson.M{"ueId": supi, "ratingGroup": int32(id)}, strength)
		if err != nil {
			logger.SmPolicyLog.Warnf("Check charging data of rating group %d for %s: %v", id, supi, err)
			return id, nil
		}
		if existing == nil {
			return id, nil
		}
		logger.SmPolicyLog.Infof("Skip rating group %d: %s already has charging data for it", id, supi)
	}
	return 0, fmt.Errorf("no unused rating group for %s after %d attempts", supi, maxRatingGroupProbes)
}

func (creation *smPolicyCreation) putChargingData(data map[string]interface{}, ratingGroup int32, strength int) error {
	copyFilter, err := insertSessionChargingData(creation.ue.Supi, data, ratingGroup, strength)
	// Record ownership even on failure so rollback can target the same document
	// when the server does not acknowledge the write.
	creation.chargingCopies = append(creation.chargingCopies, copyFilter)
	if err != nil {
		// A timed-out insert can still take effect after the rollback command,
		// and an existing copy belongs to someone else: never reuse the group.
		creation.retainedRatingGroup = int64(ratingGroup)
	}
	return err
}

// insertSessionChargingData stores a per-session copy of a charging template
// under a new _id. The returned filter identifies exactly that copy and is valid
// even when an error is returned, so callers can roll it back.
func insertSessionChargingData(
	supi string, data map[string]interface{}, ratingGroup int32, strength int,
) (bson.M, error) {
	id := primitive.NewObjectID()
	data["_id"] = id
	data["ueId"] = supi
	data["ratingGroup"] = ratingGroup
	filter := bson.M{"ueId": supi, "ratingGroup": ratingGroup}
	copyFilter := bson.M{"_id": id, "ueId": supi, "ratingGroup": ratingGroup}

	existed, err := mongoapi.RestfulAPIPutOneNotUpdate(chargingDataColl, filter, data, strength)
	if err != nil {
		return copyFilter, err
	}
	if existed {
		return copyFilter, fmt.Errorf("charging data already exists for rating group %d", ratingGroup)
	}
	return copyFilter, nil
}

func (creation *smPolicyCreation) rollback() {
	if creation.committed {
		return
	}
	// If MongoDB cannot delete a charging copy, avoid reusing the same
	// rating group while that copy may still exist in the database.
	unsafeToReuse := make(map[int64]struct{})
	for _, filter := range creation.chargingCopies {
		if err := mongoapi.RestfulAPIDeleteOne(chargingDataColl, filter); err != nil {
			logger.SmPolicyLog.Errorf("Failed to clean up charging data after SM policy create failure: %v", err)
			if group, ok := filter["ratingGroup"].(int32); ok {
				unsafeToReuse[int64(group)] = struct{}{}
			}
		}
	}
	for _, id := range creation.allocated {
		if _, unsafe := unsafeToReuse[id]; unsafe || id == creation.retainedRatingGroup {
			continue
		}
		creation.generator.FreeID(id)
	}
	if creation.hadGroups {
		creation.ue.RatingGroupData[creation.policyID] = creation.previousGroups
	} else {
		delete(creation.ue.RatingGroupData, creation.policyID)
	}
	if creation.previousPolicy != nil {
		creation.ue.StoreSmPolicy(creation.policyID, creation.previousPolicy)
	} else {
		creation.ue.DeleteSmPolicy(creation.policyID)
	}
}

// commit retains only the new policy's rating groups. When replacing an existing
// policy, its old groups must not remain associated with the replacement: the
// normal SM policy delete path would otherwise free both generations later.
// MongoDB cleanup is best effort, like HandleDeleteSmPolicyContextRequest.
func (creation *smPolicyCreation) commit() {
	creation.committed = true
	if creation.previousPolicy == nil {
		return
	}

	newGroups := make([]int32, 0, len(creation.allocated))
	newIDs := make(map[int64]struct{}, len(creation.allocated))
	for _, id := range creation.allocated {
		newGroups = append(newGroups, int32(id))
		newIDs[id] = struct{}{}
	}
	if len(newGroups) == 0 {
		delete(creation.ue.RatingGroupData, creation.policyID)
	} else {
		creation.ue.RatingGroupData[creation.policyID] = newGroups
	}

	for _, oldGroup := range creation.previousGroups {
		if _, reused := newIDs[int64(oldGroup)]; reused {
			// Never free a group still owned by the replacement, even when
			// a pre-existing allocator/map inconsistency caused reuse.
			continue
		}
		if err := mongoapi.RestfulAPIDeleteMany(chargingDataColl, bson.M{
			"ueId":        creation.ue.Supi,
			"ratingGroup": oldGroup,
		}); err != nil {
			// Retain the allocator reservation if a stale charging copy
			// could not be removed; reusing this ID would be unsafe.
			logger.SmPolicyLog.Errorf("Failed to clean up replaced SM policy rating group %d: %v", oldGroup, err)
			continue
		}
		creation.generator.FreeID(int64(oldGroup))
	}
}
