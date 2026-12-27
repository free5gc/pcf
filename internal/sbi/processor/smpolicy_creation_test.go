package processor

import (
	"fmt"
	"reflect"
	"sync"
	"testing"

	pcf_context "github.com/free5gc/pcf/internal/context"
	"github.com/free5gc/util/idgenerator"
)

// The SMF creates the SM policies of several PDU sessions of a UE at the same time. Each creation that
// fails restores the rating groups of its own SM policy only. Without a lock the runtime stops the PCF
// with "concurrent map read and map write".
func TestConcurrentSmPolicyCreationsKeepRatingGroups(t *testing.T) {
	const supi, sessions = "imsi-001010000000001", 4
	ue, err := pcf_context.NewUeContext(supi)
	if err != nil {
		t.Fatal(err)
	}
	ue.RatingGroupData = make(map[string][]int32)
	for i := range int32(sessions) {
		ue.RatingGroupData[fmt.Sprintf("%s-%d", supi, i)] = []int32{i}
	}
	var wg sync.WaitGroup
	for i := range sessions {
		wg.Go(func() {
			for range 1000 {
				newSmPolicyCreation(ue, fmt.Sprintf("%s-%d", supi, i), idgenerator.NewGenerator(1, 10)).rollback()
			}
		})
	}
	wg.Wait()
	for i := range int32(sessions) {
		policyID := fmt.Sprintf("%s-%d", supi, i)
		if got := ue.RatingGroupData[policyID]; !reflect.DeepEqual(got, []int32{i}) {
			t.Errorf("rating groups of %s = %v, want [%d]", policyID, got, i)
		}
	}
}
