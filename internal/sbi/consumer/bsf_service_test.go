package consumer

import (
	"io"
	"net/http"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/h2non/gock"
	"github.com/stretchr/testify/require"

	"github.com/free5gc/openapi/models"
	pcf_context "github.com/free5gc/pcf/internal/context"
	"github.com/free5gc/pcf/pkg/factory"
)

// fakeBSF has at most one binding. It answers no request before silentUntil.
type fakeBSF struct {
	silentUntil time.Time
	failDelete  []int // statuses of the first deletions, 0 for a broken connection

	mu       sync.Mutex
	requests []string // carried out
	binding  bool
}

func (b *fakeBSF) RoundTrip(req *http.Request) (*http.Response, error) {
	select {
	case <-time.After(time.Until(b.silentUntil)):
	case <-req.Context().Done():
		return nil, req.Context().Err()
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.requests = append(b.requests, req.Method+" "+req.URL.Path)
	resp := &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: http.NoBody, Request: req}
	switch {
	case req.Method == http.MethodPost:
		b.binding = true
		resp.StatusCode = http.StatusCreated
		resp.Header.Set("Location", "/nbsf-management/v1/pcfBindings/1")
	case req.Method == http.MethodDelete && len(b.failDelete) > 0:
		resp.StatusCode, b.failDelete = b.failDelete[0], b.failDelete[1:]
		if resp.StatusCode == 0 {
			return nil, io.ErrUnexpectedEOF
		}
	case req.Method == http.MethodDelete:
		b.binding = false
		resp.StatusCode = http.StatusNoContent
	}
	return resp, nil
}

func (b *fakeBSF) state() (requests []string, binding bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return slices.Clone(b.requests), b.binding
}

// withBSF runs f in a synctest bubble with a consumer whose requests to the BSF go to bsf. After the registration,
// the NRF does not list the BSF for the next unlisted lookups.
func withBSF(t *testing.T, bsf *fakeBSF, unlisted int, f func(*testing.T, *Consumer, *pcf_context.UeSmPolicyData)) {
	oldConfig := factory.PcfConfig
	factory.PcfConfig = &factory.Config{Configuration: &factory.Configuration{Bsf: &factory.Bsf{Enable: true}}}
	t.Cleanup(func() { factory.PcfConfig = oldConfig })

	synctest.Test(t, func(t *testing.T) {
		c := newNrfTestConsumer(t)
		c.nbsfService.getHTTPClient().Transport = bsf
		lookup := func() *gock.Request { return gock.New(testNrfUri).Get("/nnrf-disc/v1/nf-instances") }
		listed := map[string]any{"nfInstances": []any{map[string]any{
			"nfInstanceId": testNfId, "nfType": "BSF", "nfStatus": "REGISTERED",
			"nfServices": []any{map[string]any{
				"serviceInstanceId": "0", "serviceName": "nbsf-management", "scheme": "http",
				"nfServiceStatus": "REGISTERED",
				"ipEndPoints":     []any{map[string]any{"ipv4Address": "127.0.0.15", "port": 8000}},
			}},
		}}}
		lookup().Reply(http.StatusOK).JSON(listed)
		if unlisted > 0 {
			lookup().Times(unlisted).Reply(http.StatusOK).JSON(map[string]any{"nfInstances": []any{}})
		}
		lookup().Persist().Reply(http.StatusOK).JSON(listed)
		f(t, c, &pcf_context.UeSmPolicyData{PolicyContext: &models.Pcf_SMPolCtrl_SmPolicyContextData{
			Supi: "imsi-208930000000001", Dnn: "internet", SliceInfo: &models.Snssai{Sst: 1},
		}})
	})
}

const (
	register = "POST /nbsf-management/v1/pcfBindings"
	update   = "PATCH /nbsf-management/v1/pcfBindings/1"
	remove   = "DELETE /nbsf-management/v1/pcfBindings/1"
)

// SM policy procedures wait for the BSF only for a short time. What they asked for is still done later.
func TestSMPolicyProceduresWithSilentBSF(t *testing.T) {
	for _, tc := range []struct {
		name          string
		atFirst, then time.Duration // how long the BSF is silent, from the registration on and after it
		wantRequests  []string
		wantBinding   bool
	}{
		{"answers", 0, 0, []string{register, update, remove}, false},
		{"answers the registration late", 30 * time.Second, 0, []string{register, update, remove}, false},
		{"never answers", time.Hour, 0, nil, false},
		{"answers update and deletion late", 0, 30 * time.Second, []string{register, update, remove}, false},
		{"never answers update and deletion", 0, time.Hour, []string{register}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bsf := &fakeBSF{}
			withBSF(t, bsf, 0, func(t *testing.T, c *Consumer, policy *pcf_context.UeSmPolicyData) {
				check := func(silent bool, procedure func() error) {
					start := time.Now()
					err := procedure()
					if silent {
						require.Error(t, err)
						require.Equal(t, bsfWait, time.Since(start))
					} else {
						require.NoError(t, err)
						require.Zero(t, time.Since(start))
					}
				}
				bsf.silentUntil = time.Now().Add(tc.atFirst)
				check(tc.atFirst > 0, func() error { return c.RegisterPCFBinding(policy) })
				if tc.then > 0 {
					bsf.silentUntil = time.Now().Add(tc.then)
				}
				check(tc.atFirst+tc.then > 0, func() error { return c.UpdatePCFBinding(policy) })
				check(tc.atFirst+tc.then > 0, func() error { return c.DeletePCFBinding(policy.BsfBinding) })

				time.Sleep(4 * bsfBackgroundTimeout)
				requests, binding := bsf.state()
				require.ElementsMatch(t, tc.wantRequests, requests)
				require.Equal(t, tc.wantBinding, binding)
			})
		})
	}
}

// A binding that the BSF registers late still belongs to its SM policy.
func TestLateBindingIsKept(t *testing.T) {
	bsf := &fakeBSF{}
	withBSF(t, bsf, 0, func(t *testing.T, c *Consumer, policy *pcf_context.UeSmPolicyData) {
		bsf.silentUntil = time.Now().Add(30 * time.Second)
		require.Error(t, c.RegisterPCFBinding(policy))
		<-policy.BsfBinding.Done
		require.Equal(t, "1", policy.BsfBinding.ID)
		time.Sleep(time.Hour)
		requests, _ := bsf.state()
		require.Equal(t, []string{register}, requests)
	})
}

// Nobody else deletes the binding once the SM policy is gone, so the PCF tries again, but not forever.
func TestFailedBindingDeletionIsRepeated(t *testing.T) {
	for _, tc := range []struct {
		name       string
		failDelete []int
		unlisted   int
	}{
		{"broken connection", []int{0, 0}, 0},
		{"error status", []int{http.StatusServiceUnavailable, http.StatusUnauthorized}, 0},
		{"BSF not listed by the NRF", nil, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bsf := &fakeBSF{failDelete: tc.failDelete}
			withBSF(t, bsf, tc.unlisted, func(t *testing.T, c *Consumer, policy *pcf_context.UeSmPolicyData) {
				require.NoError(t, c.RegisterPCFBinding(policy))
				start := time.Now()
				require.Error(t, c.DeletePCFBinding(policy.BsfBinding))
				require.Zero(t, time.Since(start))
				_, binding := bsf.state()
				require.True(t, binding)
				time.Sleep(2*bsfRetryInterval + time.Millisecond)
				_, binding = bsf.state()
				require.False(t, binding)
			})
		})
	}
	t.Run("not forever", func(t *testing.T) {
		bsf := &fakeBSF{failDelete: make([]int, 1000)}
		withBSF(t, bsf, 0, func(t *testing.T, c *Consumer, policy *pcf_context.UeSmPolicyData) {
			require.NoError(t, c.RegisterPCFBinding(policy))
			require.Error(t, c.DeletePCFBinding(policy.BsfBinding))
			time.Sleep(time.Hour)
			requests, _ := bsf.state()
			require.Len(t, requests, 2+int(bsfBackgroundTimeout/bsfRetryInterval))
		})
	})
}

// slowConfigPcf keeps the caller that builds the BSF client busy until the others arrive.
type slowConfigPcf struct{ testPcf }

func (p *slowConfigPcf) Config() *factory.Config {
	time.Sleep(20 * time.Millisecond)
	return p.cfg
}

// All callers share one client, also when the first ones arrive together.
func TestBSFClientIsShared(t *testing.T) {
	service := &nbsfService{consumer: &Consumer{pcf: &slowConfigPcf{testPcf{
		cfg: &factory.Config{Configuration: &factory.Configuration{}},
	}}}}
	clients := make([]*http.Client, 16)
	var wg sync.WaitGroup
	for i := range clients {
		wg.Go(func() { clients[i] = service.getHTTPClient() })
	}
	wg.Wait()
	for _, client := range clients {
		require.Same(t, clients[0], client)
	}
}
