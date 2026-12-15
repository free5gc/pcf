package consumer

import (
	"context"

	"github.com/free5gc/openapi/amf/Comm"
	"github.com/free5gc/openapi/nrf/NFDisc"
	"github.com/free5gc/openapi/nrf/NFMgmt"
	"github.com/free5gc/openapi/pcf/AMPolCtrl"
	"github.com/free5gc/openapi/udr/DR"
	pcf_context "github.com/free5gc/pcf/internal/context"
	"github.com/free5gc/pcf/internal/logger"
	"github.com/free5gc/pcf/pkg/factory"
	"github.com/free5gc/util/nfheartbeat"
)

type pcf interface {
	Config() *factory.Config
	Context() *pcf_context.PCFContext
	CancelContext() context.Context
}

type Consumer struct {
	pcf

	// consumer services
	*nnrfService
	*namfService
	*nudrService
	*npcfService
	*nbsfService
}

func NewConsumer(pcf pcf) (*Consumer, error) {
	c := &Consumer{
		pcf: pcf,
	}

	c.nnrfService = &nnrfService{
		consumer:        c,
		nfMngmntClients: make(map[string]*NFMgmt.APIClient),
		nfDiscClients:   make(map[string]*NFDisc.APIClient),
	}
	heartbeat, err := nfheartbeat.NewRunner(
		nrfRegistrar{c.nnrfService},
		func() int32 { return c.Config().GetNfHeartBeatTimer() },
		logger.ConsumerLog,
	)
	if err != nil {
		return nil, err
	}
	c.nnrfService.heartbeat = heartbeat

	c.namfService = &namfService{
		consumer:     c,
		nfComClients: make(map[string]*Comm.APIClient),
	}

	c.nudrService = &nudrService{
		consumer:         c,
		nfDataSubClients: make(map[string]*DR.APIClient),
	}

	c.npcfService = &npcfService{
		consumer:                c,
		nfAMPolicyControlClient: make(map[string]*AMPolCtrl.APIClient),
	}

	c.nbsfService = &nbsfService{
		consumer: c,
	}

	return c, nil
}

// BSF Service Methods
func (c *Consumer) RegisterPCFBinding(smPolicyData *pcf_context.UeSmPolicyData) (string, error) {
	return c.nbsfService.RegisterPCFBinding(smPolicyData)
}

func (c *Consumer) UpdatePCFBinding(bindingId string, smPolicyData *pcf_context.UeSmPolicyData) error {
	return c.nbsfService.UpdatePCFBinding(bindingId, smPolicyData)
}

func (c *Consumer) DeletePCFBinding(ctx context.Context, bindingId, bsfUri string) error {
	return c.nbsfService.DeletePCFBinding(ctx, bindingId, bsfUri)
}
