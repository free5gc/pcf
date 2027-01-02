package processor

import (
	"github.com/free5gc/openapi/pcf/SMPolCtrl"
	"github.com/free5gc/pcf/internal/sbi/consumer"
	"github.com/free5gc/pcf/pkg/app"
)

type PCF interface {
	app.App
	Consumer() *consumer.Consumer
}

type Processor struct {
	PCF
	smPolicyUpdateClient *SMPolCtrl.APIClient
}

func NewProcessor(pcf PCF) (*Processor, error) {
	p := &Processor{
		PCF: pcf,
	}

	return p, nil
}
