// Package service defines the deployable process inventory.
package service

import "fmt"

// Descriptor is the immutable startup contract of a deployable process.
type Descriptor struct {
	Name               string
	DefaultHTTPAddress string
	RequiresWorkerMode bool
}

var (
	ControlAPI = Descriptor{
		Name:               "control-api",
		DefaultHTTPAddress: ":8081",
	}
	MessageAPI = Descriptor{
		Name:               "message-api",
		DefaultHTTPAddress: ":8082",
	}
	PipelineWorker = Descriptor{
		Name:               "pipeline-worker",
		DefaultHTTPAddress: ":8083",
		RequiresWorkerMode: true,
	}
	ProviderGateway = Descriptor{
		Name:               "provider-gateway",
		DefaultHTTPAddress: ":8084",
	}
	SMPPServer = Descriptor{
		Name:               "smpp-server",
		DefaultHTTPAddress: ":8085",
	}
	IntegrationGateway = Descriptor{
		Name:               "integration-gateway",
		DefaultHTTPAddress: ":8086",
	}
	MediaGateway = Descriptor{
		Name:               "media-gateway",
		DefaultHTTPAddress: ":8087",
	}
)

var known = map[string]Descriptor{
	ControlAPI.Name:         ControlAPI,
	MessageAPI.Name:         MessageAPI,
	PipelineWorker.Name:     PipelineWorker,
	ProviderGateway.Name:    ProviderGateway,
	SMPPServer.Name:         SMPPServer,
	IntegrationGateway.Name: IntegrationGateway,
	MediaGateway.Name:       MediaGateway,
}

// Validate rejects descriptors that are not part of the planned deployment.
func (d Descriptor) Validate() error {
	want, ok := known[d.Name]
	if !ok || want != d {
		return fmt.Errorf("unknown or modified service descriptor %q", d.Name)
	}
	return nil
}

// All returns a copy of the complete deployable process inventory.
func All() []Descriptor {
	return []Descriptor{
		ControlAPI,
		MessageAPI,
		PipelineWorker,
		ProviderGateway,
		SMPPServer,
		IntegrationGateway,
		MediaGateway,
	}
}
