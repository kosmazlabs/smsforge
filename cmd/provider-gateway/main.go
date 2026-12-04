package main

import (
	"os"

	"github.com/kosmazlabs/smsforge/internal/platform/app"
	"github.com/kosmazlabs/smsforge/internal/platform/service"
	"github.com/kosmazlabs/smsforge/internal/providergateway"
)

func main() {
	os.Exit(app.MainWithBuilder(service.ProviderGateway, providergateway.Builder(providergateway.Ports{})))
}
