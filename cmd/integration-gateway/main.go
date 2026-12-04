package main

import (
	"os"

	"github.com/kosmazlabs/smsforge/internal/integrationgateway"
	"github.com/kosmazlabs/smsforge/internal/platform/app"
	"github.com/kosmazlabs/smsforge/internal/platform/service"
)

func main() {
	os.Exit(app.MainWithBuilder(service.IntegrationGateway, integrationgateway.Builder(integrationgateway.Ports{})))
}
