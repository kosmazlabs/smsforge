package main

import (
	"os"

	"github.com/kosmazlabs/smsforge/internal/pipelineworker"
	"github.com/kosmazlabs/smsforge/internal/platform/app"
	"github.com/kosmazlabs/smsforge/internal/platform/service"
)

func main() {
	os.Exit(app.MainWithBuilder(service.PipelineWorker, pipelineworker.Build))
}
