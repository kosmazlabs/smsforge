package main

import (
	"os"

	controlruntime "github.com/kosmazlabs/smsforge/internal/controlapi/runtime"
	"github.com/kosmazlabs/smsforge/internal/platform/app"
	"github.com/kosmazlabs/smsforge/internal/platform/service"
)

func main() {
	os.Exit(app.MainWithBuilder(service.ControlAPI, controlruntime.Builder(controlruntime.Ports{})))
}
