package main

import (
	"os"

	"github.com/kosmazlabs/smsforge/internal/platform/app"
	"github.com/kosmazlabs/smsforge/internal/platform/service"
	smppruntime "github.com/kosmazlabs/smsforge/internal/smpp/runtime"
)

func main() {
	os.Exit(app.MainWithBuilder(service.SMPPServer, smppruntime.Builder(smppruntime.Ports{})))
}
