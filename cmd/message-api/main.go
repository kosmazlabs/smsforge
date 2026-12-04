package main

import (
	"os"

	messageruntime "github.com/kosmazlabs/smsforge/internal/messageapi/runtime"
	"github.com/kosmazlabs/smsforge/internal/platform/app"
	"github.com/kosmazlabs/smsforge/internal/platform/service"
)

func main() {
	os.Exit(app.MainWithBuilder(service.MessageAPI, messageruntime.Builder(messageruntime.Ports{})))
}
