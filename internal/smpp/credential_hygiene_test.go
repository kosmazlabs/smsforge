package smpp

import (
	"context"
	"errors"
	"net"
	"testing"
)

func TestHandleBindScrubsRawNetworkCredentialBuffer(t *testing.T) {
	serverSide, clientSide := net.Pipe()
	defer serverSide.Close()
	defer clientSide.Close()
	server := &Server{config: testServerConfig(), repository: newFakeRepository()}
	current := &session{
		server: server, connection: serverSide, connectionID: "a3500000-0000-4000-8000-000000000099",
		remoteIP: net.ParseIP("192.0.2.10"),
	}
	pdu := bindPDU(CommandBindTransmitter, 1, "customer-a", "wrong-password-value")
	credential := []byte("wrong-password-value")
	result := make(chan error, 1)
	go func() { result <- current.handleBind(context.Background(), pdu) }()
	response := readTestPDU(t, clientSide)
	if response.CommandID != CommandBindTransmitterResp || response.CommandStatus != StatusBindFailed {
		t.Fatalf("bind response=%+v", response)
	}
	if err := <-result; !errors.Is(err, ErrAuthentication) {
		t.Fatalf("bind error=%v", err)
	}
	if containsBytes(pdu.Body, credential) {
		t.Fatal("raw bind PDU retained credential bytes")
	}
}
