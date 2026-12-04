package smpp

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

func TestServerAnswersClientEnquireLink(t *testing.T) {
	_, address, stop := startTestServer(t, newFakeRepository(), &fakeSubmitter{}, nil)
	defer stop()
	connection := dialTestServer(t, address)
	defer connection.Close()
	writeTestPDU(t, connection, bindPDU(CommandBindTransmitter, 1, "customer-a", "correct-horse-battery"))
	if response := readTestPDU(t, connection); response.CommandStatus != StatusOK {
		t.Fatalf("bind=%+v", response)
	}
	writeTestPDU(t, connection, PDU{CommandID: CommandEnquireLink, Sequence: 2})
	response := readTestPDU(t, connection)
	if response.CommandID != CommandEnquireLinkResp || response.CommandStatus != StatusOK || response.Sequence != 2 {
		t.Fatalf("enquire_link response=%+v", response)
	}
}

func TestSessionServerEnquireSequenceAndTimeout(t *testing.T) {
	serverSide, clientSide := net.Pipe()
	defer serverSide.Close()
	defer clientSide.Close()
	current := &session{
		server: &Server{config: testServerConfig()}, connection: serverSide,
		lastActivity: time.Now().UTC(), nextServerSequence: 41,
	}
	written := make(chan error, 1)
	go func() { written <- current.onIdle() }()
	pdu := readTestPDU(t, clientSide)
	if pdu.CommandID != CommandEnquireLink || pdu.CommandStatus != StatusOK || pdu.Sequence != 41 {
		t.Fatalf("server enquire_link=%+v", pdu)
	}
	if err := <-written; err != nil {
		t.Fatal(err)
	}
	if current.acceptEnquireResponse(PDU{CommandID: CommandEnquireLinkResp, CommandStatus: StatusOK, Sequence: 42}) {
		t.Fatal("wrong enquire_link_resp sequence was accepted")
	}
	if !current.acceptEnquireResponse(PDU{CommandID: CommandEnquireLinkResp, CommandStatus: StatusOK, Sequence: 41}) {
		t.Fatal("matching enquire_link_resp was rejected")
	}
	current.mu.Lock()
	current.pendingEnquire = 43
	current.enquireSentAt = time.Now().Add(-2 * current.server.config.EnquireTimeout)
	current.mu.Unlock()
	if err := current.onIdle(); !errors.Is(err, errSessionClosed) {
		t.Fatalf("unanswered enquire_link error=%v", err)
	}
	current.mu.Lock()
	current.pendingEnquire = 0
	current.lastActivity = time.Now().Add(-2 * current.server.config.IdleTimeout)
	current.mu.Unlock()
	if err := current.onIdle(); !errors.Is(err, errSessionClosed) {
		t.Fatalf("idle session error=%v", err)
	}
}

func TestSessionClosesWhenBindLeaseCannotRenew(t *testing.T) {
	serverSide, clientSide := net.Pipe()
	defer clientSide.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	repository := &failedRenewRepository{fakeRepository: newFakeRepository()}
	current := &session{
		server:     &Server{config: testServerConfig(), repository: repository},
		connection: serverSide, cancel: cancel, bound: true,
		principal: Principal{DeploymentID: testDeployment, TenantID: testTenant},
	}
	current.server.config.BindLeaseRefresh = 5 * time.Millisecond
	done := make(chan struct{})
	go func() {
		current.renewLoop(ctx)
		close(done)
	}()
	select {
	case <-ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("failed bind lease renewal did not cancel the session")
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("bind lease renewal loop did not stop")
	}
}

type failedRenewRepository struct{ *fakeRepository }

func (*failedRenewRepository) RenewBind(context.Context, Principal) (bool, error) {
	return false, nil
}
