package worker

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/kosmazlabs/smsforge/internal/messaging"
)

func TestPreviewUsesLiveConsentAndQuoteWithoutPersistenceOrPlaintextEcho(t *testing.T) {
	t.Parallel()
	quotes := &quoteFake{}
	preview, err := NewPreviewService(consentFake{}, quotes, fixedClock{serviceTestNow}, "policy-2026-08", 2*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	command := submitCommand()
	response, err := preview.Preview(context.Background(), command)
	if err != nil {
		t.Fatal(err)
	}
	if response.AcceptedCount != 1 || response.RejectedCount != 2 ||
		response.Items[1].Rejection == nil || response.Items[1].Rejection.Code != "RECIPIENT_OPTED_OUT" ||
		response.Items[2].Encoding == nil || response.Items[2].Segments == nil ||
		!response.QuoteExpiresAt.Equal(serviceTestNow.Add(2*time.Minute)) {
		t.Fatalf("unexpected preview: %#v", response)
	}
	for _, item := range response.Items {
		if strings.Contains(item.MaskedMSISDN, "555") || strings.Contains(item.MaskedMSISDN, "+90") {
			t.Fatalf("plaintext-like recipient leaked: %q", item.MaskedMSISDN)
		}
	}
}

func TestPreviewFailsClosedOnConsentDependencyAndDoesNotInventQuote(t *testing.T) {
	t.Parallel()
	preview, err := NewPreviewService(consentError{}, &quoteFake{}, fixedClock{serviceTestNow}, "policy-1", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := preview.Preview(context.Background(), submitCommand()); err != ErrUnavailable {
		t.Fatalf("consent failure = %v", err)
	}
}

type consentError struct{}

func (consentError) Check(context.Context, Identity, string, messaging.ServerMessageClass) (ConsentDisposition, error) {
	return ConsentBlocked, errors.New("consent unavailable")
}
