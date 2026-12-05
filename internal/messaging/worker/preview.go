package worker

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/kosmazlabs/smsforge/internal/messaging"
)

var ErrPreviewInvalidConfig = errors.New("invalid message preview configuration")

type PreviewItem struct {
	Index         int        `json:"index"`
	MaskedMSISDN  string     `json:"masked_msisdn"`
	Eligible      bool       `json:"eligible"`
	Encoding      *string    `json:"encoding,omitempty"`
	Segments      *uint32    `json:"segments,omitempty"`
	EstimatedCost *Money     `json:"estimated_cost,omitempty"`
	Rejection     *Rejection `json:"rejection,omitempty"`
}

type PreviewResponse struct {
	PolicyVersion  string        `json:"policy_version"`
	QuoteExpiresAt time.Time     `json:"quote_expires_at"`
	AcceptedCount  int           `json:"accepted_count"`
	RejectedCount  int           `json:"rejected_count"`
	EstimatedTotal Money         `json:"estimated_total"`
	Items          []PreviewItem `json:"items"`
}

// PreviewService performs the same server-side classification, consent and
// route-quote work used by Submit without reserving balance, encrypting data or
// creating durable state. Submit always repeats these advisory checks.
type PreviewService struct {
	consent             ConsentPort
	quotes              QuotePort
	clock               Clock
	policyVersion       string
	quoteTTL            time.Duration
	jurisdictionProfile string
}

// SetJurisdictionProfile configures recipient phone normalization ("INTL" for
// international E.164, or "TR" for Turkish national/mobile normalization).
func (service *PreviewService) SetJurisdictionProfile(profile string) {
	if service != nil {
		service.jurisdictionProfile = strings.ToUpper(strings.TrimSpace(profile))
	}
}

func NewPreviewService(
	consent ConsentPort,
	quotes QuotePort,
	clock Clock,
	policyVersion string,
	quoteTTL time.Duration,
) (*PreviewService, error) {
	if consent == nil || quotes == nil || clock == nil || !validPolicyVersion(policyVersion) ||
		quoteTTL < time.Second || quoteTTL > 15*time.Minute {
		return nil, ErrPreviewInvalidConfig
	}
	return &PreviewService{
		consent: consent, quotes: quotes, clock: clock,
		policyVersion: policyVersion, quoteTTL: quoteTTL,
	}, nil
}

func (service *PreviewService) Preview(
	ctx context.Context,
	command SubmitCommand,
) (PreviewResponse, error) {
	if service == nil || ctx == nil || ctx.Err() != nil || !validIdentity(command.Identity) ||
		validateSubmission(command.Submission) != nil {
		return PreviewResponse{}, ErrInvalidRequest
	}
	now := service.clock.Now().UTC()
	if now.IsZero() || (command.Submission.SendAt != nil && command.Submission.SendAt.Before(now.Add(-time.Minute))) {
		return PreviewResponse{}, ErrInvalidRequest
	}
	class := messaging.ClassifyMessage(messaging.ClassificationInput{
		RequestedClass: command.Submission.MessageClass,
		Workflow:       messaging.WorkflowGeneral,
	})
	items := make([]PreviewItem, len(command.Submission.Recipients))
	accepted := 0
	var totalMinor int64
	currency := ""
	for index, recipient := range command.Submission.Recipients {
		item := PreviewItem{Index: index, MaskedMSISDN: maskMSISDN(recipient.MSISDN)}
		variables, variableErr := stringVariables(recipient.Variables)
		if variableErr != nil {
			item.Rejection = rejection("INVALID_VARIABLES")
			items[index] = item
			continue
		}
		quote, quoteErr := service.quotes.Quote(ctx, command.Identity, command.Submission.Body, variables, class)
		if quoteErr != nil || quote.AmountMinor < 0 || quote.Segments < 1 || quote.Currency == "" {
			item.Rejection = rejection("MESSAGE_NOT_SENDABLE")
			items[index] = item
			continue
		}
		if currency == "" {
			currency = quote.Currency
		} else if currency != quote.Currency {
			return PreviewResponse{}, ErrUnavailable
		}
		encoding := string(quote.Encoding)
		segments := quote.Segments
		cost := Money{Amount: strconv.FormatInt(quote.AmountMinor, 10), Currency: quote.Currency}
		item.Encoding, item.Segments, item.EstimatedCost = &encoding, &segments, &cost
		e164, normalizeErr := normalizeRecipientMSISDN(service.jurisdictionProfile, recipient.MSISDN)
		if normalizeErr != nil {
			item.Rejection = rejection("INVALID_RECIPIENT")
			items[index] = item
			continue
		}
		item.MaskedMSISDN = maskMSISDN(e164)
		disposition, consentErr := service.consent.Check(ctx, command.Identity, e164, class)
		if consentErr != nil {
			return PreviewResponse{}, ErrUnavailable
		}
		switch disposition {
		case ConsentAllowed:
			if quote.AmountMinor > 0 && totalMinor > (1<<63-1)-quote.AmountMinor {
				return PreviewResponse{}, ErrInvalidRequest
			}
			item.Eligible = true
			accepted++
			totalMinor += quote.AmountMinor
		case ConsentRET:
			item.Rejection = rejection("RECIPIENT_OPTED_OUT")
		case ConsentBlocked:
			item.Rejection = rejection("CONSENT_REQUIRED")
		default:
			return PreviewResponse{}, ErrUnavailable
		}
		items[index] = item
	}
	if currency == "" {
		return PreviewResponse{}, ErrNoEligibleRecipient
	}
	return PreviewResponse{
		PolicyVersion: service.policyVersion, QuoteExpiresAt: now.Add(service.quoteTTL),
		AcceptedCount: accepted, RejectedCount: len(items) - accepted,
		EstimatedTotal: Money{Amount: strconv.FormatInt(totalMinor, 10), Currency: currency},
		Items:          items,
	}, nil
}

func validPolicyVersion(value string) bool {
	return len(value) >= 1 && len(value) <= 128 && strings.TrimSpace(value) == value &&
		!strings.ContainsAny(value, "\x00\r\n\t")
}

func maskMSISDN(value string) string {
	if len(value) < 2 {
		return "***"
	}
	return "***" + value[len(value)-2:]
}
