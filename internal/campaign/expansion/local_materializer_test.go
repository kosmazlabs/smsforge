package expansion

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	domain "github.com/kosmazlabs/smsforge/internal/campaign"
	"github.com/kosmazlabs/smsforge/internal/messaging"
	"github.com/kosmazlabs/smsforge/internal/messaging/worker"
)

type classCapturingQuotes struct{ class messaging.ServerMessageClass }

func (quotes *classCapturingQuotes) Quote(
	_ context.Context, _ worker.Identity, _ string, _ map[string]string, class messaging.ServerMessageClass,
) (messaging.Quote, error) {
	quotes.class = class
	return messaging.Quote{PriceVersion: "price-v1", RenderedBodyHash: strings.Repeat("a", 64),
		SnapshotHash: strings.Repeat("b", 64)}, nil
}

func TestUntrustedCampaignJobClassCannotGrantTransactionalOrOTP(t *testing.T) {
	for _, requested := range []string{"transactional", "otp"} {
		t.Run(requested, func(t *testing.T) {
			quotes := &classCapturingQuotes{}
			materializer, err := NewLocalMaterializer(strings.Repeat("local-secret-", 4), quotes)
			if err != nil {
				t.Fatal(err)
			}
			tenantID := "40000000-0000-4000-8000-00000000000a"
			msisdn := "+905551112233"
			msisdnCiphertext, _ := materializer.encrypt(tenantID, "msisdn", []byte(msisdn))
			attributesCiphertext, _ := materializer.encrypt(tenantID, "attributes", []byte(`{}`))
			bodyCiphertext, _ := materializer.encrypt(tenantID, "template_body", []byte("notice"))
			token := materializer.token(tenantID, "msisdn", msisdn)
			rule := domain.Rule{Op: domain.OpEqual, Field: "contact_id", Value: "40000000-0000-4000-8000-000000000099"}
			ruleJSON, _ := json.Marshal(rule)
			job := Job{ID: "90000000-0000-4000-8000-000000000001", DeploymentID: testDeployment,
				TenantID: tenantID, CampaignID: "91000000-0000-4000-8000-000000000001",
				MessageClass: requested, RuleAST: ruleJSON,
				Variants: []Variant{{ID: "95000000-0000-4000-8000-000000000001", Weight: 1, BodyCiphertext: bodyCiphertext}}}
			contact := Contact{ID: rule.Value, MSISDNCiphertext: msisdnCiphertext,
				MSISDNToken: hex.EncodeToString(token[:]), AttributesCiphertext: attributesCiphertext,
				SourceHash: hashParts("source"), CreatedAt: time.Date(2026, 8, 24, 12, 0, 0, 0, time.UTC)}
			result, err := materializer.Materialize(context.Background(), job, contact, rule)
			if err != nil || result.Disposition != DispositionEligible {
				t.Fatalf("result=%#v err=%v", result, err)
			}
			if quotes.class != messaging.ServerClassCommercial {
				t.Fatalf("untrusted requested class %q granted %q", requested, quotes.class)
			}
		})
	}
}
