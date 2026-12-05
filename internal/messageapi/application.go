// Package messageapi composes the transport-neutral message acceptance and
// preview application services used by REST and SMPP adapters.
package messageapi

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"time"

	messagepostgres "github.com/kosmazlabs/smsforge/internal/messaging/postgres"
	"github.com/kosmazlabs/smsforge/internal/messaging/worker"
	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

var ErrInvalidDependencies = errors.New("message api: invalid application dependencies")

type Dependencies struct {
	Pool                *platformpostgres.Pool
	DeploymentID        string
	SendGate            worker.SendGatePort
	Consent             worker.ConsentPort
	Quotes              worker.QuotePort
	Balance             worker.BalancePort
	Protection          worker.ProtectionPort
	IDs                 worker.IDPort
	Clock               worker.Clock
	Store               worker.Repository
	PolicyVersion       string
	QuoteTTL            time.Duration
	JurisdictionProfile string
}

type Application struct {
	Submitter *worker.Service
	Previewer *worker.PreviewService
}

// NewApplication is the shared production composition boundary. Store may be
// injected by contract tests; otherwise the durable PostgreSQL batch/outbox
// repository is required and built from Pool.
func NewApplication(dependencies Dependencies) (*Application, error) {
	if dependencies.IDs == nil {
		dependencies.IDs = CryptoIDs{Random: rand.Reader}
	}
	if dependencies.Clock == nil {
		dependencies.Clock = SystemClock{}
	}
	store := dependencies.Store
	if store == nil {
		if dependencies.Pool == nil {
			return nil, ErrInvalidDependencies
		}
		var err error
		store, err = messagepostgres.NewBatchRepository(dependencies.Pool, dependencies.DeploymentID)
		if err != nil {
			return nil, errors.Join(ErrInvalidDependencies, err)
		}
	}
	submitter, err := worker.NewService(
		dependencies.SendGate,
		dependencies.Consent, dependencies.Quotes, dependencies.Balance,
		dependencies.Protection, dependencies.IDs, dependencies.Clock, store,
	)
	if err != nil {
		return nil, errors.Join(ErrInvalidDependencies, err)
	}
	previewer, err := worker.NewPreviewService(
		dependencies.Consent, dependencies.Quotes, dependencies.Clock,
		dependencies.PolicyVersion, dependencies.QuoteTTL,
	)
	if err != nil {
		return nil, errors.Join(ErrInvalidDependencies, err)
	}
	submitter.SetJurisdictionProfile(dependencies.JurisdictionProfile)
	previewer.SetJurisdictionProfile(dependencies.JurisdictionProfile)
	return &Application{Submitter: submitter, Previewer: previewer}, nil
}

type SystemClock struct{}

func (SystemClock) Now() time.Time { return time.Now().UTC() }

type CryptoIDs struct{ Random io.Reader }

func (generator CryptoIDs) NewID() (string, error) {
	random := generator.Random
	if random == nil {
		random = rand.Reader
	}
	var raw [16]byte
	if _, err := io.ReadFull(random, raw[:]); err != nil {
		return "", err
	}
	milliseconds := uint64(time.Now().UTC().UnixMilli())
	raw[0], raw[1], raw[2] = byte(milliseconds>>40), byte(milliseconds>>32), byte(milliseconds>>24)
	raw[3], raw[4], raw[5] = byte(milliseconds>>16), byte(milliseconds>>8), byte(milliseconds)
	raw[6] = (raw[6] & 0x0f) | 0x70
	raw[8] = (raw[8] & 0x3f) | 0x80
	encoded := hex.EncodeToString(raw[:])
	return encoded[:8] + "-" + encoded[8:12] + "-" + encoded[12:16] + "-" +
		encoded[16:20] + "-" + encoded[20:], nil
}
