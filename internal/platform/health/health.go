// Package health provides Kubernetes-compatible liveness and readiness probes.
package health

import (
	"context"
	"encoding/json"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/kosmazlabs/smsforge/internal/platform/buildinfo"
)

// Probe owns process-local readiness state. Liveness remains true while the
// process can serve HTTP; readiness is explicitly controlled by startup and
// graceful shutdown code.
type Probe struct {
	info         buildinfo.Info
	ready        atomic.Bool
	checkMu      sync.RWMutex
	check        func(context.Context) error
	checkTimeout time.Duration
}

type response struct {
	Status string `json:"status"`
	buildinfo.Info
}

// New constructs a non-ready probe.
func New(info buildinfo.Info) *Probe {
	return &Probe{info: info}
}

// SetReady changes only readiness; it never affects liveness.
func (p *Probe) SetReady(ready bool) {
	p.ready.Store(ready)
}

// SetReadinessCheck installs a bounded live dependency check. Error details
// never reach the HTTP response. The process-local readiness bit remains the
// startup/shutdown fence and is evaluated before this callback.
func (p *Probe) SetReadinessCheck(check func(context.Context) error, timeout time.Duration) bool {
	if p == nil || check == nil || timeout <= 0 || timeout > 30*time.Second {
		return false
	}
	p.checkMu.Lock()
	p.check = check
	p.checkTimeout = timeout
	p.checkMu.Unlock()
	return true
}

// Register adds the two canonical health endpoints to mux.
func (p *Probe) Register(mux *http.ServeMux) {
	mux.HandleFunc("/health/live", p.live)
	mux.HandleFunc("/health/ready", p.readiness)
}

func (p *Probe) live(writer http.ResponseWriter, request *http.Request) {
	if request.Method != http.MethodGet {
		methodNotAllowed(writer)
		return
	}
	writeJSON(writer, http.StatusOK, response{Status: "ok", Info: p.info})
}

func (p *Probe) readiness(writer http.ResponseWriter, request *http.Request) {
	if request.Method != http.MethodGet {
		methodNotAllowed(writer)
		return
	}
	if !p.ready.Load() {
		writeJSON(writer, http.StatusServiceUnavailable, response{Status: "not_ready", Info: p.info})
		return
	}
	p.checkMu.RLock()
	check := p.check
	timeout := p.checkTimeout
	p.checkMu.RUnlock()
	if check != nil {
		ctx, cancel := context.WithTimeout(request.Context(), timeout)
		err := check(ctx)
		cancel()
		if err != nil {
			writeJSON(writer, http.StatusServiceUnavailable, response{Status: "not_ready", Info: p.info})
			return
		}
	}
	writeJSON(writer, http.StatusOK, response{Status: "ok", Info: p.info})
}

func methodNotAllowed(writer http.ResponseWriter) {
	writer.Header().Set("Allow", http.MethodGet)
	writeJSON(writer, http.StatusMethodNotAllowed, map[string]string{"status": "method_not_allowed"})
}

func writeJSON(writer http.ResponseWriter, status int, body any) {
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("Content-Type", "application/json; charset=utf-8")
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(body)
}
