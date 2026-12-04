package smpp

import (
	"context"
	"errors"
	"net"
)

// Prepare binds (and for TLS, validates) the listener before process readiness
// is published. Run adopts this listener; repeated Prepare calls are idempotent.
func (server *Server) Prepare(ctx context.Context) error {
	if server == nil || ctx == nil || ctx.Err() != nil || server.draining.Load() {
		return ErrServerClosed
	}
	server.listenerMu.Lock()
	defer server.listenerMu.Unlock()
	if server.listener != nil {
		return nil
	}
	listener, err := server.listen()
	if err != nil {
		return err
	}
	server.listener = listener
	server.ready.Store(true)
	return nil
}

func (server *Server) preparedListener() net.Listener {
	if server == nil {
		return nil
	}
	server.listenerMu.RLock()
	defer server.listenerMu.RUnlock()
	return server.listener
}

// Close removes readiness, stops accepts and forces active connections out of
// blocking I/O. Database leases are released by each session cleanup path.
func (server *Server) Close(context.Context) error {
	if server == nil {
		return nil
	}
	server.draining.Store(true)
	server.ready.Store(false)
	server.listenerMu.RLock()
	listener := server.listener
	server.listenerMu.RUnlock()
	var err error
	if listener != nil {
		err = listener.Close()
		if errors.Is(err, net.ErrClosed) {
			err = nil
		}
	}
	server.closeConnections()
	return err
}
