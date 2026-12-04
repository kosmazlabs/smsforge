package httpapi

import (
	"errors"
	"net"
	"net/http"
	"net/netip"
)

type DirectRemoteIPResolver struct{}

func (DirectRemoteIPResolver) ResolveRemoteIP(request *http.Request) (netip.Addr, error) {
	if request == nil {
		return netip.Addr{}, ErrMalformedRequest
	}
	remote := request.RemoteAddr
	if host, _, err := net.SplitHostPort(remote); err == nil {
		remote = host
	}
	address, err := netip.ParseAddr(remote)
	if err != nil || !address.IsValid() {
		return netip.Addr{}, errors.Join(ErrMalformedRequest, err)
	}
	return address.Unmap(), nil
}

var _ RemoteIPResolver = DirectRemoteIPResolver{}
