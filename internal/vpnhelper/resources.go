package vpnhelper

import "errors"

type networkSession interface {
	Stop() error
	DNSServers() []string
	UpdateDNS([]string) error
	UpdateProxy(string) error
}

type bypassSession interface {
	Close() error
	Refresh() (string, uint64, error)
}

// reverseSession is the server-side reverse-access TUN (winvpn.ReverseSession).
type reverseSession interface {
	UpdateRoutes([]string) error
	Stop() error
}

type helperResources struct {
	active  networkSession
	bypass  bypassSession
	reverse reverseSession
}

// Attempt all cleanups even if one fails. Failed resources remain retryable.
func (r *helperResources) cleanup() error {
	var networkErr, bypassErr, reverseErr error
	if r.active != nil {
		networkErr = r.active.Stop()
		if networkErr == nil {
			r.active = nil
		}
	}
	if r.bypass != nil {
		bypassErr = r.bypass.Close()
		if bypassErr == nil {
			r.bypass = nil
		}
	}
	if r.reverse != nil {
		reverseErr = r.reverse.Stop()
		if reverseErr == nil {
			r.reverse = nil
		}
	}
	return errors.Join(networkErr, bypassErr, reverseErr)
}
