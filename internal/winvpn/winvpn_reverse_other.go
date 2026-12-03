//go:build !windows

package winvpn

import "fmt"

// ReverseSession is the Windows-only server-side reverse-access TUN session.
type ReverseSession struct{}

// StartReverse is only implemented on Windows; the reverse tunnel rides
// wintun and the Windows route table from the elevated helper process.
func StartReverse(hubAddr string, routes []string, trace func(string)) (*ReverseSession, error) {
	return nil, fmt.Errorf("reverse access is only supported on Windows")
}

func (s *ReverseSession) UpdateRoutes([]string) error { return fmt.Errorf("unsupported platform") }
func (s *ReverseSession) Stop() error                 { return nil }
