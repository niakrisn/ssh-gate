// Package gateway opens one logical TCP flow for a proxy or transparent ingress.
package gateway

import (
	"context"
	"errors"
	"net"
	"net/netip"

	"ssh-gate/internal/config"
	"ssh-gate/internal/matcher"
	"ssh-gate/internal/session"
	"ssh-gate/internal/upstream"
)

type Request struct {
	Ingress, Protocol string
	Source            netip.AddrPort
	Principal         *session.Principal
	Session           session.ID
	Target            Target
}

type Target struct {
	Name         string
	IP           netip.Addr
	Port         uint16
	Fixed        bool
	Hint, Origin string
}

type Result struct {
	Conn   upstream.Conn
	Actual netip.AddrPort
	Path   upstream.Scope
	Reason string
	ID     uint64
}

type Opener interface {
	Open(context.Context, Request) (Result, error)
}

type Picker interface {
	Pick(string, upstream.Key, []string) (upstream.Path, error)
}

type Resolver interface {
	Lookup(context.Context, upstream.Path, string, bool) ([]netip.Addr, error)
}

type Engine struct {
	access   config.Access
	routing  config.Routing
	picker   Picker
	resolver Resolver
	sink     Sink
}

func New(a config.Access, r config.Routing, p Picker, d Resolver, s Sink) *Engine {
	return &Engine{access: a, routing: r, picker: p, resolver: d, sink: s}
}

type Failure struct {
	Kind string
	Err  error
}

func (f *Failure) Error() string {
	if f.Err == nil {
		return f.Kind
	}
	return f.Kind + ": " + f.Err.Error()
}
func (f *Failure) Unwrap() error { return f.Err }

func failure(kind string, err error) *Failure {
	var network net.Error
	switch {
	case errors.Is(err, errDenied):
		kind = "denied"
	case errors.Is(err, upstream.ErrQuota):
		kind = "quota"
	case errors.Is(err, context.Canceled):
		kind = "canceled"
	case errors.Is(err, context.DeadlineExceeded) || errors.As(err, &network) && network.Timeout():
		kind = "timeout"
	case errors.Is(err, upstream.ErrUnavailable):
		kind = "unavailable"
	}
	return &Failure{Kind: kind, Err: err}
}

func (r Request) facts() (matcher.Facts, error) {
	t := r.Target
	f := matcher.Facts{Ingress: r.Ingress, Protocol: r.Protocol, Principal: r.Principal,
		Source: r.Source.Addr().Unmap().WithZone(""), Port: t.Port}
	if t.Port == 0 || t.Fixed && !t.IP.IsValid() || (r.Protocol == "transparent" && !t.Fixed) {
		return f, errors.New("invalid TCP destination")
	}
	switch {
	case t.Fixed:
		f.IP, f.Hint = t.IP, t.Hint
	case t.IP.IsValid() && t.Name == "":
		f.IP = t.IP
	case !t.IP.IsValid() && t.Name != "":
		if ip, err := netip.ParseAddr(t.Name); err == nil {
			f.IP = ip
		} else {
			if matcher.CanonicalName(t.Name) == "" {
				return f, errors.New("invalid DNS name")
			}
			f.Name = t.Name
		}
	default:
		return f, errors.New("expected a name or an IP address")
	}
	f.IP = f.IP.Unmap().WithZone("")
	return f, nil
}
