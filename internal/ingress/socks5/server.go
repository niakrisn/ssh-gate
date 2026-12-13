// Package socks5 accepts anonymous SOCKS5 CONNECT requests.
package socks5

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"syscall"
	"time"

	socks "github.com/things-go/go-socks5"
	"github.com/things-go/go-socks5/statute"

	"ssh-gate/internal/config"
	"ssh-gate/internal/gateway"
	"ssh-gate/internal/ingress/relay"
	"ssh-gate/internal/lifecycle"
	"ssh-gate/internal/upstream"
)

const handshakeTimeout = 30 * time.Second

func Start(ctx context.Context, cfg config.Ingress, opener gateway.Opener) (lifecycle.Instance, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if opener == nil {
		return nil, errors.New("missing SOCKS5 opener")
	}
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", cfg.Listen)
	if err != nil {
		return nil, err
	}
	return relay.Serve(ctx, ln, func(ctx context.Context, client upstream.Conn) {
		serve(ctx, client, cfg.Name, opener)
	}), nil
}

func serve(ctx context.Context, client upstream.Conn, ingress string, opener gateway.Opener) {
	target, ok := handshake(client)
	if !ok || ctx.Err() != nil {
		return
	}
	req := gateway.Request{
		Ingress: ingress, Protocol: "socks5",
		Source: client.RemoteAddr().(*net.TCPAddr).AddrPort(), Target: target,
	}
	result, err := opener.Open(ctx, req)
	if err != nil || result.Conn == nil || ctx.Err() != nil {
		if result.Conn != nil {
			result.Conn.Close()
		}
		if ctx.Err() == nil {
			socks.SendReply(client, failureCode(err), nil)
		}
		return
	}
	bind, ok := result.Conn.LocalAddr().(*net.TCPAddr)
	if !ok || bind == nil || bind.IP.To16() == nil {
		bind = &net.TCPAddr{IP: net.IPv4zero}
	}
	if err := socks.SendReply(client, statute.RepSuccess, bind); err != nil {
		result.Conn.Close()
		return
	}
	relay.Copy(ctx, client, result.Conn)
}

// Use only the wire parser. The gateway owns DNS and all outbound dials.
func handshake(c net.Conn) (gateway.Target, bool) {
	var target gateway.Target
	if c.SetDeadline(time.Now().Add(handshakeTimeout)) != nil {
		return target, false
	}
	greeting, err := statute.ParseMethodRequest(c)
	if err != nil || greeting.Ver != statute.VersionSocks5 {
		return target, false
	}
	if bytes.IndexByte(greeting.Methods, statute.MethodNoAuth) < 0 {
		c.Write([]byte{statute.VersionSocks5, statute.MethodNoAcceptable})
		return target, false
	}
	if _, err := c.Write([]byte{statute.VersionSocks5, statute.MethodNoAuth}); err != nil {
		return target, false
	}
	req, err := statute.ParseRequest(c)
	if err != nil {
		if errors.Is(err, statute.ErrUnrecognizedAddrType) {
			socks.SendReply(c, statute.RepAddrTypeNotSupported, nil)
		}
		return target, false
	}
	if req.Command != statute.CommandConnect {
		socks.SendReply(c, statute.RepCommandNotSupported, nil)
		return target, false
	}
	target.Name = req.DstAddr.FQDN
	target.Port = uint16(req.DstAddr.Port)
	if ip, ok := netip.AddrFromSlice(req.DstAddr.IP); ok {
		target.IP = ip.Unmap()
	}
	if req.Reserved != 0 || target.Port == 0 || (target.Name == "" && !target.IP.IsValid()) {
		socks.SendReply(c, statute.RepServerFailure, nil)
		return target, false
	}
	// Opening has its own budget. A tunnel has no handshake deadline.
	return target, c.SetDeadline(time.Time{}) == nil
}

func failureCode(err error) byte {
	var failure *gateway.Failure
	if errors.As(err, &failure) {
		switch failure.Kind {
		case "denied":
			return statute.RepRuleFailure
		case "unavailable":
			return statute.RepNetworkUnreachable
		case "dns", "timeout":
			return statute.RepHostUnreachable
		}
	}
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return statute.RepConnectionRefused
	case errors.Is(err, syscall.ENETUNREACH):
		return statute.RepNetworkUnreachable
	case errors.Is(err, syscall.EHOSTUNREACH):
		return statute.RepHostUnreachable
	default:
		return statute.RepServerFailure
	}
}
