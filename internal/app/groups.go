package app

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"slices"

	"ssh-gate/internal/config"
	"ssh-gate/internal/dns"
	"ssh-gate/internal/gateway"
	proxy "ssh-gate/internal/ingress/http"
	"ssh-gate/internal/ingress/ikev2"
	"ssh-gate/internal/ingress/socks5"
	"ssh-gate/internal/ingress/transparent"
	"ssh-gate/internal/lifecycle"
	"ssh-gate/internal/network"
	"ssh-gate/internal/network/linux"
	"ssh-gate/internal/vpn"
	"ssh-gate/internal/web"
)

type ingresses struct {
	rt      *Runtime
	control controlService
	shared  sources
	opener  gateway.Opener
	log     *slog.Logger
}

func (g ingresses) groups() []lifecycle.Group {
	plan := g.rt.plan
	groups := make([]lifecycle.Group, 0, len(plan.Ingresses))
	for _, name := range slices.Sorted(maps.Keys(plan.Ingresses)) {
		in := plan.Ingresses[name]
		groups = append(groups, lifecycle.Group{Name: name, Critical: in.Critical,
			Start: func(ctx context.Context, epoch uint64) (lifecycle.Instance, error) {
				instance, err := g.start(ctx, epoch, in)
				if err != nil && ctx.Err() == nil {
					g.log.Warn("ingress start failed", "group", name, "epoch", epoch, "reason", err)
				}
				return instance, err
			}})
	}
	return groups
}

func (g ingresses) start(ctx context.Context, epoch uint64, in config.Ingress) (lifecycle.Instance, error) {
	switch in.Type {
	case "http":
		return proxy.Start(ctx, in, g.opener)
	case "socks5":
		return socks5.Start(ctx, in, g.opener)
	case "transparent":
		return transparent.Start(ctx, in, g.opener, nil)
	case "dns":
		return dns.StartRelay(ctx, in, g.shared.dns, g.shared.pool, nil)
	case "ikev2":
		return g.startVPN(ctx, epoch, in)
	default:
		return nil, fmt.Errorf("unknown ingress type %q", in.Type)
	}
}

func (g ingresses) startVPN(ctx context.Context, epoch uint64, in config.Ingress) (lifecycle.Instance, error) {
	provider, err := g.control.Provider(in.Authentication)
	if err != nil {
		return nil, err
	}
	dir := g.rt.plan.PKIDir
	// Check only this group's materials before changing the network. Even
	// an explicitly configured PKI directory is not a shared dependency.
	if err := config.CheckMaterials(config.Plan{PKIDir: dir, PKIDirExplicit: true, Ingresses: map[string]config.Ingress{in.Name: in}}); err != nil {
		return nil, err
	}
	return g.rt.handle.Start(ctx, epoch, in, vpn.Dependencies{
		Network: linux.NewProviders(), Registry: g.rt.registry,
		Transparent: func(ctx context.Context, cfg config.Ingress, guard *vpn.Guard) (lifecycle.Instance, error) {
			return transparent.Start(ctx, cfg, g.opener, guard)
		},
		Relay: func(ctx context.Context, cfg config.Ingress, guard *vpn.Guard) (lifecycle.Instance, error) {
			return dns.StartRelay(ctx, cfg, g.shared.dns, g.shared.pool, guard)
		},
		Stats: func(ctx context.Context, cfg config.Ingress, guard *vpn.Guard) (lifecycle.Instance, error) {
			return web.StartStats(ctx, cfg, guard, provider, g.rt.registry, dir, g.rt.View)
		},
		IKE: func(ctx context.Context, cfg config.Ingress, dev network.Device, guard *vpn.Guard) (lifecycle.Instance, error) {
			return ikev2.Start(ctx, cfg, dev, guard, provider, dir, g.log)
		},
	})
}
