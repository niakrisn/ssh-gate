// Package monitoring presents read-only snapshots of the running service.
package monitoring

import (
	"cmp"
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"ssh-gate/internal/accounting"
	"ssh-gate/internal/config"
	"ssh-gate/internal/dns"
	"ssh-gate/internal/lifecycle"
	"ssh-gate/internal/session"
	"ssh-gate/internal/upstream"
)

// View is supplied by the daemon. A nil slice means the source is unavailable.
// Ready includes the control plane, service listeners and critical groups.
type View struct {
	Ready       bool
	StartedAt   time.Time
	Groups      []lifecycle.State
	Upstreams   []upstream.Status
	DNS         []dns.Status
	Connections accounting.Snapshot
	Sessions    []session.ID
}

func (v View) Uptime() int64 {
	if v.StartedAt.IsZero() {
		return 0
	}
	return max(0, int64(time.Since(v.StartedAt)/time.Second))
}

func (v View) SSHConnected() bool {
	for _, s := range v.Upstreams {
		if s.Server != "" && s.Healthy {
			return true
		}
	}
	return false
}

type serverStatus struct {
	Group             string `json:"group"`
	ID                string `json:"id"`
	Address           string `json:"address"`
	Healthy           bool   `json:"healthy"`
	Active            int    `json:"active"`
	PendingClient     int    `json:"pending_client"`
	PendingService    int    `json:"pending_service"`
	ServiceOpens      uint64 `json:"service_opens"`
	Loads             []int  `json:"loads"`
	MaxClient         int    `json:"max_client"`
	MaxPendingClient  int    `json:"max_pending_client"`
	MaxPendingService int    `json:"max_pending_service"`
}

func (v View) servers(p config.Plan) []serverStatus {
	if v.Upstreams == nil {
		return nil
	}
	out := make([]serverStatus, 0, len(v.Upstreams))
	for _, s := range v.Upstreams {
		if s.Server == "" {
			continue
		}
		item := serverStatus{
			Group: s.Group, ID: s.Server, Healthy: s.Healthy, Active: s.Active,
			PendingClient: s.PendingClient, PendingService: s.PendingService, ServiceOpens: s.ServiceOpens, Loads: s.Loads,
		}
		for _, cfg := range p.Upstreams[s.Group].Servers {
			if cfg.ID == s.Server {
				item.Address = cfg.Address
				item.MaxClient = cfg.MaxClientTunnels
				item.MaxPendingClient = cfg.MaxPendingOpens
				item.MaxPendingService = cfg.MaxPendingServiceOpens
				break
			}
		}
		out = append(out, item)
	}
	return out
}

type groupStatus struct {
	Name   string `json:"name"`
	Phase  string `json:"phase"`
	Ready  bool   `json:"ready"`
	Epoch  uint64 `json:"epoch"`
	Reason string `json:"reason,omitempty"`
}

type resolverStatus struct {
	Group     string  `json:"group"`
	Server    string  `json:"server,omitempty"`
	Resolver  string  `json:"resolver"`
	Available bool    `json:"available"`
	RTT       float64 `json:"rtt_ms"`
}

// Status is the local diagnostic view shared with the control socket.
// Never include credentials or individual flow records in this response.
func (v View) Status(p config.Plan) map[string]any {
	status := map[string]any{
		"ready": v.Ready, "uptime_s": v.Uptime(), "groups": nil,
		"ssh": map[string]any{"connected": v.SSHConnected(), "servers": v.servers(p)},
		"dns": nil, "sessions": nil, "active": nil, "active_total": nil, "history_total": nil,
	}
	if v.Groups != nil {
		groups := make([]groupStatus, len(v.Groups))
		for i, g := range v.Groups {
			groups[i] = groupStatus{Name: g.Name, Phase: g.Phase, Ready: g.Ready, Epoch: g.Epoch, Reason: g.Reason}
		}
		status["groups"] = groups
	}
	if v.DNS != nil {
		resolvers := make([]resolverStatus, len(v.DNS))
		for i, d := range v.DNS {
			resolvers[i] = resolverStatus{Group: d.Scope.Group, Server: d.Scope.Server, Resolver: d.Resolver, Available: d.Available, RTT: float64(d.RTT) / float64(time.Millisecond)}
		}
		status["dns"] = resolvers
	}
	if v.Sessions != nil {
		status["sessions"] = len(v.Sessions)
	}
	if v.Connections.Active != nil {
		status["active"] = v.Connections.ActiveByProto()
		status["active_total"] = len(v.Connections.Active)
	}
	if v.Connections.History != nil {
		status["history_total"] = len(v.Connections.History)
	}
	return status
}

// Connections serves the same filtered page for both authorized panels.
func Connections(w http.ResponseWriter, r *http.Request, s accounting.Snapshot) {
	q := r.URL.Query()
	tab := cmp.Or(q.Get("tab"), "active")
	page, err := strconv.Atoi(cmp.Or(q.Get("page"), "1"))
	if err != nil {
		http.Error(w, "invalid page", http.StatusBadRequest)
		return
	}
	size, err := strconv.Atoi(cmp.Or(q.Get("page_size"), "50"))
	if err != nil {
		http.Error(w, "invalid page_size", http.StatusBadRequest)
		return
	}
	items, total, err := s.List(tab, q.Get("q"), q.Get("proto"), page, size)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if tab == "active" && s.Active == nil || tab == "history" && s.History == nil {
		http.Error(w, "connections unavailable", http.StatusServiceUnavailable)
		return
	}
	WriteJSON(w, map[string]any{"items": items, "total": total, "page": page, "page_size": size})
}

func WriteJSON(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(value)
}
