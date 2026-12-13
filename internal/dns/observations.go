package dns

import (
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"ssh-gate/internal/session"
)

const (
	dnsObsMaxRelations  = 4096
	dnsObsMaxPerClient  = 256
	dnsObsMaxSuppressed = 1024
	dnsObsMaxCNAMEHops  = 16
)

// Observations holds only name hints for delivered answers. The owner checks
// lease validity and calls Forget before returning a client address to its pool.
type Observations struct {
	mu            sync.Mutex
	ttlCap        time.Duration
	byLease       map[session.Lease]map[netip.Addr]map[string]time.Time
	suppressed    map[session.Lease]time.Time
	suppressUntil time.Time
}

func NewObservations(ttlCap time.Duration) *Observations {
	return &Observations{
		ttlCap:     ttlCap,
		byLease:    make(map[session.Lease]map[netip.Addr]map[string]time.Time),
		suppressed: make(map[session.Lease]time.Time),
	}
}

func (o *Observations) Observe(l session.Lease, query, response []byte, now time.Time) {
	if o == nil || o.ttlCap <= 0 || !l.IP.IsValid() || len(query) > 65535 || len(response) > 65535 {
		return
	}
	var request dnsmessage.Message
	if request.Unpack(query) != nil || request.Response || request.OpCode != 0 || request.Truncated || len(request.Questions) != 1 {
		return
	}
	q := request.Questions[0]
	if q.Class != dnsmessage.ClassINET || q.Type != dnsmessage.TypeA && q.Type != dnsmessage.TypeAAAA {
		return
	}
	reply, err := checkedResponse(response, q, request.ID)
	if err != nil || reply.RCode != dnsmessage.RCodeSuccess {
		return
	}
	ttl, addrs, ok := dnsObsChain(q, reply.Answers)
	if !ok {
		return
	}
	name := strings.TrimSuffix(strings.ToLower(q.Name.String()), ".")
	expiry := now.Add(min(time.Duration(ttl)*time.Second, o.ttlCap))

	o.mu.Lock()
	defer o.mu.Unlock()
	own, total := o.prune(l, now)
	// Skipped answers can still contradict a later hint. Keep the window
	// open until the last of those answers expires, using its capped TTL.
	if until, ok := o.suppressed[l]; ok {
		if expiry.After(until) {
			o.suppressed[l] = expiry
		}
		return
	}
	if o.suppressUntil.After(now) {
		// Once there is room for a marker, a busy lease can only keep
		// its own hints suppressed beyond the global deadline.
		if expiry.After(o.suppressUntil) {
			if len(o.suppressed) < dnsObsMaxSuppressed {
				o.suppressed[l] = expiry
			} else {
				o.suppressUntil = expiry
			}
		}
		return
	}
	destinations := o.byLease[l]
	if ttl == 0 {
		// A one-use answer cannot supply a hint, but it can contradict a
		// previously unique name. In that case the old name is unsafe too.
		for _, addr := range addrs {
			for other := range destinations[addr] {
				if other != name {
					o.suppress(l, now)
					return
				}
			}
		}
		return
	}
	if destinations == nil {
		destinations = make(map[netip.Addr]map[string]time.Time)
		o.byLease[l] = destinations
	}
	for _, addr := range addrs {
		names := destinations[addr]
		if names == nil {
			names = make(map[string]time.Time)
			destinations[addr] = names
		}
		prev, seen := names[name]
		if !seen {
			own++
			total++
			if own > dnsObsMaxPerClient || total > dnsObsMaxRelations {
				o.suppress(l, now)
				return
			}
		}
		if !seen || expiry.After(prev) {
			names[name] = expiry
		}
	}
}

// A partial set could make an ambiguous address look unique. Refuse hints
// for the affected lease until every displaced record would have expired.
// If even the markers exceed their budget, apply one global window instead.
func (o *Observations) suppress(l session.Lease, now time.Time) {
	until := now.Add(o.ttlCap)
	if len(o.suppressed) >= dnsObsMaxSuppressed {
		clear(o.byLease)
		clear(o.suppressed)
		o.suppressUntil = until
		return
	}
	delete(o.byLease, l)
	o.suppressed[l] = until
}

func (o *Observations) Lookup(l session.Lease, dst netip.Addr, now time.Time) string {
	if o == nil || !l.IP.IsValid() || !dst.IsValid() {
		return ""
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.prune(l, now)
	names := o.byLease[l][dst.Unmap().WithZone("")]
	if len(names) == 1 {
		for name := range names {
			return name
		}
	}
	return ""
}

func (o *Observations) Forget(l session.Lease) {
	if o == nil {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	delete(o.byLease, l)
	delete(o.suppressed, l)
}

// Count live (lease, address, name) triples while pruning expired records.
func (o *Observations) prune(l session.Lease, now time.Time) (own, total int) {
	for client, destinations := range o.byLease {
		for addr, names := range destinations {
			for name, until := range names {
				if !until.After(now) {
					delete(names, name)
				}
			}
			if len(names) == 0 {
				delete(destinations, addr)
			}
			total += len(names)
			if client == l {
				own += len(names)
			}
		}
		if len(destinations) == 0 {
			delete(o.byLease, client)
		}
	}
	for client, until := range o.suppressed {
		if !until.After(now) || !until.After(o.suppressUntil) {
			delete(o.suppressed, client)
		}
	}
	return own, total
}

// Only the path from the question contributes records and TTLs. Ignore
// unrelated aliases, even if they conflict. Reject ambiguity on the path.
func dnsObsChain(q dnsmessage.Question, answers []dnsmessage.Resource) (uint32, []netip.Addr, bool) {
	type alias struct {
		target      string
		ttl         uint32
		conflicting bool
	}
	type data struct {
		addrs []netip.Addr
		ttl   uint32
	}
	aliases := make(map[string]alias, len(answers))
	byName := make(map[string]*data, len(answers))
	for _, rr := range answers {
		if rr.Header.Class != dnsmessage.ClassINET || rr.Body == nil {
			continue
		}
		name := strings.ToLower(rr.Header.Name.String())
		switch rr.Header.Type {
		case dnsmessage.TypeCNAME:
			body, ok := rr.Body.(*dnsmessage.CNAMEResource)
			if !ok {
				return 0, nil, false
			}
			target := strings.ToLower(body.CNAME.String())
			if prev, known := aliases[name]; known {
				// The same link twice only shortens the TTL. A second, different
				// target makes that one name unknowable, which matters only if the
				// walk below actually goes through it.
				aliases[name] = alias{
					target:      prev.target,
					ttl:         min(prev.ttl, rr.Header.TTL),
					conflicting: prev.conflicting || prev.target != target,
				}
				continue
			}
			aliases[name] = alias{target: target, ttl: rr.Header.TTL}
		case q.Type:
			addr, ok := dnsObsAddr(rr.Body)
			if !ok {
				continue
			}
			d := byName[name]
			if d == nil {
				d = &data{ttl: rr.Header.TTL}
				byName[name] = d
			}
			d.addrs = append(d.addrs, addr)
			d.ttl = min(d.ttl, rr.Header.TTL)
		}
	}

	ttl := ^uint32(0)
	name := strings.ToLower(q.Name.String())
	seen := make(map[string]bool, 4)
	for hops := 0; ; hops++ {
		a, isAlias := aliases[name]
		if !isAlias {
			break
		}
		if a.conflicting {
			return 0, nil, false // a conflicting alias on the walked path
		}
		at := byName[name]
		if hops == dnsObsMaxCNAMEHops || seen[name] || (at != nil && len(at.addrs) > 0) {
			return 0, nil, false // too deep, looping, or alias and data at one name
		}
		seen[name] = true
		ttl = min(ttl, a.ttl)
		name = a.target
	}
	d := byName[name]
	if d == nil {
		return 0, nil, false
	}
	return min(ttl, d.ttl), d.addrs, true
}

func dnsObsAddr(body dnsmessage.ResourceBody) (netip.Addr, bool) {
	switch b := body.(type) {
	case *dnsmessage.AResource:
		return netip.AddrFrom4(b.A), true
	case *dnsmessage.AAAAResource:
		return netip.AddrFrom16(b.AAAA).Unmap(), true
	}
	return netip.Addr{}, false
}
