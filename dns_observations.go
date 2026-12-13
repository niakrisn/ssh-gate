package main

import (
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// DNSObservations remembers, for one internal client address, which DNS name
// an address was just delivered to that client as an answer for. It is a hint
// source for the classifier and nothing else: it never answers a query, never
// caches a full response, never synthesizes an address and grants no access.
//
// The key is (client, destination) exactly as the entry that owns the traffic
// sees them, so the same public address reached by two clients stays two
// separate records. Whoever owns the client address must call ForgetClient
// when that address changes owner, otherwise the previous owner's names are
// still live and Lookup reports the pair as ambiguous - which is the honest
// answer, but a useless one.
//
// All state is under one mutex with no background goroutine: expired records
// are dropped during reads and writes. A nil *DNSObservations is a valid
// "hints disabled" value so a caller can be built without one.
type DNSObservations struct {
	mu     sync.Mutex
	ttlCap time.Duration // dns.cache.positive: the longest any hint may live

	// byClient[client][address][name] = expiry. relations counts the kept
	// (client, address, name) triples and is what the limits below bound.
	byClient  map[netip.Addr]map[netip.Addr]map[string]time.Time
	relations int

	// Suppression is what an overflow, or a TTL=0 answer that contradicts a live
	// name, leaves behind: hints for that client (or for everything) stay refused
	// for one ttlCap window. Refusing is required because the one name that was
	// there before - or that happened to survive - would look like a clean single
	// answer. The window is never shorter than ttlCap, so it outlives every
	// record it hides and no contradicted name can come back as a coincidence.
	// suppressed is bounded by dnsObsMaxSuppressed; when even that marker
	// budget is exhausted, the single global marker replaces the whole set.
	suppressed    map[netip.Addr]time.Time
	suppressUntil time.Time

	// A managed observer accepts only work attributed to an active assignment.
	// Keep the last ID after release so a repeated assign cannot reopen it.
	pool           netip.Prefix
	leases         map[netip.Addr]dnsObservationLease
	leaseStatePath string
}

type dnsObservationLease struct {
	ID     uint64 `json:"id"`
	Active bool   `json:"active"`
}

const (
	dnsObsMaxRelations  = 4096 // every (client, address, name) triple kept
	dnsObsMaxPerClient  = 256  // triples kept for one client address
	dnsObsMaxSuppressed = 1024 // per-client suppression markers before going global
	dnsObsMaxCNAMEHops  = 16   // CNAME transitions followed inside one answer
)

// Reasons for the access log when Lookup returns no name. An empty reason
// accompanies a name.
const (
	reasonDNSObsMissing   = "missing"
	reasonDNSObsAmbiguous = "ambiguous"
	reasonDNSObsCapacity  = "capacity"
)

func newDNSObservations(ttlCap time.Duration) *DNSObservations {
	return &DNSObservations{
		ttlCap:     ttlCap,
		byClient:   make(map[netip.Addr]map[netip.Addr]map[string]time.Time),
		suppressed: make(map[netip.Addr]time.Time),
	}
}

func newManagedDNSObservations(ttlCap time.Duration, pool netip.Prefix) *DNSObservations {
	o := newDNSObservations(ttlCap)
	o.pool = pool.Masked()
	o.leases = make(map[netip.Addr]dnsObservationLease)
	return o
}

func (o *DNSObservations) resetAssignments(prefix netip.Prefix) bool {
	if !prefix.IsValid() || prefix != o.pool {
		return false
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if !o.persistLeasesLocked(nil) {
		return false
	}
	clear(o.leases)
	clear(o.byClient)
	clear(o.suppressed)
	o.relations = 0
	o.suppressUntil = time.Time{}
	return true
}

func (o *DNSObservations) assign(client netip.Addr, id uint64) bool {
	client = normalizeObsAddr(client)
	if id == 0 || !o.pool.Contains(client) {
		return false
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	previous := o.leases[client]
	if previous.Active {
		return previous.ID == id
	}
	if id <= previous.ID {
		return false
	}
	return o.setLeaseLocked(client, dnsObservationLease{ID: id, Active: true})
}

// releaseAssignment confirms that id no longer holds client. Only the live
// owner is released, and an id at or below a saved watermark never reopens an
// old lease or undoes what that watermark recorded.
//
// An id above the watermark on an address nobody holds is a release the caller
// still owes: the assign that would have recorded it failed to save and rolled
// the map back, so refusing this release could never be resolved and the
// address would stay reserved until Close. Such an id is saved as the released
// watermark before it is acknowledged, so a late event carrying it stays
// refused. A save that fails keeps the release unconfirmed.
func (o *DNSObservations) releaseAssignment(client netip.Addr, id uint64) bool {
	client = normalizeObsAddr(client)
	if id == 0 || !o.pool.Contains(client) {
		return false
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	lease := o.leases[client]
	switch {
	case lease.Active && lease.ID != id:
		return false // a different owner, newer or older, is not this lease's to release
	case !lease.Active && id <= lease.ID:
		return id == lease.ID // already released, or stale under the watermark
	}
	if !o.setLeaseLocked(client, dnsObservationLease{ID: id}) {
		return false
	}
	o.dropClientLocked(client)
	delete(o.suppressed, client)
	return true
}

func (o *DNSObservations) assignment(client netip.Addr) uint64 {
	if o == nil {
		return 0
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	lease := o.leases[normalizeObsAddr(client)]
	if !lease.Active {
		return 0
	}
	return lease.ID
}

// Observe records the name behind a response that was delivered to client.
// Message validation is D1's, unchanged: dnsRelayCheckQuery on the question
// and dnsRelayCheckAnswer on the response, so an unreadable, truncated,
// mismatched or multi-question exchange yields no hint at all. On top of that,
// only a successful (NOERROR) answer contributes, and only A/AAAA records of
// the question's own type and class that the Answer section reaches from the
// question name through CNAMEs.
func (o *DNSObservations) Observe(client netip.Addr, query, response []byte, now time.Time) {
	o.observeAssignment(client, 0, query, response, now)
}

// id is captured when the exchange is admitted, not when its answer arrives.
func (o *DNSObservations) observeAssignment(client netip.Addr, leaseID uint64, query, response []byte, now time.Time) {
	if o == nil || o.ttlCap <= 0 || !client.IsValid() || len(response) > dnsRelayMaxMessage {
		return
	}
	question, id, err := dnsRelayCheckQuery(query)
	if err != nil {
		return
	}
	if question.Type != dnsmessage.TypeA && question.Type != dnsmessage.TypeAAAA {
		return
	}
	if err := dnsRelayCheckAnswer(response, question, id); err != nil {
		return
	}
	var msg dnsmessage.Message
	if err := msg.Unpack(response); err != nil {
		return
	}
	if msg.RCode != dnsmessage.RCodeSuccess {
		return // NXDOMAIN, SERVFAIL and friends carry no positive information
	}
	ttl, addrs, ok := dnsObsChain(question, msg.Answers)
	if !ok {
		return
	}
	hold := min(time.Duration(ttl)*time.Second, o.ttlCap)
	client = normalizeObsAddr(client)
	name := normalizeHost(question.Name.String())

	o.mu.Lock()
	defer o.mu.Unlock()
	if o.leases != nil {
		lease := o.leases[client]
		if !lease.Active || lease.ID != leaseID {
			return
		}
	}
	o.pruneLocked(now)
	if !now.After(o.suppressUntil) || !now.After(o.suppressed[client]) {
		return
	}
	if hold <= 0 {
		// TTL=0 answers this query only, so it is never a hint. It still says
		// that this client was handed these addresses under this name, and if
		// one of them is live here under another name, that name is no longer a
		// trustworthy single answer. Refuse this client's hints for one ttlCap
		// window, which is the longest any of its records can still live,
		// instead of letting the older name stand unopposed.
		if o.contradictsLocked(client, addrs, name) {
			o.suppressClientLocked(client, now.Add(o.ttlCap))
		}
		return
	}
	o.recordLocked(client, addrs, name, now.Add(hold))
	o.enforceLocked(client, now)
}

// Lookup reports the single live name this client was just given destination
// for, with an empty reason. Any other situation returns no name plus the
// reason for the journal: "missing", "ambiguous" or "capacity". The name is a
// hint for rule matching only, never an authorization.
func (o *DNSObservations) Lookup(client, destination netip.Addr, now time.Time) (string, string) {
	if o == nil || !client.IsValid() || !destination.IsValid() {
		return "", reasonDNSObsMissing
	}
	client, destination = normalizeObsAddr(client), normalizeObsAddr(destination)

	o.mu.Lock()
	defer o.mu.Unlock()
	o.pruneLocked(now)
	if !now.After(o.suppressUntil) || !now.After(o.suppressed[client]) {
		return "", reasonDNSObsCapacity
	}
	var live string
	found := 0
	for name, until := range o.byClient[client][destination] {
		if !until.After(now) {
			continue
		}
		found++
		live = name
	}
	switch found {
	case 0:
		return "", reasonDNSObsMissing
	case 1:
		return live, ""
	default:
		return "", reasonDNSObsAmbiguous
	}
}

// ForgetClient drops one client's observations and its suppression marker.
// The entry that owns client addresses calls it when an address is taken by a
// different device or goes away.
func (o *DNSObservations) ForgetClient(client netip.Addr) {
	if o == nil || !client.IsValid() {
		return
	}
	client = normalizeObsAddr(client)
	o.mu.Lock()
	defer o.mu.Unlock()
	o.dropClientLocked(client)
	delete(o.suppressed, client)
}

// dnsObsChain returns the shortest TTL on the CNAME path and the address
// records that answer question at the end of that path, looking only at the
// Answer section.
//
// It reports ok=false whenever the answer cannot be trusted as a name hint:
// two different CNAMEs for a name the walk passes through, a loop, a path
// longer than dnsObsMaxCNAMEHops, a name carrying both a CNAME and address
// data, or no record of the question's type and class at the end. Records
// outside the path are ignored, so neither an unrelated extra A nor a conflict
// between aliases nobody reached becomes or spoils a hint.
// dnsCanonicalName in dns_wire.go is deliberately not reused: it keeps the
// last of several CNAMEs for a name and bounds the walk by the record count,
// neither of which is safe for a hint that feeds rules.
func dnsObsChain(q dnsmessage.Question, answers []dnsmessage.Resource) (uint32, []netip.Addr, bool) {
	if q.Class != dnsmessage.ClassINET {
		return 0, nil, false
	}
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
	return min(ttl, d.ttl), dedupeObsAddrs(d.addrs), true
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

func dedupeObsAddrs(addrs []netip.Addr) []netip.Addr {
	seen := make(map[netip.Addr]bool, len(addrs))
	out := make([]netip.Addr, 0, len(addrs))
	for _, a := range addrs {
		if !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	return out
}

func normalizeObsAddr(a netip.Addr) netip.Addr {
	if !a.IsValid() {
		return netip.Addr{}
	}
	return a.Unmap().WithZone("")
}

// recordLocked adds one name per address. Re-delivering the same answer only
// refreshes the expiry, so repeated observations of one name never look like
// an ambiguity. An older expiry is never replaced by a newer, shorter one for
// the same name.
func (o *DNSObservations) recordLocked(client netip.Addr, addrs []netip.Addr, name string, expiry time.Time) {
	byAddr, ok := o.byClient[client]
	if !ok {
		byAddr = make(map[netip.Addr]map[string]time.Time, len(addrs))
		o.byClient[client] = byAddr
	}
	for _, addr := range addrs {
		names, ok := byAddr[addr]
		if !ok {
			names = make(map[string]time.Time, 1)
			byAddr[addr] = names
		}
		if until, known := names[name]; known {
			if until.After(expiry) {
				continue
			}
		} else {
			o.relations++
		}
		names[name] = expiry
	}
}

// enforceLocked applies the two size limits right after one answer was
// recorded, so the set only ever overshoots by the addresses of a single
// 65535-byte message. Overflow never keeps a partial set: whatever is left
// could look like the only name for an address. Running out of room, even the
// room all clients share, is caused by the client that just recorded, so that
// client alone is cleared and suppressed. Dropping it returns the total inside
// its budget; the whole set goes only when no room is left for one more marker.
func (o *DNSObservations) enforceLocked(client netip.Addr, now time.Time) {
	if own := o.countClientLocked(client); own <= dnsObsMaxPerClient && o.relations <= dnsObsMaxRelations {
		return
	}
	o.dropClientLocked(client)
	o.suppressClientLocked(client, now.Add(o.ttlCap))
}

// suppressClientLocked refuses hints for one client until the given time.
// Per-client markers are bounded: without room for one more, the single global
// marker and an empty set replace them all.
func (o *DNSObservations) suppressClientLocked(client netip.Addr, until time.Time) {
	if len(o.suppressed) >= dnsObsMaxSuppressed {
		o.clearLocked() // no room for one more bounded marker: go global
		o.extendSuppressUntil(until)
		return
	}
	o.suppressed[client] = until
}

// contradictsLocked reports whether one of addrs is already live for this
// client under a name other than name. pruneLocked has just run, so whatever is
// still recorded is live. The same name for the same address is a repeat, not a
// contradiction.
func (o *DNSObservations) contradictsLocked(client netip.Addr, addrs []netip.Addr, name string) bool {
	for _, addr := range addrs {
		for live := range o.byClient[client][addr] {
			if live != name {
				return true
			}
		}
	}
	return false
}

func (o *DNSObservations) extendSuppressUntil(until time.Time) {
	if until.After(o.suppressUntil) {
		o.suppressUntil = until
	}
}

func (o *DNSObservations) countClientLocked(client netip.Addr) int {
	n := 0
	for _, names := range o.byClient[client] {
		n += len(names)
	}
	return n
}

func (o *DNSObservations) dropClientLocked(client netip.Addr) {
	for _, names := range o.byClient[client] {
		o.relations -= len(names)
	}
	delete(o.byClient, client)
}

func (o *DNSObservations) clearLocked() {
	clear(o.byClient)
	o.relations = 0
}

// pruneLocked drops expired records and markers and recounts relations, so a
// long-lived process does not accumulate names nobody will ask about again.
// It is called on every read and write; the size limits keep that scan short.
func (o *DNSObservations) pruneLocked(now time.Time) {
	total := 0
	for client, byAddr := range o.byClient {
		for addr, names := range byAddr {
			for name, until := range names {
				if !until.After(now) {
					delete(names, name)
				}
			}
			if len(names) == 0 {
				delete(byAddr, addr)
				continue
			}
			total += len(names)
		}
		if len(byAddr) == 0 {
			delete(o.byClient, client)
		}
	}
	o.relations = total
	for client, until := range o.suppressed {
		if !until.After(now) {
			delete(o.suppressed, client)
		}
	}
}
