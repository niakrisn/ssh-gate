package dns

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"syscall"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"ssh-gate/internal/upstream"
)

type familyQuery struct {
	question dnsmessage.Question
	packet   []byte
	id       uint16
	received bool
	result   dnsFamilyResult
}

func lookupTCP(ctx context.Context, p upstream.Path, server netip.AddrPort, host string) (dnsAnswer, error) {
	work, stop := context.WithCancelCause(ctx)
	defer stop(context.Canceled)
	var ids [4]byte
	if _, err := rand.Read(ids[:]); err != nil {
		return dnsAnswer{}, err
	}
	var queries [2]familyQuery
	for i, kind := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA} {
		id := binary.BigEndian.Uint16(ids[2*i:])
		if i == 1 && id == queries[0].id {
			id++
		}
		q, packet, err := newDNSQuestion(host, kind, id)
		if err != nil {
			return dnsAnswer{}, err
		}
		queries[i] = familyQuery{question: q, packet: packet, id: id}
	}
	count := 0
	var timer *time.Timer
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	exchange := func() error {
		conn, err := p.Open(work, server, upstream.DNS, nil)
		if err != nil {
			return fmt.Errorf("%w: %w", errUnreachable, err)
		}
		stopClose := context.AfterFunc(work, func() { conn.Close() })
		defer func() { stopClose(); conn.Close() }()
		// Pipeline both questions. A reply is matched by ID, never by order.
		for _, q := range queries {
			if !q.received {
				if err := writeFrame(conn, q.packet); err != nil {
					return err
				}
			}
		}
		for count < 2 {
			packet, err := readFrame(conn)
			if err != nil {
				return err
			}
			id := binary.BigEndian.Uint16(packet)
			q := &queries[0]
			if q.id != id {
				q = &queries[1]
			}
			if q.id != id || q.received {
				return fmt.Errorf("unexpected DNS response ID %d", id)
			}
			answer, err := decodeDNSAnswer(packet, q.question, q.id)
			if err != nil && !errors.Is(err, ErrNotFound) && !temporaryDNSFailure(err) {
				return err
			}
			q.result = dnsFamilyResult{answer: dnsAnswer{addrs: answer.addrs, validUntil: time.Now().Add(time.Duration(answer.ttl) * time.Second)}, err: err}
			q.received = true
			count++
			if count == 1 && len(answer.addrs) > 0 {
				timer = time.AfterFunc(250*time.Millisecond, func() { stop(context.DeadlineExceeded) })
			}
		}
		return nil
	}
	err := exchange()
	// Some resolvers close each TCP connection after one response.
	if count == 1 && work.Err() == nil && (errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, syscall.ECONNRESET)) {
		err = exchange()
	}
	if ctx.Err() != nil {
		if errors.Is(err, errUnreachable) {
			return dnsAnswer{}, err
		}
		return dnsAnswer{}, ctx.Err()
	}
	if work.Err() != nil {
		err = context.Cause(work)
	}
	for i := range queries {
		if !queries[i].received {
			queries[i].result.err = err
		}
	}
	return combineDNSFamilies(queries[0].result, queries[1].result, time.Now())
}
