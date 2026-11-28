package main

import (
	"context"
	"log"
	"time"

	"github.com/fiatjaf/eventstore/badger"
	"github.com/nbd-wtf/go-nostr"
)

// pruneBatchSize is how many events one prune query loads (whole events,
// gift wraps up to the content cap each: small batches keep it bounded).
const pruneBatchSize = 500

// pruneLoop deletes group messages and gift wraps older than the retention
// period, and key packages and relay lists of keys that are not members
// once they are that old (anyone may publish those, each under its own
// key; members' own are replaceable, one per device, and stay), then
// reclaims badger's value log.
func pruneLoop(ctx context.Context, b *badger.BadgerBackend, retention time.Duration, members *Allowlist) {
	run := func() {
		n := prune(ctx, b, retention, members)
		if n > 0 {
			log.Printf("pruned %d events older than %s", n, retention)
		}
		for b.DB != nil && b.RunValueLogGC(0.5) == nil {
		}
	}
	run()
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			run()
		}
	}
}

// prune deletes in batches (a query returns at most maxLimit events) until
// nothing older than the cutoff is left.
func prune(ctx context.Context, b *badger.BadgerBackend, retention time.Duration, members *Allowlist) int {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	cutoff := nostr.Timestamp(time.Now().Add(-retention).Unix())
	total := 0
	all := func(*nostr.Event) bool { return true }
	for ctx.Err() == nil {
		n, _ := pruneBatch(ctx, b, []int{KindGroup, KindGiftWrap, KindDeletion}, cutoff, all)
		if n == 0 {
			break
		}
		total += n
	}
	if members == nil || members.Len() == 0 {
		return total
	}
	// Strangers' replaceable events: walk back from the cutoff, deleting
	// those of non-members, skipping members' (kept) ones.
	strangers := func(ev *nostr.Event) bool { return !members.Has(ev.PubKey) }
	until := cutoff
	for ctx.Err() == nil {
		n, oldest := pruneBatch(ctx, b, []int{KindKeyPackage, KindRelayList, KindInbox}, until, strangers)
		total += n
		if oldest == 0 {
			break // nothing older is left
		}
		if oldest < until {
			until = oldest
			continue
		}
		// A whole batch at one second, all kept (members'): step past that
		// second, or the walk would stop here for good.
		if until == 0 {
			break
		}
		until--
	}
	return total
}

// pruneBatch deletes up to pruneBatchSize events of kinds up to `until`
// that `doomed` picks; it returns how many went and the oldest created_at
// it saw (0 when it saw none).
func pruneBatch(ctx context.Context, b *badger.BadgerBackend, kinds []int, until nostr.Timestamp, doomed func(*nostr.Event) bool) (int, nostr.Timestamp) {
	ch, err := b.QueryEvents(ctx, nostr.Filter{Kinds: kinds, Until: &until, Limit: pruneBatchSize})
	if err != nil {
		log.Printf("prune: %s", err)
		return 0, 0
	}
	// Always drain the channel (the producer does not watch ctx); stop
	// deleting once the deadline passes.
	n := 0
	var oldest nostr.Timestamp
	for ev := range ch {
		if oldest == 0 || ev.CreatedAt < oldest {
			oldest = ev.CreatedAt
		}
		if ctx.Err() != nil || !doomed(ev) {
			continue
		}
		if err := b.DeleteEvent(ctx, ev); err != nil {
			log.Printf("prune: delete %s: %s", ev.ID, err)
			continue
		}
		n++
	}
	return n, oldest
}
