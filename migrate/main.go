// Command noscat-relay-export writes the events a noscat-relay 0.4 or older
// kept (badger) to stdout, one JSON event per line, for
// `noscat-relay import`. Stop the old relay first.
//
// It reads with the library the old relay wrote with, and checks that it
// exported as many events as the database holds.
package main

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"path/filepath"

	badgerdb "github.com/dgraph-io/badger/v4"
	"github.com/fiatjaf/eventstore/badger"
	"github.com/nbd-wtf/go-nostr"
)

// day is how much time one query covers; no mesh stores maxPerQuery events
// of a kind in a day.
const (
	day         = nostr.Timestamp(86400)
	maxPerQuery = 400000
)

func main() {
	if len(os.Args) != 2 {
		fail("usage: noscat-relay-export <WORKING_DIR>/database > events.jsonl")
	}
	if err := export(os.Args[1]); err != nil {
		fail(err.Error())
	}
}

func fail(msg string) {
	fmt.Fprintln(os.Stderr, "noscat-relay-export: "+msg)
	os.Exit(1)
}

func export(dir string) error {
	// Opening a missing database would create an empty one.
	if _, err := os.Stat(filepath.Join(dir, "MANIFEST")); err != nil {
		return fmt.Errorf("no database at %s", dir)
	}
	b := &badger.BadgerBackend{
		Path:     dir,
		MaxLimit: maxPerQuery,
		BadgerOptionsModifier: func(o badgerdb.Options) badgerdb.Options {
			o.Logger = nil
			return o
		},
	}
	if err := b.Init(); err != nil {
		return fmt.Errorf("%w (is the old relay still running?)", err)
	}
	defer b.Close()

	stored := 0
	if err := b.View(func(txn *badgerdb.Txn) error {
		it := txn.NewIterator(badgerdb.IteratorOptions{Prefix: []byte{0}})
		defer it.Close()
		for it.Rewind(); it.Valid(); it.Next() {
			stored++
		}
		return nil
	}); err != nil {
		return err
	}

	out := bufio.NewWriter(os.Stdout)
	written := 0
	write := func(f nostr.Filter) error {
		f.Limit = maxPerQuery
		ch, err := b.QueryEvents(context.Background(), f)
		if err != nil {
			return err
		}
		for e := range ch {
			line, err := e.MarshalJSON()
			if err != nil {
				return err
			}
			out.Write(line)
			out.WriteByte('\n')
			written++
		}
		return nil
	}
	// One per device, of any age.
	if err := write(nostr.Filter{Kinds: []int{30443, 10002, 10050}}); err != nil {
		return err
	}
	// The rest by day, back from the newest the relay could have taken,
	// until everything is found.
	for until := nostr.Now() + 400*day; until > 0 && written < stored; until -= day {
		since := until - day + 1
		to := until
		if err := write(nostr.Filter{Kinds: []int{445, 1059, 5}, Since: &since, Until: &to}); err != nil {
			return err
		}
	}
	if err := out.Flush(); err != nil {
		return err
	}
	if written != stored {
		return fmt.Errorf("exported %d events, but the database holds %d", written, stored)
	}
	fmt.Fprintf(os.Stderr, "exported %d events\n", written)
	return nil
}
