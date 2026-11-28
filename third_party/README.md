# Vendored and patched

`khatru/` is github.com/fiatjaf/khatru v0.19.1 (tests and examples left
out), used through the `replace` in go.mod, with one change in
`listener.go`: `notifyListeners` iterates a copy of `rl.listeners` taken
under `clientsMutex`, where upstream reads the slice unlocked while
unsubscribes swap-delete from it (a data race `go test -race` reports, which
could hand a publish a torn listener entry). And one in `deleting.go`:
`handleDeleteRequest` runs the `RejectEvent` hooks before looking up the
request's tags, where upstream looks them all up first (one kind 5 event
with thousands of tags is that many queries, before any policy). And in
`handlers.go` and `negentropy.go`: a connection keeps at most 8
reconciliations (NIP-77) open at once; upstream has no bound, and each
holds its event set for 7 s after the last message. Drop the copy and the
`replace` once a khatru release fixes it; the draft report is
`docs/upstream/khatru-listeners-race.md`.
