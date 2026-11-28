# Vendored and patched

`khatru/` is github.com/fiatjaf/khatru v0.19.1 (tests and examples left
out), used through the `replace` in go.mod, with one change in
`listener.go`: `notifyListeners` iterates a copy of `rl.listeners` taken
under `clientsMutex`, where upstream reads the slice unlocked while
unsubscribes swap-delete from it (a data race `go test -race` reports, which
could hand a publish a torn listener entry). Drop the copy and the
`replace` once a khatru release fixes it; the draft report is
`docs/upstream/khatru-listeners-race.md`.
