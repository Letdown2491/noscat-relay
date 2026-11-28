# Draft: data race between notifyListeners and listener removal

Not posted. For github.com/fiatjaf/khatru, against v0.19.1.

## Summary

`(*Relay).notifyListeners` (listener.go) ranges over `rl.listeners`
without holding `rl.clientsMutex`, while `removeListenerId` and
`removeClientAndListeners` swap-delete from the same slice under that
mutex. A publish on one connection concurrent with a CLOSE (or a
disconnect) on another is a data race; `go test -race` reports it:

```
WARNING: DATA RACE
Read at ... by goroutine 104:
  github.com/fiatjaf/khatru.(*Relay).notifyListeners()
      listener.go:139
  github.com/fiatjaf/khatru.(*Relay).HandleWebsocket.func2.2()
      handlers.go:239
Previous write at ... by goroutine 103:
  github.com/fiatjaf/khatru.(*Relay).removeListenerId()
      listener.go:95
```

Besides delivering to a listener being removed, the loop can read a
`listener` struct while it is being overwritten by the swap, so its `ws`
or `filter` may be torn.

## Reproduction

One connection subscribes and then closes the subscription while another
publishes a matching event, under `go test -race`.

## Suggested fix

Copy the slice under the lock and iterate the copy, so the WebSocket
writes stay outside the lock:

```go
rl.clientsMutex.Lock()
listeners := slices.Clone(rl.listeners)
rl.clientsMutex.Unlock()
for _, listener := range listeners {
```

(Routed subrelays have their own `listeners` but share the parent's
`clientsMutex` in the removal paths, so the same lock covers them.)

## Related, not reproduced

`ws.AuthedPublicKey` is written by the goroutine handling AUTH while
goroutines handling other messages of the same connection read it
through `GetAuthed`; it may want the same treatment (an atomic or the
connection's mutex).
