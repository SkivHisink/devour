# A9 console and legacy compatibility

The optional `DEVOUR_BUILD_CLIENT_CONSOLE` target builds the console subsystem
executable `devour`. It uses the A5 framed protocol and never constructs an
orchestrator. Its native channel connects only to the fixed current-principal
endpoint and verifies the held runtime process against protected public receipts.
There are no command-line or environment trust overrides. No console/daemon MSI
payload or GUI startup change is part of A9.

`app/CommandLine.h` and `app/CommandLine.cpp` retain the shipped in-process parser
and runner. The A13 adapter must select the ownership mode before constructing
accounts/controllers. This design is not a dispatch switch. Its required mapping
is status -> status, activate -> private-input activate, recover -> recover,
diagnostics -> diagnostics status, exits -> exits, protocols -> protocols,
select-exit -> exit select, disconnect -> explicit disconnect, and bounded
diagnostic connect -> connect followed by captured operation.cancel. Unsupported
A10 families must return the actual typed unavailable result.

The legacy connect establishment deadline and hold are separate, finite bounds.
Establishment waits for that exact operation to complete using only its original
held A5 session, with a finite deadline and no second Start. Its final cleanup
revision is captured once before the hold begins. The hold retains that operation
ID, revision and authenticated owner authority. Expiry may cancel only that exact operation through that same held
authority. A newer session, owner replacement, lost channel, unknown result or
stale revision does not authorize refreshed cleanup. It must never reattach,
refresh a ticket/revision, or turn into an independent Stop. Ordinary console
connect has no automatic hold or cleanup: process exit/EOF/closed stdout/Ctrl+C
detach from the daemon.

`disconnect --emergency` is an explicit user safety action. Its typed A5 request
is `disconnect` with `parameters.emergency_owner_stop=true`. The current admitted
owner chooses its current or last observed revision under its existing lease,
then calls the same A4 Stop implementation. It needs no status preflight and is
available during drain or storage degradation. A durable write failure remains
an error/outcome unknown even when local cleanup releases the inert guard. A
replayed operation ID never acquires new Stop effects. Normal disconnect and
targeted cancellation keep their caller CAS/replay checks unchanged.

Native authenticated pipe/receipt acceptance, two actual console processes,
no-echo restoration on a real terminal, console close/logoff/shutdown and actual
internet release latency require A12. A8 installed trust/native receipt and Start
prerequisites remain NOT_READY/NOT_EXECUTED. A9 changes no trust pins.
