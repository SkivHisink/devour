# W2 Xray overlay (offline, native capability OFF)

This is a separate variant of the frozen vendored Xray tree. `prepare.py` copies
the base tree to a fresh private directory and applies exact-count patches plus
the overlay. Original sources, W1 engine pins and binaries are never changed.
Build with `devour_w2_split`; `devour_w2_fixture` is for Go unit tests only and
must never be used to build the executable. `NewNative` refuses unconditionally.

The TUN seam consumes host common-evaluator receipts. Go does not repeat ruleset
matching or accept ruleset JSON. Numeric direct sockets must come from an owned
bound connector and dynamic exact tuple/interface grants. Every I/O batch checks
host authorization and dual clock bounds. Port 53 uses only the tunnel DNS
backend, TCP 9339 stays on the pinned VPN outbound, and active UDP associations
are keyed by both endpoints. No stock freedom outbound, listener or proxy is added.

The host/connector/DNS implementations and native proof remain engineering
gates. The fixture bridge exercises the actual patched `Handler.HandleConnection`
without calling `Init`, creating a TUN, listening or dialing. It is not a native
readiness claim. Private differential transcripts stay under `out/diag`.
