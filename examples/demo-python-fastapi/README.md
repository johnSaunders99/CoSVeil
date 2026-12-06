# Night shift · Python + Protobuf

The synthetic FastAPI handler subtracts a booking's reservation from the night shift capacity. The companion RPC describes the same booking vocabulary for another service. No generated stubs, server, installation or network access is needed for the demo.

Run the parent PowerShell or POSIX runner. It copies an allowlist of fixture files, exports `mooring/policy.py` and `contracts/night.proto`, and includes their Python and schema dependencies as read-only contracts. A simulated web reply changes `return 24` to `return 36` in shadow vocabulary. Ingest previews the original-side change, then applies it. The source fixture here stays unchanged.
