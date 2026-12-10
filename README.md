# relay

An independent relay server: no accounts, no database, it only forwards ciphertext between a host
and an app, and anyone can run their own. This repository will hold the server, the shared wire
library (`relay-proto`), the test vectors (`relay-v1.json`) and the clock reference model.

Status: protocol library and test vectors first; the server follows.

- `crates/relay-proto` — wire formats, signing rules, tokens, grants, proof-of-work (pure, deterministic).
- `crates/relay-vectors` — generates `relay-v1.json`; every vector is self-checked while it is written.
- `tools/verify_vectors.py` — a second, independent implementation that re-checks every vector.
- `model/clock_model.py` — executable reference model of the revocation-clock rules (CI reference test).

License: to be decided before the first public release.
