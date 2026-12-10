# relay

An independent relay server: no accounts, no database, it only forwards ciphertext between a host
and an app, and anyone can run their own. This repository will hold the server, the shared wire
library (`relay-proto`), the test vectors (`relay-v1.json`) and the clock reference model.

Status: protocol library and test vectors first; the server follows.

- `crates/relay-proto` — wire formats, signing rules, tokens, grants, proof-of-work (pure, deterministic).
- `crates/relay-vectors` — generates `relay-v1.json`; every vector is self-checked while it is written.
- `tools/verify_vectors.py` — a second, independent implementation that re-checks every vector.
- `model/clock_model.py` — executable reference model of the revocation-clock rules (CI reference test).

License: AGPL-3.0-only (see `LICENSE`).

## Test vector names (`relay-v1.json`)

Field names avoid the words *key*, *token* and *secret* next to hex values so that secret scanners do not mistake
public digests for credentials. Mapping to the protocol terms:

| vector field | protocol term |
|---|---|
| `subject_digest` | `host_id` (`SHA-256(pubH_raw)`) of the host key, or `app_key_hash` (`SHA-256(pubA_raw)`) of the app key it sits next to |
| `app2_pub_digest` | `app_key_hash` of the second app key |
| `sha256_of_ticket` | `SHA-256` of the 178-byte access token (`token`, spec §1.3) |
| `app_digest16` | first 16 bytes of the `app_key_hash` in the push-revoke example |

Earlier names (`host_id_or_app_key_hash`, `app_key_hash_2`, `sha256_token`, `key16`) held the same values.
