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

## Running the server

`relay` reads its settings from environment variables. A setting that is wrong or missing stops the start (exit code 2) before any socket is bound. The names `RELAY_LISTEN` and `RELAY_AUTHORITY` of earlier builds are **not read**: a deploy file that still sets one of them (even empty) stops the start with the new name in the message, so a wrong name is never ignored without a word.

| variable | default | meaning |
|---|---|---|
| `RELAY_PUBLIC_AUTHORITY` | required | the canonical relay name, e.g. `wss://relay.example.org` |
| `RELAY_LISTEN_ADDR` | `127.0.0.1:8080` | the public listener |
| `RELAY_TLS_CERT` · `RELAY_TLS_KEY` | none | TLS in this process (set together) |
| `RELAY_MAX_CONNS` | 20000 | connections in flight |
| `RELAY_MAILBOX_MAX_ENTRIES` | 2048 | mailbox table size, 0 to 8192 (0 = off) |
| `RELAY_REGISTER_POW_BITS` | 0 | leading zero bits of proof of work a registering host must find, 0 to 40 |
| `RELAY_MAX_HOSTS` | 100000 | registered hosts the table may hold; a registration beyond it is answered "full". **Set it to what the machine's memory holds**: measured about 20 KB of memory per registered host and about 31 KB more per open pipe (a 128 MiB container: roughly 5000 hosts) |
| `RELAY_ADMIN_ADDR` | `127.0.0.1:9090` | where `/health`, `/ready` and `/metrics` are served; never the public listener's address |
| `RELAY_ADMIN_TOKEN` | none | 16 to 256 printable characters, asked as `Authorization: Bearer <token>`; **required** when `RELAY_ADMIN_ADDR` is not loopback |
| `RELAY_PUBLIC` | not set = `0` on a loopback `RELAY_LISTEN_ADDR`, **refuses to start** on any other address | `0` = a private network or development (none of the checks below) · `1` = start only if: `RELAY_REGISTER_POW_BITS` is 1 to 40 · `RELAY_MAX_HOSTS` is set · `RELAY_ADMIN_TOKEN` is set · TLS is terminated in this process (or `RELAY_LISTEN_ADDR` is a loopback address) |

The public listener answers `/health` and the relay paths only; `/ready` and `/metrics` are on the admin address, so the numbers are not one URL
away for whoever can reach the relay. The binary writes nothing to disk. Not yet checked at start under `RELAY_PUBLIC=1` (their settings are not built): the
spec's memory budget setting, the token lifetime range, a trusted-proxy list and push settings.

Revocation and pairing tokens: a pairing token belongs to no device yet, so the list of cut keys cannot stop it. Instead, when a host cuts a device (a live revocation, or a registration that carries a live revocation), every pairing token of that host issued (`nbf`) at or before that moment is refused at the relay; a new QR is a new token and passes. A device that was pairing at that moment scans a new QR.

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
