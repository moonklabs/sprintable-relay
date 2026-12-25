#!/usr/bin/env python3
"""Independent check of relay-v1.json: a second implementation (Python `cryptography`) of the
spec rules. Every positive must verify; every negative must fail with exactly the stated word.
Run: python3 -I tools/verify_vectors.py relay-v1.json"""
import hashlib, json, sys
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.exceptions import InvalidSignature

N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
sha = lambda *p: hashlib.sha256(b"".join(p)).digest()
u64 = lambda n: n.to_bytes(8, "big")
class Rej(Exception): pass
def bad(w): raise Rej(w)

def verify(pub, msg, sig):
    if len(pub) != 65 or pub[0] != 4: bad("refused_auth")
    r, s = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")
    if not (0 < r < N and 0 < s < N) or s > N // 2: bad("refused_auth")
    try:
        k = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), pub)
        k.verify(encode_dss_signature(r, s), msg, ec.ECDSA(hashes.SHA256()))
    except (ValueError, InvalidSignature): bad("refused_auth")

def leading_zero_bits(d):
    n = 0
    for b in d:
        if b == 0: n += 8
        else: return n + (8 - b.bit_length())
    return n

def run(path):
    v = json.load(open(path))
    fx = v["fixed"]; H = bytes.fromhex
    aud = H(fx["aud_hash"]); now = fx["now_ms"]; ttl = fx["max_token_ttl_s"]
    lab = {k: H(x["bytes_hex"]) for k, x in v["labels"].items()}
    names = list(lab)
    for a in names:
        assert lab[a].endswith(b"\0") and lab[a].count(b"\0") == 1
        for b in names:
            if a != b: assert not lab[b].startswith(lab[a]), (a, b)
    # authority hash (ASCII canonical form)
    assert sha(fx["authority"].encode()) == aud
    L = v["layouts"]
    def sig_in(label, *p): return lab[label] + b"".join(p)

    def v_token(tb, a1_ver, aud, now, ttl):
        if len(tb) != 178: bad("bad_message")
        ver, ph, akh = tb[0], tb[1:66], tb[66:98]
        nbf, exp, sg = int.from_bytes(tb[98:106], "big"), int.from_bytes(tb[106:114], "big"), tb[114:178]
        if ver != a1_ver: bad("refused_auth")
        aud_or_zero = aud if akh == bytes(32) else bytes(32)
        verify(ph, sig_in("token", bytes([ver]), ph, akh, u64(nbf), u64(exp), aud_or_zero), sg)
        if exp <= nbf: bad("refused_auth")
        span = exp - nbf
        if akh != bytes(32):
            if span > ttl * 1000 or span < 3_600_000: bad("refused_auth")
        elif span > 300_000: bad("refused_auth")
        if now + 120_000 < nbf: bad("refused_auth")
        if now >= exp: bad("token_expired")
        return ph, akh
    def v_a2(b, aud, nonce, host_id, now, ttl, a1_ver=1):
        if len(b) != 308 or b[0] != 2: bad("bad_message")
        tb, pa, sa = b[1:179], b[179:244], b[244:308]
        ph, akh = v_token(tb, a1_ver, aud, now, ttl)
        if sha(ph) != host_id: bad("refused_auth")
        if akh != bytes(32) and akh != sha(pa): bad("refused_auth")
        verify(pa, sig_in("app", aud, nonce, sha(tb), host_id), sa)
    def v_c2(b, aud, nonce, relay_ms, sock_bits, req_bits):
        if len(b) != 139 or b[0] != 2: bad("bad_message")
        if b[1] != 1: bad("bad_message")
        ph, sg, pn = b[2:67], b[67:131], int.from_bytes(b[131:139], "big")
        try: ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), ph)
        except ValueError: bad("refused_auth")
        if sock_bits < req_bits: bad("pow_invalid")
        if leading_zero_bits(sha(lab["pow"], nonce, ph, u64(pn))) < sock_bits: bad("pow_invalid")
        verify(ph, sig_in("reg", aud, nonce, ph, u64(relay_ms)), sg)
    def v_claim(b, hp, aud, conn_id, cap):
        if len(b) != 96: bad("claim_invalid")
        if b[:32] != cap: bad("cap_invalid")
        try: verify(hp, sig_in("claim", aud, conn_id, b[:32]), b[32:])
        except Rej: bad("claim_invalid")
    def v_grant(b, aud, now):
        if len(b) < 224 or b[0] != 1: bad("bad_message")
        total = int.from_bytes(b[1:3], "big"); o = 3 + 32 + 65 + 32 + 8 + 1
        ptl = int.from_bytes(b[o:o + 2], "big")
        if total != len(b) or total != 223 + ptl or not 1 <= ptl <= 1024: bad("bad_message")
        gaud, pa, platform = b[3:35], b[35:100], b[3 + 32 + 65 + 32 + 8]
        o += 2 + ptl
        nbf, exp = int.from_bytes(b[o:o + 8], "big"), int.from_bytes(b[o + 8:o + 16], "big")
        if platform not in (1, 2) or nbf > exp: bad("bad_message")
        if exp - nbf > 7 * 86400 * 1000 or gaud != aud: bad("refused_auth")
        if now + 120_000 < nbf or now >= exp or exp > now + 7 * 86400 * 1000: bad("refused_auth")
        verify(pa, sig_in("pgrant", b[:o + 16]), b[o + 16:o + 80])
    def v_prevoke(b, aud, bits):
        if len(b) != 138 or b[0] != 1: bad("bad_message")
        pa, pn, sg = b[1:66], int.from_bytes(b[66:74], "big"), b[74:138]
        try: ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), pa)
        except ValueError: bad("refused_auth")
        if leading_zero_bits(sha(lab["rpow"], aud, pa, u64(pn))) < bits: bad("pow_invalid")
        verify(pa, sig_in("prevoke", b"\x01", aud, pa, u64(pn)), sg)

    # mailbox (spec §1.9): put_ticket 154 bytes = ver(1) pubH(65) n_g(16) exp_ms(8) sigM(64); sigM signs
    # label.mbput || ver || pubH || n_g || addr || sha256(blob) || u64(exp_ms) || aud_hash; valid while now < exp <= now + 120 s.
    # addr and the blob hash are not in the 154 bytes: the relay takes them from the put body (app contract 15.3-f)
    def v_mb_ticket(b, aud, now, addr, blob_sha):
        if len(b) != 154 or b[0] != 1: bad("bad_message")
        ph, n_g, exp, sg = b[1:66], b[66:82], int.from_bytes(b[82:90], "big"), b[90:154]
        try: ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), ph)
        except ValueError: bad("refused_auth")
        if not (now < exp and exp - now <= 120_000): bad("token_expired")
        verify(ph, sig_in("mbput", b[:1], ph, n_g, addr, blob_sha, u64(exp), aud), sg)
        return ph, n_g
    def v_mb_put(b):
        if len(b) < 174 or b[0] != 1: bad("bad_message")
        n = int.from_bytes(b[171:173], "big")
        if not 1 <= n <= 1024 or len(b) != 173 + n: bad("bad_message")
    def v_mb_take(b):
        if len(b) != 33 or b[0] != 1: bad("bad_message")

    P = v["positive"]
    nonce1, nonce_a1, conn_id, cap = (H(fx["nonces"]["c1"]), H(fx["nonces"]["a1"]), H(fx["conn_id"]), H(fx["cap"]))
    host_pub = H(fx["keys"]["host"]["pub_raw"]); host_id = sha(host_pub)
    for k, n in [("c1", 43), ("c3", 16), ("c4_general", 81), ("c4_pairing", 81), ("c5", 17), ("c6", 41), ("c7", 4), ("c8", 3), ("c9", 1), ("c10", 17), ("a1", 42)]:
        assert len(H(P[k]["hex"])) == n, k
    v_c2(H(P["c2"]["hex"]), aud, nonce1, fx["relay_ms"], fx["pow_bits"], fx["pow_bits"])
    v_a2(H(P["a2_general"]["hex"]), aud, nonce_a1, host_id, now, ttl)
    v_a2(H(P["a2_pairing"]["hex"]), aud, nonce_a1, host_id, now, ttl)
    v_claim(H(P["claim_frame"]["hex"]), host_pub, aud, conn_id, cap)
    v_grant(H(P["grant"]["hex"]), aud, now)
    v_prevoke(H(P["prevoke"]["hex"]), aud, fx["rpow_bits"])
    # mailbox positives: the ticket verifies, the put body carries exactly that ticket and the blob it says, the take body names the same n_g
    mt = H(P["mb_ticket"]["hex"]); assert len(mt) == L["mb_ticket"] == 154
    ph_mb, ng_mb = v_mb_ticket(mt, aud, P["mb_ticket"]["now_ms"], H(P["mb_ticket"]["addr"]), H(P["mb_ticket"]["blob_sha256"]))
    assert ph_mb == host_pub and ng_mb == H(P["mb_ticket"]["n_g"]) and int.from_bytes(mt[82:90], "big") == P["mb_ticket"]["exp_ms"]
    assert H(P["mb_ticket"]["sign_input_hex"]) == sig_in("mbput", b"\x01", host_pub, ng_mb, H(P["mb_ticket"]["addr"]), H(P["mb_ticket"]["blob_sha256"]), u64(P["mb_ticket"]["exp_ms"]), aud)
    mp = H(P["mb_put"]["hex"]); v_mb_put(mp); assert L["mb_put_fixed"] == 173
    assert mp[17:171] == mt and mp[1:17] == H(P["mb_put"]["addr"]) and sha(mp[173:]) == H(P["mb_put"]["blob_sha256"]) and len(mp) - 173 == P["mb_put"]["blob_len"]
    mpm = H(P["mb_put_max"]["hex"]); v_mb_put(mpm); assert len(mpm) == 173 + 1024
    # a put body verifies as a whole: its ticket is signed over THIS put's address and THIS put's blob
    for body in (mp, mpm): v_mb_ticket(body[17:171], aud, P["mb_ticket"]["now_ms"], body[1:17], sha(body[173:]))
    mk = H(P["mb_take"]["hex"]); v_mb_take(mk); assert L["mb_take"] == 33
    assert mk[1:17] == ng_mb and mk[17:33] == H(P["mb_take"]["addr"]) == mp[1:17]
    for k in ("token_general", "token_pairing"):
        assert sha(H(P[k]["hex"])) == H(P[k]["sha256"])
    # v1.11: C4 on a pairing connection carries pairing_ref = SHA-256(token without sigT), not zeros
    tp = H(P["token_pairing"]["hex"]); c4p = H(P["c4_pairing"]["hex"])
    assert c4p[49:81] == sha(tp[:114]) == H(P["token_pairing"]["body_hash"]) == H(P["c4_pairing"]["pairing_ref"]) != bytes(32)
    assert H(P["c4_general"]["hex"])[49:81] != bytes(32)
    count = 0
    for n in v["negative"]:
        c = n["context"]; b = H(n["hex"]); kind = n["kind"]
        try:
            if kind == "a2": v_a2(b, H(c["aud_hash"]), H(c["a1_nonce"]), H(c["address_host_id"]), c["now_ms"], c["max_token_ttl_s"], c["a1_ver"])
            elif kind == "c2": v_c2(b, H(c["aud_hash"]), H(c["c1_nonce"]), c["c1_relay_ms"], c["socket_pow_bits"], c["required_pow_bits"])
            elif kind == "claim": v_claim(b, H(c["host_pub"]), H(c["aud_hash"]), H(c["conn_id"]), H(c["expected_cap"]))
            elif kind == "grant": v_grant(b, H(c["aud_hash"]), c["now_ms"])
            elif kind == "prevoke": v_prevoke(b, H(c["aud_hash"]), c["rpow_bits"])
            elif kind == "mb_ticket": v_mb_ticket(b, H(c["aud_hash"]), c["now_ms"], H(c["addr"]), H(c["blob_sha256"]))
            elif kind == "mb_put": v_mb_put(b)
            elif kind == "mb_take": v_mb_take(b)
            else: raise SystemExit(f"unknown kind {kind}")
        except Rej as r:
            assert str(r) == n["expect"], (n["id"], str(r), n["expect"])
        else:
            raise SystemExit(f"negative vector {n['id']} was accepted by the independent verifier")
        count += 1
    # first message lengths
    for c in v["first_message"]["cases"]: assert (c["len"] in (51, 141)) == c["ok"]
    print(f"OK: {len(P)} positives, {count} negatives, labels prefix-free")
run(sys.argv[1])
