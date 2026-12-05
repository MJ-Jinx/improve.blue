"""Independent RFC 8554 HSS/LMS verifier + signer in Python, written straight from the RFC text.
Used as the second implementation for cross-checks.

It shares no code or tables with the Rust judge and uses only the standard library.
Run it as `python3 -I lms_ref.py`:
  (no arguments)      verify the RFC 8554 Appendix F vectors (../../vectors/), and each with a changed message
  --check FILE        FILE (or - for stdin) is {"cases": [{"pk", "msg", "sig", "expect"}, ...]} in hex;
                      prints {"ok": bool, "n": N, "mismatches": [...], "malformed": K, "malformed_ids": [...]}
                      and exits 0 when every case's hss_verify result (the global leaf index, or -1) equals
                      its "expect", 1 otherwise. A case whose input does not have the expected shape (not an
                      object, a missing "pk"/"msg"/"sig" key, a value that is not a hex string) counts as -1
                      and is also counted in "malformed" (its "id", if any, in "malformed_ids"); a byte
                      string of any length is a well-formed input, and hss_verify answers it (-1 if invalid)."""
import hashlib, struct, hmac, re

def u32(x): return struct.pack(">I", x)
def u16(x): return struct.pack(">H", x)
def u8(x): return bytes([x])
H = lambda b: hashlib.sha256(b).digest()
D_PBLC, D_MESG, D_LEAF, D_INTR = 0x8080, 0x8181, 0x8282, 0x8383
LMS = {5: 5, 6: 10, 7: 15, 8: 20, 9: 25}           # typecode -> h (m=32)
OTS = {1: (1, 265, 7), 2: (2, 133, 6), 3: (4, 67, 4), 4: (8, 34, 0)}  # typecode -> (w, p, ls)

def coef(S, i, w):
    return (2**w - 1) & (S[(i * w) // 8] >> (8 - (w * (i % (8 // w)) + w)))

def cksm(S, w, ls, n=32):
    s = 0
    for i in range(n * 8 // w):
        s += (2**w - 1) - coef(S, i, w)
    return s << ls

def ots_candidate(sig, I, q, msg, pktype):
    if len(sig) < 4: return None
    t = struct.unpack(">I", sig[:4])[0]
    if t != pktype or t not in OTS: return None
    w, p, ls = OTS[t]
    if len(sig) != 4 + 32 * (p + 1): return None
    C = sig[4:36]
    y = [sig[36 + 32 * i: 68 + 32 * i] for i in range(p)]
    Q = H(I + u32(q) + u16(D_MESG) + C + msg)
    Qc = Q + u16(cksm(Q, w, ls))
    z = []
    for i in range(p):
        a = coef(Qc, i, w)
        tmp = y[i]
        for j in range(a, 2**w - 1):
            tmp = H(I + u32(q) + u16(i) + u8(j) + tmp)
        z.append(tmp)
    return H(I + u32(q) + u16(D_PBLC) + b"".join(z))

def lms_verify(msg, sig, pub):
    """Returns q or None."""
    if len(pub) != 56: return None
    pt, ot = struct.unpack(">II", pub[:8]); I = pub[8:24]; T1 = pub[24:56]
    if pt not in LMS or ot not in OTS: return None
    h = LMS[pt]; w, p, ls = OTS[ot]
    if len(sig) < 8: return None
    q, sot = struct.unpack(">II", sig[:8])
    if sot != ot: return None
    olen = 4 + 32 * (p + 1)
    if len(sig) < 4 + olen + 4: return None
    ots = sig[4:4 + olen]
    st = struct.unpack(">I", sig[4 + olen:8 + olen])[0]
    if st != pt: return None
    if len(sig) != 12 + 32 * (p + 1) + 32 * h: return None
    if q >= 2**h: return None
    path = [sig[8 + olen + 32 * i: 8 + olen + 32 * (i + 1)] for i in range(h)]
    Kc = ots_candidate(ots, I, q, msg, ot)
    if Kc is None: return None
    nn = 2**h + q
    tmp = H(I + u32(nn) + u16(D_LEAF) + Kc)
    i = 0
    while nn > 1:
        if nn % 2 == 1:
            tmp = H(I + u32(nn // 2) + u16(D_INTR) + path[i] + tmp)
        else:
            tmp = H(I + u32(nn // 2) + u16(D_INTR) + tmp + path[i])
        nn //= 2; i += 1
    return q if tmp == T1 else None

def lms_sig_len(sig, off):
    ot = struct.unpack(">I", sig[off + 4: off + 8])[0]
    w, p, ls = OTS[ot]
    pt = struct.unpack(">I", sig[off + 8 + 32 * (p + 1): off + 12 + 32 * (p + 1)])[0]
    return 12 + 32 * (p + 1) + 32 * LMS[pt]

def hss_verify(pk, msg, sig):
    """Returns global leaf index or -1."""
    try:
        L = struct.unpack(">I", pk[:4])[0]
        nspk = struct.unpack(">I", sig[:4])[0]
        if nspk + 1 != L: return -1
        key = pk[4:]; off = 4; idx = 0
        for i in range(nspk):
            n = lms_sig_len(sig, off)
            s = sig[off:off + n]; off += n
            pub = sig[off:off + 56]; off += 56
            q = lms_verify(pub, s, key)
            if q is None: return -1
            h = LMS[struct.unpack(">I", pub[:4])[0]]
            idx = (idx + q) << h
            key = pub
        q = lms_verify(msg, sig[off:], key)
        if q is None: return -1
        return idx + q
    except Exception:
        return -1

# ---- signer (RFC 8554 Appendix A pseudorandom key generation) ----
def ots_priv(I, SEED, q, i):
    return H(I + u32(q) + u16(i) + u8(0xff) + SEED)

def ots_pub(I, SEED, q, ot):
    w, p, ls = OTS[ot]
    ks = []
    for i in range(p):
        tmp = ots_priv(I, SEED, q, i)
        for j in range(2**w - 1):
            tmp = H(I + u32(q) + u16(i) + u8(j) + tmp)
        ks.append(tmp)
    return H(I + u32(q) + u16(D_PBLC) + b"".join(ks))

def ots_sign(I, SEED, q, ot, msg, C):
    w, p, ls = OTS[ot]
    Q = H(I + u32(q) + u16(D_MESG) + C + msg)
    Qc = Q + u16(cksm(Q, w, ls))
    ys = []
    for i in range(p):
        a = coef(Qc, i, w)
        tmp = ots_priv(I, SEED, q, i)
        for j in range(a):
            tmp = H(I + u32(q) + u16(i) + u8(j) + tmp)
        ys.append(tmp)
    return u32(ot) + C + b"".join(ys)

class LmsKey:
    def __init__(self, pt, ot, I, SEED):
        self.pt, self.ot, self.I, self.SEED = pt, ot, I, SEED
        h = LMS[pt]; self.h = h
        T = {}
        for r in range(2**h):
            nn = r + 2**h
            T[nn] = H(I + u32(nn) + u16(D_LEAF) + ots_pub(I, SEED, r, ot))
        for nn in range(2**h - 1, 0, -1):
            T[nn] = H(I + u32(nn) + u16(D_INTR) + T[2 * nn] + T[2 * nn + 1])
        self.T = T
        self.pub = u32(pt) + u32(ot) + I + T[1]

    def sign(self, q, msg, C):
        ots = ots_sign(self.I, self.SEED, q, self.ot, msg, C)
        nn = 2**self.h + q; path = []
        while nn > 1:
            path.append(self.T[nn ^ 1]); nn //= 2
        return u32(q) + ots + u32(self.pt) + b"".join(path)

# ---- command line ----
HEX_RE = re.compile(r"(?:[0-9a-fA-F]{2})*")

def unhex(s):
    if not isinstance(s, str) or not HEX_RE.fullmatch(s):
        raise ValueError("not hex")
    return bytes.fromhex(s)

def parse_case(c):
    """(pk, msg, sig) as bytes, or None when the case does not have the expected shape."""
    if not isinstance(c, dict):
        return None
    try:
        return tuple(unhex(c[k]) for k in ("pk", "msg", "sig"))
    except (KeyError, ValueError):
        return None

def check_case(c):
    """hss_verify on one case's hex pk, msg and sig; -1 for a malformed case.
    hss_verify itself returns -1, never raises, for any byte strings."""
    parsed = parse_case(c)
    if parsed is None:
        return -1
    return hss_verify(*parsed)

def agrees(want, got):
    """`want` is the expected index (an integer, -1 for "invalid"), or the
    string "-1|error": invalid, whether by -1 or by an exception (both are -1 here)."""
    if want == "-1|error":
        return got == -1
    return isinstance(want, int) and not isinstance(want, bool) and got == want

def check(doc):
    """{"cases": [{"pk", "msg", "sig", "expect"}, ...]} -> the report; other keys are ignored."""
    cases = doc.get("cases") if isinstance(doc, dict) else None
    if not isinstance(cases, list) or not cases:
        return {"ok": False, "n": 0, "mismatches": [], "error": "no cases: expected {\"cases\": [...]} with at least one case"}
    mismatches = []
    malformed_ids = []
    malformed = 0
    for i, c in enumerate(cases):
        want = c.get("expect") if isinstance(c, dict) else None
        if parse_case(c) is None:
            malformed += 1
            if isinstance(c, dict) and isinstance(c.get("id"), str):
                malformed_ids.append(c["id"])
        got = check_case(c)
        if not agrees(want, got):
            m = {"i": i, "expect": want, "got": got}
            if isinstance(c, dict) and isinstance(c.get("id"), str):
                m["id"] = c["id"]
            mismatches.append(m)
    return {"ok": not mismatches, "n": len(cases), "mismatches": mismatches,
            "malformed": malformed, "malformed_ids": malformed_ids}

def main(argv):
    import json, os, sys
    if len(argv) == 3 and argv[1] == "--check":
        try:
            if argv[2] == "-":
                text = sys.stdin.read()
            else:
                with open(argv[2], encoding="ascii") as f:
                    text = f.read()
            doc = json.loads(text)
        except Exception as e:
            report = {"ok": False, "n": 0, "mismatches": [], "error": "cannot read %s: %s" % (argv[2], type(e).__name__)}
        else:
            report = check(doc)
        print(json.dumps(report))
        return 0 if report["ok"] else 1
    if len(argv) != 1:
        sys.stderr.write("usage: python3 -I lms_ref.py [--check FILE|-]\n")
        return 2
    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(here, "..", "..", "vectors", "rfc8554-appendix-f.json"), encoding="ascii") as f:
        v = json.load(f)
    for tc in ("tc1", "tc2"):
        pk, m, s = (bytes.fromhex(v[f"{tc}_{k}"]) for k in ("pk", "msg", "sig"))
        print(tc, hss_verify(pk, m, s), "mutated:", hss_verify(pk, m + b"x", s))
    return 0

if __name__ == "__main__":
    import sys
    sys.exit(main(sys.argv))
