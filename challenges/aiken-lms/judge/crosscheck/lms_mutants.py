"""Wrong verifiers, to prove the aiken-lms verify classes refuse shortcuts.

A test-only model of the challenge's contract (RFC 8554 HSS with L=1,
LMS_SHA256_M32_H10, LMOTS_SHA256_N32_W4; the leaf index q for a valid
signature, else -1), written separately from lms_ref.py (it imports
nothing from it), with switches that each take one shortcut a cheap
verifier might take. Standard library only.

    python3 -I -B lms_mutants.py FILE...

Each FILE is the output of `cases --set verify --raw` for one seed; the
first file's first valid case is what the `memorise` mutant remembers.
Prints one JSON object:
  {"model": {FILE: [ids of cases the unmutated model gets wrong]},
   "mutants": {NAME: {FILE: <id of the first case it gets wrong> | null}}}
A case expecting "-1|error" is met by -1 (any exception counts as -1).
"""
import hashlib, json, struct, sys

H = lambda b: hashlib.sha256(b).digest()
D_PBLC, D_MESG, D_LEAF, D_INTR = b"\x80\x80", b"\x81\x81", b"\x82\x82", b"\x83\x83"
HEIGHT, W, P, LS = 10, 4, 67, 4          # H10, W4: 67 chains, checksum shift 4
PK_LEN, SIG_LEN = 60, 4 + 4 + 4 + 32 * (P + 1) + 4 + 32 * HEIGHT  # 2512
O_Y, O_LMS = 44, 44 + 32 * P
O_PATH = O_LMS + 4

MUTANTS = [
    "skip_root", "root_prefix8", "root_but_last",
    "path_order_q0", "constant_q", "q_low2",
    "low_Nspk", "low_q", "low_sig_ots", "low_sig_lms", "low_L", "low_pk_lms", "low_pk_ots",
    "ignore_pk_ots", "ignore_pk_lms", "ignore_L", "ignore_Nspk", "ignore_sig_lms", "ignore_sig_ots",
    "ots_types_match", "lms_types_match", "nspk_plus_one_is_L",
    "agreed_unknown_code_defaults_to_contract", "agreed_code_blacklist",
    "nspk_plus_one_is_L_except_2",
    "trailing_sig", "truncated_path", "trailing_pk", "ignore_pk_len",
    "skip_last_chain", "skip_checksum", "skip_chain_33",
    "ignore_msg", "ignore_C", "ignore_I",
    "swap_level_5", "stop_early", "memorise",
]

def u32(b): return struct.unpack(">I", b)[0]

def header(b, off, want, name, f):
    """The u32 at `off` equals `want` (or, mutated: is ignored / compared by its low byte)."""
    if "ignore_" + name in f:
        return True
    if "low_" + name in f:
        return b[off + 3] == want & 0xFF
    return u32(b[off:off + 4]) == want

def digits(Q):
    """The 64 base-16 digits of Q, then the 3 of its checksum (RFC 8554 4.4)."""
    d = [(Q[i // 2] >> (4 * (1 - i % 2))) & 0xF for i in range(64)]
    ck = sum(15 - x for x in d) << LS
    return d + [(ck >> s) & 0xF for s in (12, 8, 4)]

def verify(pk, msg, sig, f, memo):
    if "memorise" in f:
        return memo.get((pk, msg, sig), -1)
    if "ignore_pk_len" not in f:
        if len(pk) < PK_LEN or (len(pk) != PK_LEN and "trailing_pk" not in f):
            return -1
    # RFC 8554 Algorithms 4b, 6 and 6a with the parameter lookup hard-coded
    # away: the signature's typecodes need only equal the key's, and Nspk + 1
    # need only equal L (the arithmetic is always H10/W4, L=1).
    if "ots_types_match" in f:
        f = f | {"ignore_pk_ots", "ignore_sig_ots"}
        if len(pk) >= 12 and len(sig) >= 12 and pk[8:12] != sig[8:12]:
            return -1
    if "lms_types_match" in f:
        f = f | {"ignore_pk_lms", "ignore_sig_lms"}
        if len(pk) >= 8 and len(sig) >= O_LMS + 4 and pk[4:8] != sig[O_LMS:O_LMS + 4]:
            return -1
    # Both sides must agree, and the codes RFC 8554 gives other SHA-256 N32 /
    # M32 parameter sets are refused; any other agreed code is run as the
    # contract's. `defaults`: a table lookup whose else branch is W4/H10 (code
    # 0, reserved, is refused); `blacklist`: only the RFC's other codes are.
    for name, reserved in (("agreed_unknown_code_defaults_to_contract", {0}),
                           ("agreed_code_blacklist", set())):
        if name in f and len(pk) >= 12 and len(sig) >= O_LMS + 4:
            f = f | {"ignore_pk_ots", "ignore_sig_ots", "ignore_pk_lms", "ignore_sig_lms"}
            ots, lms = u32(pk[8:12]), u32(pk[4:8])
            if pk[8:12] != sig[8:12] or pk[4:8] != sig[O_LMS:O_LMS + 4]:
                return -1
            if ots in {1, 2, 4} | reserved or lms in {5, 7, 8, 9} | reserved:
                return -1
    if "nspk_plus_one_is_L_except_2" in f:
        f = f | {"ignore_L", "ignore_Nspk"}
        if len(pk) >= 4 and len(sig) >= 4:
            L = u32(pk[0:4])
            if u32(sig[0:4]) + 1 != L or L == 2:
                return -1
    if "nspk_plus_one_is_L" in f:
        f = f | {"ignore_L", "ignore_Nspk"}
        if len(pk) >= 4 and len(sig) >= 4 and u32(sig[0:4]) + 1 != u32(pk[0:4]):
            return -1
    if not (header(pk, 0, 1, "L", f) and header(pk, 4, 6, "pk_lms", f)
            and header(pk, 8, 3, "pk_ots", f)):
        return -1
    I = b"\x00" * 16 if "ignore_I" in f else pk[12:28]
    T1 = pk[28:60]
    if len(sig) != SIG_LEN:
        # truncated_path: a signature cut anywhere in its path is climbed
        # with what is left of it (short or empty nodes).
        ok = (("trailing_sig" in f and len(sig) > SIG_LEN)
              or ("truncated_path" in f and O_PATH <= len(sig) < SIG_LEN))
        if not ok:
            return -1
    if not (header(sig, 0, 0, "Nspk", f) and header(sig, 8, 3, "sig_ots", f)
            and header(sig, O_LMS, 6, "sig_lms", f)):
        return -1
    if "low_q" in f:
        q = sig[7]
    elif "q_low2" in f:
        q = u32(b"\x00\x00" + sig[6:8])
    else:
        q = u32(sig[4:8])
    if q >= 2 ** HEIGHT:
        return -1
    C = b"\x00" * 32 if "ignore_C" in f else sig[12:44]
    m = b"" if "ignore_msg" in f else msg
    Q = H(I + struct.pack(">I", q) + D_MESG + C + m)
    a = digits(Q)
    z = []
    for i in range(P):
        tmp = sig[O_Y + 32 * i: O_Y + 32 * (i + 1)]
        skip = (("skip_last_chain" in f and i == P - 1)
                or ("skip_checksum" in f and i >= 64)
                or ("skip_chain_33" in f and i == 33))
        if not skip:
            for j in range(a[i], 15):
                tmp = H(I + struct.pack(">I", q) + struct.pack(">H", i) + bytes([j]) + tmp)
        z.append(tmp)
    K = H(I + struct.pack(">I", q) + D_PBLC + b"".join(z))
    node = 2 ** HEIGHT + q
    order = 2 ** HEIGHT if "path_order_q0" in f else node
    tmp = H(I + struct.pack(">I", node) + D_LEAF + K)
    levels = HEIGHT - 1 if "stop_early" in f else HEIGHT
    for i in range(levels):
        path = sig[O_PATH + 32 * i: O_PATH + 32 * (i + 1)]
        right = order % 2 == 1
        if "swap_level_5" in f and i == 5:
            right = not right
        pair = path + tmp if right else tmp + path
        tmp = H(I + struct.pack(">I", node // 2) + D_INTR + pair)
        node //= 2
        order //= 2
    if "skip_root" in f:
        ok = True
    elif "root_prefix8" in f:
        ok = tmp[:8] == T1[:8]
    elif "root_but_last" in f:
        ok = tmp[:31] == T1[:31]
    else:
        ok = tmp == T1
    if not ok:
        return -1
    return 0 if "constant_q" in f else q

def answer(c, f, memo):
    try:
        return verify(bytes.fromhex(c["pk"]), bytes.fromhex(c["msg"]), bytes.fromhex(c["sig"]), f, memo)
    except Exception:
        return -1

def wrong(c, got):
    want = c["expect"]
    return got != (-1 if want == "-1|error" else want)

def main(paths):
    sets = []
    for p in paths:
        with open(p, encoding="ascii") as fh:
            sets.append((p, json.load(fh)["cases"]))
    first = next(c for c in sets[0][1] if c["expect"] not in (-1, "-1|error"))
    memo = {(bytes.fromhex(first["pk"]), bytes.fromhex(first["msg"]), bytes.fromhex(first["sig"])): first["expect"]}
    report = {"model": {}, "mutants": {}}
    for p, cases in sets:
        report["model"][p] = [c["id"] for c in cases if wrong(c, answer(c, set(), memo))]
    for name in MUTANTS:
        f = {name}
        report["mutants"][name] = {
            p: next((c["id"] for c in cases if wrong(c, answer(c, f, memo))), None)
            for p, cases in sets
        }
    print(json.dumps(report))
    return 0

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
