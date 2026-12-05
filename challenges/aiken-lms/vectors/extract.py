"""Extract RFC 8554 Appendix F test cases 1 and 2 from rfc8554.txt (next to this file; see SOURCE.md)."""
import re, sys, json, os
HERE = os.path.dirname(os.path.abspath(__file__))
TXT = os.path.join(HERE, "rfc8554.txt")
HEX = re.compile(r"^[0-9a-f]+$")

def extract():
    lines = open(TXT).read().splitlines()
    start = next(i for i, l in enumerate(lines) if l.startswith("Appendix F."))
    out = {}
    cur = None
    for l in lines[start:]:
        if l.startswith("Acknowledgements") or l.startswith("Authors' Addresses"):
            break
        m = re.match(r"^   Test Case (\d) (Private Key|Public Key|Message|Signature)\s*$", l)
        if m:
            cur = f"tc{m.group(1)}_" + {"Private Key": "priv", "Public Key": "pk", "Message": "msg", "Signature": "sig"}[m.group(2)]
            out[cur] = ""
            continue
        if cur is None or not l.startswith("   ") or l.startswith("McGrew") or l.startswith("RFC 8554"):
            continue
        body = l.split("|")[0].split("#")[0]
        toks = body.split()
        hx = [t for t in toks if HEX.match(t) and len(t) % 2 == 0]
        if hx:
            out[cur] += hx[-1] if len(toks) > 1 else hx[0]
    return out

if __name__ == "__main__":
    v = extract()
    for k, x in v.items():
        print(k, len(x) // 2)
    json.dump(v, open(os.path.join(HERE, "rfc8554-appendix-f.json"), "w"), indent=1)
