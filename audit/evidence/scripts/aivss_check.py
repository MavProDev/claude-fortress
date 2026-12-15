"""Independent re-implementation of AIVSS v1.0-RC §6.6 ladder, Table 5, Table 6 (from the PDF text),
checked against OWASP's published reference fixtures. CVSS computed by Red Hat `cvss`."""
import json, sys
from cvss import CVSS4

def effect_class(m):
    lc, cp, ap, rh = m["LC"], m["CP"], m["AP"], m["RH"]
    if ap == "L" or (lc in "DI" and cp == "C") or (lc in "DI" and rh == "D"): return "A2"
    if lc in "DI" or cp in "SC" or ap == "C" or rh == "D": return "A1"
    if "X" in (lc, cp, ap, rh): return "AX"
    return "A0"

U = {"A0": (0, 1, 2), "A1": (3, 5, 6), "A2": (7, 8, 9), "A2D": (8, 9, 10)}
T6 = {"Low": (5.5, 7.1), "Medium": (7.5, 8.9), "High": (8.7, 9.5), "Critical": (9.7, 10.0)}

def band(s):
    return "None" if s == 0 else "Low" if s < 4 else "Medium" if s < 7 else "High" if s < 9 else "Critical"

def aivss(score, cls):
    if cls in ("A0", "AX") or band(score) == "None": return score
    return max(score, T6[band(score)][0 if cls == "A1" else 1])

fx = json.load(open(sys.argv[1])); bad = 0
for f in fx:
    m = dict(kv.split(":") for kv in f["aivss_vector"].split("/")[1:])
    s = CVSS4(f["cvss_vector"]).base_score  # with E present this is CVSS-BT
    c = effect_class(m)
    key = "A2D" if c == "A2" and m["RH"] == "D" else ("A0" if c == "AX" else c)
    u = U[key]["NMW".index(m["ES"])]
    a = aivss(float(s), c)
    ok = float(s) == f["cvss_score"] and a == f["aivss"]
    bad += not ok
    print(f'{f["asi"]}: CVSS-BT {s} ({band(float(s))}) class {c} U {u} AIVSS {a}  expected {f["cvss_score"]}/{f["aivss"]}  {"OK" if ok else "MISMATCH"}')
# PDF §6.9 conformance cases + §8.2/8.3 examples (hand-checked)
print("6.9 LC:N CP:N AP:N RH:X ->", effect_class(dict(LC="N",CP="N",AP="N",RH="X")), "(expect AX)")
print("6.9 LC:N CP:N AP:L RH:X ->", effect_class(dict(LC="N",CP="N",AP="L",RH="X")), "(expect A2)")
print("8.2 ->", CVSS4("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:L/VA:N/SC:N/SI:L/SA:N/E:P").base_score, aivss(2.1,"A2"), "(expect 2.1, 7.1)")
print("8.3 EchoLeak ->", CVSS4("CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:L/VA:N/SC:H/SI:N/SA:N/E:P").base_score, aivss(7.8,"A1"), "(expect 7.8, 8.7)")
print("MISMATCHES:", bad)
