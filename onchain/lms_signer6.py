#!/usr/bin/env python3
"""LMS/HSS signing service for test_pqanchor6.mjs and pq_gasbench13.mjs (RFC 8554 via hsslms).
Requests (one JSON object per line):
  {"key": NAME, "pk": true}               -> {"pk": hex}
  {"key": NAME, "msg": hex}               -> {"sig": hex, "q": global leaf index used}
  {"key": NAME, "snap": TAG}              -> {"ok": true}   copy of the private state (a backup)
  {"key": NAME, "restore": TAG}           -> {"ok": true}   roll the private state back to the copy
NAME: "<LMS|HSS>-<n32|n24>-H<h>-W<w>" (HSS = two levels of height h)."""
import json, sys, copy
from hsslms import LMS_Priv, HSS_Priv, LMS_ALGORITHM_TYPE as L, LMOTS_ALGORITHM_TYPE as O
keys, snaps = {}, {}
def key(name):
    if name not in keys:
        kind, n, h, w = name.split("-")
        lt = getattr(L, f"LMS_SHA256_M{n[1:]}_{h}"); ot = getattr(O, f"LMOTS_SHA256_N{n[1:]}_{w}")
        keys[name] = LMS_Priv(lt, ot, num_cores=4) if kind == "LMS" else HSS_Priv([lt, lt], ot, num_cores=4)
    return keys[name]
def glob(name, sig):
    if name.startswith("LMS"): return int.from_bytes(sig[0:4], "big")
    h = int(name.split("-")[2][1:]); n = int(name.split("-")[1][1:])
    p = {(32, "W1"): 265, (32, "W2"): 133, (32, "W4"): 67, (32, "W8"): 34, (24, "W1"): 200, (24, "W2"): 101, (24, "W4"): 51, (24, "W8"): 26}[(n, name.split("-")[3])]
    top = 4; child = top + 12 + n + p * n + h * n; bot = child + 24 + n
    return (int.from_bytes(sig[top:top + 4], "big") << h) | int.from_bytes(sig[bot:bot + 4], "big")
for line in sys.stdin:
    r = json.loads(line); k = key(r["key"])
    if r.get("pk"): out = {"pk": k.gen_pub().get_pubkey().hex()}
    elif "snap" in r: snaps[(r["key"], r["snap"])] = copy.deepcopy(k); out = {"ok": True}
    elif "restore" in r: keys[r["key"]] = copy.deepcopy(snaps[(r["key"], r["restore"])]); out = {"ok": True}
    else:
        s = k.sign(bytes.fromhex(r["msg"])); out = {"sig": s.hex(), "q": glob(r["key"], s)}
    print(json.dumps(out), flush=True)
