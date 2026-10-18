#!/usr/bin/env python3
"""Audit ATT&CK technique mappings before you trust them: a human analyst's, a vendor's, or an LLM's.

    python tools/attack_audit.py --catalogue enterprise-attack.json --mappings mappings.csv --source report.txt
    python tools/attack_audit.py --catalogue enterprise-attack.json --bundle bundle.json --source report.txt
    python tools/attack_audit.py --catalogue enterprise-attack.json --download     # fetch the current catalogue

mappings.csv has the columns technique_id,evidence. With --bundle, every attack-pattern that carries a
mitre-attack reference is audited, with its description as the evidence.

Checks, per mapping:
  1. ID        the technique exists in the catalogue you pin
  2. Lifecycle current, revoked (with the replacement read from the catalogue's revoked-by
               relationships) or deprecated
  3. Sub-technique  a sub-technique needs its variant named in the evidence. What separates it is
               judged against its siblings: T1204.004 is "copy and paste" because T1204.001-.003
               are "link", "file" and "image". A heuristic, so read its verdicts, do not obey them.
  4. Quote     the evidence, at least three words, appears word for word in the source report
               (case and spacing ignored, whole words only)
Confidence follows one rule: a failed or unrunnable check caps it, nothing raises it.
  Low = check 1 or 2 fails;  High = checks 3 and 4 pass;  Moderate = anything else.

Standard library only.
"""
import argparse
import csv
import json
import re
import sys
import urllib.request

CATALOGUE_URL = ("https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
                 "enterprise-attack/enterprise-attack.json")
STOP = {"the", "a", "an", "and", "or", "of", "via", "to", "for", "on", "in", "by", "with"}


def read_text(path):
    data = open(path, "rb").read()
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16")
    return data.decode("utf-8-sig", errors="replace")


def tokens(text):
    return {w for w in re.findall(r"[a-z0-9]+", text.lower()) if w not in STOP}


def norm(text):
    return re.sub(r"\s+", " ", text).strip().lower()


def load_catalogue(path):
    objects = json.load(open(path, encoding="utf-8"))["objects"]
    by_tid, tid_of, version = {}, {}, None
    for o in objects:
        if o.get("type") == "x-mitre-collection":
            version = o.get("x_mitre_version")
        if o.get("type") != "attack-pattern":
            continue
        tid = next((r.get("external_id") for r in o.get("external_references", [])
                    if r.get("source_name") == "mitre-attack"), None)
        if tid:
            by_tid[tid] = o
            tid_of[o["id"]] = tid
    replaced_by = {}
    for o in objects:
        if o.get("type") == "relationship" and o.get("relationship_type") == "revoked-by":
            src, dst = tid_of.get(o["source_ref"]), tid_of.get(o["target_ref"])
            if src and dst:
                replaced_by[src] = dst
    return by_tid, replaced_by, version


def load_mappings(csv_path=None, bundle_path=None):
    if csv_path:
        with open(csv_path, encoding="utf-8-sig", newline="") as f:
            return [{"tid": r["technique_id"].strip().upper(), "evidence": (r.get("evidence") or "").strip(),
                     "label": ""} for r in csv.DictReader(f)]
    rows = []
    for o in json.load(open(bundle_path, encoding="utf-8"))["objects"]:
        if o.get("type") != "attack-pattern":
            continue
        for r in o.get("external_references", []):
            if r.get("source_name") == "mitre-attack" and r.get("external_id"):
                rows.append({"tid": r["external_id"].upper(), "evidence": (o.get("description") or "").strip(),
                             "label": o.get("name", "")})
    return rows


def sub_technique_check(tid, evidence, by_tid):
    if "." not in tid or tid not in by_tid:
        return "n/a", True
    parent = tid.split(".")[0]
    siblings = [o["name"] for t, o in by_tid.items() if t.startswith(parent + ".") and t != tid
                and not o.get("revoked") and not o.get("x_mitre_deprecated")]
    shared = set().union(*(tokens(n) for n in siblings)) if siblings else set()
    parent_words = tokens(by_tid[parent]["name"]) if parent in by_tid else set()
    discriminators = tokens(by_tid[tid]["name"]) - shared - parent_words
    if not discriminators:
        return "not checkable: name shared with siblings", False
    ev = tokens(evidence)
    # prefix match ("pasted" names "paste"), but only for words long enough not to match by accident
    named = sorted(d for d in discriminators if (d in ev if len(d) < 4 else any(w.startswith(d) for w in ev)))
    if named:
        return "named: " + "/".join(named), True
    return f"NOT NAMED: use {parent}", False


def current_replacement(tid, by_tid, replaced_by):
    """Follow revoked-by links until a technique that is neither revoked nor deprecated."""
    chain, seen = [], {tid}
    while tid in replaced_by:
        tid = replaced_by[tid]
        if tid in seen:
            break
        seen.add(tid)
        chain.append(tid)
        o = by_tid.get(tid, {})
        if not o.get("revoked") and not o.get("x_mitre_deprecated"):
            break
    if not chain:
        return "no replacement"
    return chain[-1] + (f" (via {', '.join(chain[:-1])})" if len(chain) > 1 else "")


def audit(mappings, by_tid, replaced_by, source_text=None):
    source = norm(source_text) if source_text else None
    out = []
    for m in mappings:
        tid, ev = m["tid"], m["evidence"]
        if tid not in by_tid:
            life = "INVALID"
        elif by_tid[tid].get("revoked"):
            life = f"REVOKED -> {current_replacement(tid, by_tid, replaced_by)}"
        elif by_tid[tid].get("x_mitre_deprecated"):
            life = "DEPRECATED"
        else:
            life = "current"
        sub, sub_ok = sub_technique_check(tid, ev, by_tid) if life == "current" else ("n/a", True)
        if source is None:
            quote = "not checked"
        elif len(norm(ev).split()) >= 3 and re.search(r"(?<!\w)" + re.escape(norm(ev)) + r"(?!\w)", source):
            quote = "verbatim"
        else:
            quote = "NOT IN SOURCE"
        if life != "current":
            conf, why = "Low", life.split()[0].lower()
        elif sub_ok and quote == "verbatim":
            conf, why = "High", "all checks pass"
        else:
            conf = "Moderate"
            why = ("sub-technique not checkable" if sub.startswith("not checkable") else
                   "sub-technique over-reach" if not sub_ok else
                   "quote not checked" if quote == "not checked" else "quote not in source")
        out.append({**m, "name": by_tid.get(tid, {}).get("name", "?"), "lifecycle": life,
                    "sub_technique": sub, "quote": quote, "confidence": conf, "why": why})
    return out


def navigator_layer(rows):
    colour = {"High": "#1a9850", "Moderate": "#fdae61"}
    return {"name": "Audited ATT&CK mapping", "domain": "enterprise-attack",
            "versions": {"layer": "4.5"},
            "description": "Colour = confidence after audit. Every mapping is a claim to accept, amend or reject.",
            "techniques": [{"techniqueID": r["tid"], "color": colour[r["confidence"]],
                            "comment": f"[{r['confidence']}] {r['why']}: {r['evidence'][:300]}"}
                           for r in rows if r["confidence"] in colour],
            "legendItems": [{"label": k, "color": v} for k, v in colour.items()]}


def main(argv=None):
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--catalogue", required=True, help="enterprise-attack.json (MITRE ATT&CK STIX data)")
    ap.add_argument("--download", action="store_true", help="download the current catalogue to --catalogue")
    src = ap.add_mutually_exclusive_group()
    src.add_argument("--mappings", help="CSV with technique_id,evidence")
    src.add_argument("--bundle", help="STIX 2.1 bundle with attack-pattern objects")
    ap.add_argument("--source", help="the report the evidence was taken from")
    ap.add_argument("--navigator", metavar="PATH", help="write an ATT&CK Navigator layer coloured by confidence")
    a = ap.parse_args(argv)

    if a.download:
        urllib.request.urlretrieve(CATALOGUE_URL, a.catalogue)
        print(f"downloaded {CATALOGUE_URL} -> {a.catalogue}", file=sys.stderr)
        if not (a.mappings or a.bundle):
            return
    if not (a.mappings or a.bundle):
        ap.error("give --mappings or --bundle")

    by_tid, replaced_by, version = load_catalogue(a.catalogue)
    n_rev = sum(1 for o in by_tid.values() if o.get("revoked"))
    n_dep = sum(1 for o in by_tid.values() if o.get("x_mitre_deprecated") and not o.get("revoked"))
    release = f"ATT&CK {version}" if version else "ATT&CK release not stated in the file"
    print(f"catalogue: {release}, {len(by_tid)} technique entries "
          f"({len(by_tid) - n_rev - n_dep} current, {n_rev} revoked, {n_dep} deprecated)\n")
    source = read_text(a.source) if a.source else None
    rows = audit(load_mappings(a.mappings, a.bundle), by_tid, replaced_by, source)

    print("| Technique | Name | Lifecycle | Sub-technique | Quote | Confidence | Why |")
    print("|---|---|---|---|---|---|---|")
    for r in rows:
        print(f"| {r['tid']} | {r['name']} | {r['lifecycle']} | {r['sub_technique']} | {r['quote']} "
              f"| **{r['confidence']}** | {r['why']} |")
    counts = {c: sum(r["confidence"] == c for r in rows) for c in ("High", "Moderate", "Low")}
    print(f"\n{len(rows)} mappings: " + ", ".join(f"{k} {v}" for k, v in counts.items()))
    if a.navigator:
        with open(a.navigator, "w", encoding="utf-8") as f:
            json.dump(navigator_layer(rows), f, indent=1)
        print(f"Navigator layer -> {a.navigator}", file=sys.stderr)


if __name__ == "__main__":
    main()
