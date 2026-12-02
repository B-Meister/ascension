#!/usr/bin/env python3
"""Build the compact MITRE ATT&CK dataset used by the app from mitre-attack/attack-stix-data.

The raw STIX bundle (enterprise-attack.json) is ~55 MB and mostly fields the app never reads.
This script keeps tactics, techniques/sub-techniques, mitigations, detections, groups and
software, and writes data/mitre/attack_enterprise.json (a few MB) that ships with the repo, so
the app works fully offline / air-gapped. Standard library only.

    python scripts/build_mitre_data.py --download     # fetch latest from GitHub, then build
    python scripts/build_mitre_data.py                # rebuild from data/mitre/raw/enterprise-attack.json
"""
import argparse
import json
import re
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RAW = ROOT / "data" / "mitre" / "raw" / "enterprise-attack.json"
OUT = ROOT / "data" / "mitre" / "attack_enterprise.json"
URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"


def _clean(text, limit):
    """Strip STIX citation markers and markdown links, collapse whitespace, truncate."""
    text = re.sub(r"\(Citation:[^)]*\)", "", text or "")
    text = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", text)
    text = re.sub(r"\s+", " ", text).strip()
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "\u2026"


def _ext_id(obj):
    for ref in obj.get("external_references", []):
        if ref.get("source_name") in ("mitre-attack", "mitre-mobile-attack", "mitre-ics-attack") and ref.get("external_id"):
            return ref["external_id"]
    return None


def _active(o):
    return not o.get("revoked") and not o.get("x_mitre_deprecated")


def build(src: Path, out: Path) -> dict:
    objs = json.loads(src.read_text(encoding="utf-8"))["objects"]
    by_id = {o["id"]: o for o in objs}
    coll = next((o for o in objs if o["type"] == "x-mitre-collection"), {})

    # tactics, in matrix order
    matrix = next(o for o in objs if o["type"] == "x-mitre-matrix")
    tactics = []
    for ref in matrix["tactic_refs"]:
        t = by_id[ref]
        tactics.append({"id": _ext_id(t), "shortname": t["x_mitre_shortname"], "name": t["name"],
                        "description": _clean(t.get("description"), 400)})

    techs = {}
    for o in objs:
        if o["type"] == "attack-pattern" and _active(o):
            tid = _ext_id(o)
            if not tid:
                continue
            techs[o["id"]] = {
                "id": tid, "name": o["name"],
                "tactics": [p["phase_name"] for p in o.get("kill_chain_phases", [])],
                "description": _clean(o.get("description"), 900),
                "platforms": o.get("x_mitre_platforms", []),
                "is_sub": bool(o.get("x_mitre_is_subtechnique")), "parent": None,
                "detection": [], "mitigations": [], "groups": [], "software": [],
            }

    mitigations, groups, software = {}, {}, {}
    for o in objs:
        if not _active(o):
            continue
        if o["type"] == "course-of-action" and _ext_id(o):
            mitigations[o["id"]] = {"id": _ext_id(o), "name": o["name"], "description": _clean(o.get("description"), 500)}
        elif o["type"] == "intrusion-set" and _ext_id(o):
            groups[o["id"]] = {"id": _ext_id(o), "name": o["name"], "aliases": [a for a in o.get("aliases", []) if a != o["name"]],
                               "description": _clean(o.get("description"), 600), "techniques": []}
        elif o["type"] in ("malware", "tool") and _ext_id(o):
            software[o["id"]] = {"id": _ext_id(o), "name": o["name"], "type": o["type"]}

    strategies = {o["id"]: o for o in objs if o["type"] == "x-mitre-detection-strategy" and _active(o)}
    analytics = {o["id"]: o for o in objs if o["type"] == "x-mitre-analytic" and _active(o)}
    components = {o["id"]: o["name"] for o in objs if o["type"] == "x-mitre-data-component"}

    for r in (o for o in objs if o["type"] == "relationship"):
        s, t, kind = r["source_ref"], r["target_ref"], r["relationship_type"]
        if t not in techs:
            continue
        tech = techs[t]
        if kind == "mitigates" and s in mitigations:
            tech["mitigations"].append({"id": mitigations[s]["id"], "how": _clean(r.get("description"), 400)})
        elif kind == "uses" and s in groups:
            groups[s]["techniques"].append(tech["id"])
            tech["groups"].append(groups[s]["id"])
        elif kind == "uses" and s in software:
            tech["software"].append(software[s]["id"])
        elif kind == "detects" and s in strategies:
            st = strategies[s]
            ans = [analytics[a] for a in st.get("x_mitre_analytic_refs", []) if a in analytics][:2]
            comps = sorted({components.get(ls.get("x_mitre_data_component_ref"), ls.get("name"))
                            for a in ans for ls in a.get("x_mitre_log_source_references", [])} - {None})
            tech["detection"].append({"id": _ext_id(st), "name": st["name"],
                                      "analytics": [_clean(a.get("description"), 320) for a in ans],
                                      "data_components": comps[:6]})
        elif kind == "subtechnique-of" and s in techs:
            techs[s]["parent"] = tech["id"]

    # `subtechnique-of` goes sub -> parent, so the check above (t in techs) handles it; dedupe lists
    for t in techs.values():
        t["groups"] = sorted(set(t["groups"]))
        t["software"] = sorted(set(t["software"]))
        seen, uniq = set(), []
        for m in t["mitigations"]:
            if m["id"] not in seen:
                seen.add(m["id"]); uniq.append(m)
        t["mitigations"] = uniq
        t["detection"] = t["detection"][:3]
    for g in groups.values():
        g["techniques"] = sorted(set(g["techniques"]))

    data = {
        "meta": {"name": coll.get("name", "Enterprise ATT&CK"), "version": coll.get("x_mitre_version"),
                 "modified": (coll.get("modified") or "")[:10], "source": "https://github.com/mitre-attack/attack-stix-data"},
        "tactics": tactics,
        "techniques": sorted(techs.values(), key=lambda x: x["id"]),
        "mitigations": {m["id"]: m for m in mitigations.values()},
        "groups": {g["id"]: g for g in groups.values()},
        "software": {s["id"]: s for s in software.values()},
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(data, separators=(",", ":"), ensure_ascii=False), encoding="utf-8")
    return data


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--download", action="store_true", help="fetch the latest enterprise-attack.json from GitHub first")
    ap.add_argument("--src", type=Path, default=RAW)
    ap.add_argument("--out", type=Path, default=OUT)
    a = ap.parse_args()
    if a.download:
        a.src.parent.mkdir(parents=True, exist_ok=True)
        print("Downloading", URL)
        req = urllib.request.Request(URL, headers={"User-Agent": "ascension-build-mitre"})
        with urllib.request.urlopen(req, timeout=120) as r, open(a.src, "wb") as f:
            f.write(r.read())
    d = build(a.src, a.out)
    print("ATT&CK %s (%s): %d tactics, %d techniques (%d sub), %d mitigations, %d groups, %d software -> %s (%.1f MB)" % (
        d["meta"]["version"], d["meta"]["modified"], len(d["tactics"]), len(d["techniques"]),
        sum(t["is_sub"] for t in d["techniques"]), len(d["mitigations"]), len(d["groups"]), len(d["software"]),
        a.out, a.out.stat().st_size / 1e6))


if __name__ == "__main__":
    main()
