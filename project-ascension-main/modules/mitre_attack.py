"""MITRE ATT&CK integration: dataset access plus finding-to-technique analysis.

Reads the compact dataset built from mitre-attack/attack-stix-data by
scripts/build_mitre_data.py (data/mitre/attack_enterprise.json), so everything works offline.

Public API (all pure, no Streamlit): load(), MitreData.search / map_finding / coverage /
top_mitigations / rank_groups / group_overlap / navigator_layer.
"""
import functools
import json
import math
import os
import re
from collections import Counter, defaultdict
from typing import Dict, Iterable, List, Optional

from modules.config import Config

DATA_PATH = os.path.join(Config.BASE_DIR, "data", "mitre", "attack_enterprise.json")

_STOP = set("the and for with that this from are was were has have not but can may its into than then them they their "
            "via use used using when which will would should could been being also any all out off per over under "
            "host port service version found detected vulnerable vulnerability finding issue allows allow allowed".split())

# Common pentest finding classes -> the ATT&CK techniques they most directly enable. These curated
# hints are checked first (high confidence); unknown IDs are ignored if a dataset version drops them.
CURATED = [
    (r"sql ?injection|\bsqli\b", ["T1190"]),
    (r"cross[- ]site scripting|\bxss\b", ["T1189", "T1190"]),
    (r"command injection|remote code execution|\brce\b|code execution", ["T1190", "T1059"]),
    (r"default (credential|password|account)|factory default", ["T1078.001", "T1110.001"]),
    (r"weak password|password policy|brute[- ]?force|no lockout|account lockout", ["T1110", "T1110.001"]),
    (r"password spray", ["T1110.003"]),
    (r"llmnr|nbt-?ns|netbios|responder|mdns", ["T1557.001"]),
    (r"smb signing|smb relay|ntlm relay|relay", ["T1557", "T1021.002"]),
    (r"kerberoast|service principal name|\bspn\b", ["T1558.003"]),
    (r"as-?rep|asreproast|preauth", ["T1558.004"]),
    (r"\bssh\b", ["T1021.004", "T1133"]),
    (r"\brdp\b|remote desktop", ["T1021.001", "T1133"]),
    (r"winrm", ["T1021.006"]),
    (r"\bwmi\b", ["T1047"]),
    (r"telnet|cleartext|clear[- ]text|unencrypted|no tls|plaintext|weak cipher|ssl|tls|deprecated protocol", ["T1040", "T1557"]),
    (r"unpatched|missing patch|outdated|end of life|\beol\b|\bcve-\d{4}", ["T1190", "T1203"]),
    (r"privilege escalation|\bsuid\b|\bsudo\b|local privilege", ["T1068", "T1548"]),
    (r"unquoted service|service path", ["T1574.009"]),
    (r"dll (hijack|search|sideload)", ["T1574.001"]),
    (r"directory listing|information disclosure|version disclosure|banner|verbose error|stack trace", ["T1592", "T1595.002"]),
    (r"port scan|open port|service enumeration|exposed service", ["T1046", "T1595.001"]),
    (r"open share|world[- ]readable|anonymous (ftp|access)|exposed (bucket|s3)|public bucket", ["T1039", "T1530"]),
    (r"snmp", ["T1602.001", "T1046"]),
    (r"\bssrf\b|server[- ]side request", ["T1190", "T1552.005"]),
    (r"idor|broken access control|authorization bypass|missing authorization|insecure direct", ["T1190", "T1078"]),
    (r"session (fixation|hijack)|cookie|\bjwt\b|session token", ["T1539", "T1550.004"]),
    (r"file upload|web ?shell", ["T1505.003", "T1190"]),
    (r"path traversal|directory traversal|\blfi\b|local file inclusion", ["T1190", "T1083"]),
    (r"\bxxe\b|xml external", ["T1190"]),
    (r"deserializ", ["T1190", "T1203"]),
    (r"hard-?coded|api key|secret|credentials in|password in", ["T1552.001", "T1552"]),
    (r"\bmfa\b|multi-?factor|two-?factor", ["T1078", "T1110"]),
    (r"zone transfer|\bdns\b", ["T1590.002"]),
    (r"phish", ["T1566"]),
    (r"\bldap\b|active directory|\bad\b enumeration", ["T1087.002"]),
    (r"log4j|log4shell|heartbleed|shellshock|eternalblue|ms17-010", ["T1190"]),
]


def _tokens(text: str) -> List[str]:
    return [w for w in re.findall(r"[a-z0-9]+", (text or "").lower()) if len(w) >= 3 and w not in _STOP]


class MitreData:
    """Indexed view over the compact ATT&CK dataset."""

    def __init__(self, raw: dict):
        self.meta = raw["meta"]
        self.tactics: List[dict] = raw["tactics"]
        self.techniques: Dict[str, dict] = {t["id"]: t for t in raw["techniques"]}
        self.mitigations: Dict[str, dict] = raw["mitigations"]
        self.groups: Dict[str, dict] = raw["groups"]
        self.software: Dict[str, dict] = raw["software"]
        self.tactic_by_short = {t["shortname"]: t for t in self.tactics}
        self.subs: Dict[str, List[str]] = defaultdict(list)
        for t in self.techniques.values():
            if t["parent"]:
                self.subs[t["parent"]].append(t["id"])
        # document frequencies for the keyword scorer
        self._doc_tokens = {tid: (set(_tokens(t["name"])), set(_tokens(t["description"]))) for tid, t in self.techniques.items()}
        df = Counter(tok for n, d in self._doc_tokens.values() for tok in (n | d))
        n_docs = len(self.techniques)
        self._idf = {tok: math.log(1 + n_docs / c) for tok, c in df.items()}

    # ---- lookup -----------------------------------------------------------------------
    def technique(self, tid: str) -> Optional[dict]:
        return self.techniques.get((tid or "").upper())

    def parent_id(self, tid: str) -> str:
        t = self.techniques.get(tid)
        return t["parent"] if t and t["parent"] else tid

    def tactic_techniques(self, shortname: str, include_sub: bool = False) -> List[dict]:
        out = [t for t in self.techniques.values() if shortname in t["tactics"] and (include_sub or not t["is_sub"])]
        return sorted(out, key=lambda t: t["name"].lower())

    def validate(self, ids: Iterable[str]) -> List[str]:
        seen, out = set(), []
        for i in ids:
            i = (i or "").strip().upper()
            if i in self.techniques and i not in seen:
                seen.add(i)
                out.append(i)
        return out

    def label(self, tid: str) -> str:
        t = self.techniques.get(tid)
        return f"{tid} {t['name']}" if t else tid

    # ---- search & mapping -------------------------------------------------------------
    def search(self, query: str, limit: int = 20) -> List[dict]:
        q = (query or "").strip()
        if not q:
            return []
        if re.fullmatch(r"[Tt]\d{4}(\.\d{3})?", q):
            t = self.technique(q)
            return [t] if t else []
        scored = self._keyword_scores(q)
        return [self.techniques[tid] for tid, _ in scored[:limit]]

    def _keyword_scores(self, text: str) -> List[tuple]:
        qt = set(_tokens(text))
        if not qt:
            return []
        best = sum(3 * self._idf.get(w, 0) for w in qt) or 1.0
        res = []
        for tid, (name_t, desc_t) in self._doc_tokens.items():
            s = sum(3 * self._idf.get(w, 0) for w in qt & name_t) + sum(self._idf.get(w, 0) for w in qt & (desc_t - name_t))
            if s > 0:
                res.append((tid, s / best))
        res.sort(key=lambda x: (-x[1], x[0]))
        return res

    def map_finding(self, text: str, limit: int = 5) -> List[dict]:
        """Rank ATT&CK techniques for a finding: explicit T-codes, curated vulnerability-class
        hints, then keyword overlap with technique names/descriptions."""
        text = text or ""
        found: Dict[str, dict] = {}

        def add(tid, score, reason):
            t = self.techniques.get(tid)
            if t and (tid not in found or score > found[tid]["score"]):
                found[tid] = {"id": tid, "name": t["name"], "tactics": t["tactics"], "score": round(min(score, 1.0), 2), "reason": reason}

        for tid in re.findall(r"\bT\d{4}(?:\.\d{3})?\b", text, flags=re.I):
            add(tid.upper(), 1.0, "Referenced in the finding text")
        low = text.lower()
        for pattern, tids in CURATED:
            m = re.search(pattern, low)
            if m:
                for rank, tid in enumerate(tids):
                    add(tid, 0.9 - 0.08 * rank, f"Matches finding class '{m.group(0).strip()}'")
        for tid, s in self._keyword_scores(text)[: limit * 2]:
            if s >= 0.22:
                add(tid, 0.15 + 0.6 * min(s, 1.0), "Keyword overlap with technique description")
        return sorted(found.values(), key=lambda r: (-r["score"], r["id"]))[:limit]

    # ---- analysis ---------------------------------------------------------------------
    def coverage(self, ids: Iterable[str]) -> List[dict]:
        """Per tactic: how many matrix (parent) techniques are exercised by the selected IDs."""
        parents = {self.parent_id(i) for i in self.validate(ids)}
        rows = []
        for tac in self.tactics:
            all_t = self.tactic_techniques(tac["shortname"])
            hit = [t["id"] for t in all_t if t["id"] in parents]
            rows.append({"tactic": tac["name"], "shortname": tac["shortname"], "mapped": len(hit),
                         "total": len(all_t), "techniques": hit})
        return rows

    def top_mitigations(self, ids: Iterable[str], limit: int = 10) -> List[dict]:
        """Mitigations ranked by how many of the selected techniques they address."""
        covers: Dict[str, set] = defaultdict(set)
        how: Dict[str, str] = {}
        for tid in self.validate(ids):
            t = self.techniques[tid]
            pool = list(t["mitigations"]) + (list(self.techniques[t["parent"]]["mitigations"]) if t["parent"] in self.techniques else [])
            for m in pool:
                covers[m["id"]].add(tid)
                how.setdefault(m["id"], m.get("how", ""))
        out = []
        for mid, tids in covers.items():
            m = self.mitigations.get(mid)
            if m:
                out.append({"id": mid, "name": m["name"], "description": m["description"], "covers": sorted(tids), "how": how.get(mid, "")})
        out.sort(key=lambda x: (-len(x["covers"]), x["id"]))
        return out[:limit]

    def group_overlap(self, group_id: str, ids: Iterable[str]) -> dict:
        g = self.groups.get(group_id)
        if not g:
            return {}
        mapped = set(self.validate(ids))
        mapped_parents = {self.parent_id(i) for i in mapped}
        g_parents = {self.parent_id(t) for t in g["techniques"] if t in self.techniques}
        hit = sorted(g_parents & mapped_parents)
        return {"group": g, "overlap": hit, "group_total": len(g_parents),
                "pct_of_group": round(100 * len(hit) / len(g_parents), 1) if g_parents else 0.0}

    def rank_groups(self, ids: Iterable[str], limit: int = 10) -> List[dict]:
        mapped_parents = {self.parent_id(i) for i in self.validate(ids)}
        if not mapped_parents:
            return []
        out = []
        for gid, g in self.groups.items():
            gp = {self.parent_id(t) for t in g["techniques"] if t in self.techniques}
            hit = gp & mapped_parents
            if hit:
                out.append({"id": gid, "name": g["name"], "aliases": g["aliases"], "overlap": len(hit),
                            "group_total": len(gp), "techniques": sorted(hit)})
        out.sort(key=lambda r: (-r["overlap"], -(r["overlap"] / max(r["group_total"], 1)), r["name"]))
        return out[:limit]

    def navigator_layer(self, scores: Dict[str, int], name: str = "ASCENSION findings", description: str = "") -> dict:
        """ATT&CK Navigator layer (v4.5) with one score per technique, openable at mitre-attack.github.io."""
        major = str(self.meta.get("version") or "").split(".")[0] or "18"
        return {
            "name": name, "description": description,
            "versions": {"attack": major, "navigator": "5.1.0", "layer": "4.5"},
            "domain": "enterprise-attack",
            "sorting": 3, "hideDisabled": False,
            "gradient": {"colors": ["#ffe9b8", "#e9a23b", "#c0392b"], "minValue": 0, "maxValue": max(scores.values(), default=1) or 1},
            "techniques": [{"techniqueID": tid, "score": n, "comment": f"{n} finding(s)"} for tid, n in sorted(scores.items()) if tid in self.techniques],
        }


@functools.lru_cache(maxsize=1)
def load() -> Optional[MitreData]:
    """Load the dataset once per process; None if the compact file hasn't been built."""
    if not os.path.isfile(DATA_PATH):
        return None
    with open(DATA_PATH, "r", encoding="utf-8") as fh:
        return MitreData(json.load(fh))
