"""Tests for modules/mitre_attack.py and scripts/build_mitre_data.py using a tiny STIX bundle."""
import importlib.util
import json
import os

import pytest

from modules import mitre_attack

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _obj(kind, oid, **kw):
    return {"type": kind, "id": f"{kind}--{oid}", **kw}


def _ref(ext):
    return [{"source_name": "mitre-attack", "external_id": ext}]


@pytest.fixture(scope="module")
def data(tmp_path_factory):
    spec = importlib.util.spec_from_file_location("build_mitre_data", os.path.join(ROOT, "scripts", "build_mitre_data.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    tac = _obj("x-mitre-tactic", "ia", name="Initial Access", x_mitre_shortname="initial-access", external_references=_ref("TA0001"), description="d")
    cred = _obj("x-mitre-tactic", "ca", name="Credential Access", x_mitre_shortname="credential-access", external_references=_ref("TA0006"), description="d")
    bundle = {"objects": [
        _obj("x-mitre-collection", "c", name="Enterprise ATT&CK", x_mitre_version="9.9", modified="2026-01-01T00:00:00Z"),
        _obj("x-mitre-matrix", "m", tactic_refs=[tac["id"], cred["id"]]), tac, cred,
        _obj("attack-pattern", "t1", name="Exploit Public-Facing Application", external_references=_ref("T1190"),
             kill_chain_phases=[{"phase_name": "initial-access"}], description="Adversaries exploit web applications.", x_mitre_platforms=["Linux"]),
        _obj("attack-pattern", "t2", name="Brute Force", external_references=_ref("T1110"),
             kill_chain_phases=[{"phase_name": "credential-access"}], description="Adversaries guess passwords."),
        _obj("attack-pattern", "t3", name="Password Guessing", external_references=_ref("T1110.001"),
             kill_chain_phases=[{"phase_name": "credential-access"}], description="Guess passwords.", x_mitre_is_subtechnique=True),
        _obj("attack-pattern", "old", name="Revoked", external_references=_ref("T9999"), revoked=True),
        _obj("course-of-action", "m1", name="Password Policies", external_references=_ref("M1027"), description="Set strong password policies."),
        _obj("intrusion-set", "g1", name="APT Test", external_references=_ref("G0001"), aliases=["APT Test", "Tester"], description="A test group."),
        {"type": "relationship", "id": "relationship--1", "relationship_type": "subtechnique-of", "source_ref": "attack-pattern--t3", "target_ref": "attack-pattern--t2"},
        {"type": "relationship", "id": "relationship--2", "relationship_type": "mitigates", "source_ref": "course-of-action--m1", "target_ref": "attack-pattern--t2", "description": "Strong passwords."},
        {"type": "relationship", "id": "relationship--3", "relationship_type": "uses", "source_ref": "intrusion-set--g1", "target_ref": "attack-pattern--t3"},
        {"type": "relationship", "id": "relationship--4", "relationship_type": "uses", "source_ref": "intrusion-set--g1", "target_ref": "attack-pattern--t1"},
    ]}
    src, out = tmp_path_factory.mktemp("stix") / "raw.json", tmp_path_factory.mktemp("out") / "c.json"
    src.write_text(json.dumps(bundle), encoding="utf-8")
    return mitre_attack.MitreData(mod.build(src, out))


def test_builder_filters_revoked_and_links_subtechniques(data):
    assert "T9999" not in data.techniques
    assert data.techniques["T1110.001"]["parent"] == "T1110"
    assert data.subs["T1110"] == ["T1110.001"]
    assert [t["shortname"] for t in data.tactics] == ["initial-access", "credential-access"]


def test_map_finding_uses_curated_classes_and_tcodes(data):
    assert data.map_finding("SQL injection in login form")[0]["id"] == "T1190"
    r = data.map_finding("Default password allows brute force; see T1110")
    assert {x["id"] for x in r} >= {"T1110"} and next(x for x in r if x["id"] == "T1110")["score"] == 1.0


def test_validate_drops_unknown_ids(data):
    assert data.validate(["t1190", "T0000", "T1190", "T1110.001"]) == ["T1190", "T1110.001"]


def test_coverage_counts_parent_for_subtechniques(data):
    cov = {c["shortname"]: c for c in data.coverage(["T1110.001"])}
    assert cov["credential-access"]["mapped"] == 1 and cov["initial-access"]["mapped"] == 0


def test_mitigations_and_groups_inherit_from_parent(data):
    mits = data.top_mitigations(["T1110.001"])
    assert mits and mits[0]["id"] == "M1027"
    g = data.rank_groups(["T1110.001", "T1190"])[0]
    assert g["name"] == "APT Test" and g["overlap"] == 2
    assert data.group_overlap("G0001", ["T1190"])["pct_of_group"] == 50.0


def test_navigator_layer_shape(data):
    layer = data.navigator_layer({"T1190": 2, "T0000": 1}, "x")
    assert layer["domain"] == "enterprise-attack" and layer["versions"]["attack"] == "9"
    assert [t["techniqueID"] for t in layer["techniques"]] == ["T1190"]


@pytest.mark.skipif(not os.path.isfile(mitre_attack.DATA_PATH), reason="compact dataset not built")
def test_shipped_dataset_is_consistent():
    d = mitre_attack.load()
    assert len(d.techniques) > 500 and len(d.tactics) >= 14
    assert all(t["parent"] in d.techniques for t in d.techniques.values() if t["parent"])
    assert d.map_finding("Kerberoasting of service accounts")[0]["id"] == "T1558.003"
