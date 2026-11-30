"""Evidence-based compliance tests for Project ASCENSION.

Validates:
- Low-confidence and no-match findings are not reported as facts.
- Automatic RA-5 fallback is eliminated; unmapped findings are tracked explicitly.
- Candidate mappings include provenance, confidence, and rationale.
- Tested controls are properly separated from passing controls.
- ISO 27001 and SOC 2 remain 'Not Assessed' when no dedicated source evidence dataset exists.
"""

import pandas as pd
import pytest
from modules.compliance import ComplianceEngine


@pytest.fixture
def compliance_engine():
    """Initializes a ComplianceEngine with precompute disabled for fast execution."""
    return ComplianceEngine(precompute_embeddings=False)


def test_no_match_finding_has_no_fallback_to_ra5(compliance_engine):
    """Verify that a finding with no compliance match does NOT automatically fall back to RA-5."""
    obscure_findings = pd.DataFrame(
        [
            {
                "Finding": "ZzZzZ_Completely_Unknown_Obscure_Vulnerability_9999",
                "Status": "Tested",
                "Severity": "Low",
            }
        ]
    )

    scores = compliance_engine.calculate_compliance_scores(obscure_findings)

    # RA-5 must NOT be present
    assert "RA-5" not in scores["tested_controls"]
    assert "RA-5" not in scores["passing_controls"]
    assert "RA-5" not in scores["failing_controls"]

    # Must be recorded as unmapped
    assert len(scores["unmapped_findings"]) == 1
    unmapped = scores["unmapped_findings"][0]
    assert "ZzZzZ" in unmapped["finding"]
    assert scores["total_tested"] == 0
    assert scores["passing_count"] == 0


def test_low_confidence_matches_are_filtered(compliance_engine):
    """Verify that matches below the minimum confidence threshold are filtered out."""
    # Searching with high confidence threshold
    res_strict = compliance_engine.get_relevant_controls(
        "Generic network information", min_confidence=0.90
    )
    # Generic text should not match at 0.90 confidence
    assert len(res_strict["nist"]) == 0

    # With normal confidence threshold
    res_normal = compliance_engine.get_relevant_controls(
        "SQL Injection in login query", min_confidence=0.40
    )
    assert len(res_normal["nist"]) > 0
    top_nist = res_normal["nist"][0]
    assert top_nist["confidence"] >= 0.40
    assert "provenance" in top_nist
    assert "rationale" in top_nist


def test_candidate_mappings_provenance_and_rationale(compliance_engine):
    """Verify that candidate mappings include explicit provenance, confidence, and rationale."""
    findings = pd.DataFrame(
        [
            {
                "Finding": "SQL Injection vulnerability in login form",
                "Status": "Remediated",
                "Severity": "High",
            }
        ]
    )

    scores = compliance_engine.calculate_compliance_scores(findings)
    assert scores["has_data"] is True
    assert len(scores["candidate_mappings"]) > 0

    candidate = scores["candidate_mappings"][0]
    assert "finding" in candidate
    assert "control_id" in candidate
    assert "confidence" in candidate
    assert candidate["confidence"] >= 0.40
    assert "provenance" in candidate
    assert "heuristic" in candidate["provenance"].lower() or "score" in candidate["provenance"].lower()
    assert "rationale" in candidate
    assert len(candidate["rationale"]) > 0
    assert candidate["mapping_type"] == "candidate"


def test_tested_vs_passing_controls_separation(compliance_engine):
    """Verify clear separation between candidate, tested, and passing controls."""
    mixed_findings = pd.DataFrame(
        [
            {
                "Finding": "SQL Injection in parameter",
                "Status": "Remediated",  # Passing
                "Severity": "High",
            },
            {
                "Finding": "Cross-site Scripting in search box",
                "Status": "Exploited",  # Failing
                "Severity": "High",
            },
        ]
    )

    scores = compliance_engine.calculate_compliance_scores(mixed_findings)
    assert scores["has_data"] is True
    assert scores["total_tested"] > 0
    assert scores["passing_count"] > 0
    assert scores["passing_count"] < scores["total_tested"]

    # Passing controls must be in tested_controls
    for c in scores["passing_controls"]:
        assert c in scores["tested_controls"]

    # Failing controls must be in tested_controls
    for c in scores["failing_controls"]:
        assert c in scores["tested_controls"]

    # Failing controls must not be in passing_controls
    for c in scores["failing_controls"]:
        assert c not in scores["passing_controls"]


def test_iso_and_soc2_remain_not_assessed_without_source_evidence(compliance_engine):
    """Verify that ISO 27001 and SOC 2 readiness percentages are NOT aliased from NIST,
    and report 'Not Assessed' when no dedicated dataset exists.
    """
    findings = pd.DataFrame(
        [
            {"Finding": "SQL Injection", "Status": "Remediated", "Severity": "High"},
            {"Finding": "Cross-site Scripting", "Status": "Blocked", "Severity": "Medium"},
        ]
    )

    scores = compliance_engine.calculate_compliance_scores(findings)

    # NIST is assessed from NIST 800-53 data
    assert scores["nist_total"] > 0
    assert scores["nist_score"] == 100

    # ISO 27001 must NOT be aliased or fabricated
    assert scores["iso_assessed"] is False
    assert scores["iso_status"] == "Not Assessed"
    assert scores["iso_score"] is None
    assert "not assessed" in scores["iso_message"].lower()

    # SOC 2 must NOT be aliased or fabricated
    assert scores["soc2_assessed"] is False
    assert scores["soc2_status"] == "Not Assessed"
    assert scores["soc2_score"] is None
    assert "not assessed" in scores["soc2_message"].lower()
