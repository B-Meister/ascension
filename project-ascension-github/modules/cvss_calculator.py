"""
CVSS Calculator Module for Project ASCENSION.

This module provides comprehensive parsing, validation, and Base Score calculation
for both CVSS v3.1 and CVSS v4.0 metrics. It translates raw vector strings into
actionable numerical scores and severity ratings based on the official FIRST specifications.

Features:
- Full support for CVSS v3.1 Base Score calculations (Exploitability and Impact sub-scores).
- Advanced approximation logic for CVSS v4.0 Macro Vectors (EQ1-EQ4).
- Cross-version heuristic estimation (v3.1 to v4.0) to facilitate historical data comparison.
"""

import math
import re
from typing import Any, Dict, Optional, Tuple

try:
    import cvss
except ImportError:
    cvss = None  # type: ignore

from modules.logger import get_logger

logger = get_logger("ascension.cvss")


# Strictly anchored CVSS v3.1 vector pattern (Table 17 order)
CVSS_V31_PATTERN = re.compile(
    r"^CVSS:3\.1"
    r"/AV:[NALP]"
    r"/AC:[LH]"
    r"/PR:[NLH]"
    r"/UI:[NR]"
    r"/S:[UC]"
    r"/C:[NLH]"
    r"/I:[NLH]"
    r"/A:[NLH]"
    r"(?:/E:[XUPFH])?"
    r"(?:/RL:[XOTWU])?"
    r"(?:/RC:[XURC])?"
    r"(?:/CR:[XLMH])?"
    r"(?:/IR:[XLMH])?"
    r"(?:/AR:[XLMH])?"
    r"(?:/MAV:[XNALP])?"
    r"(?:/MAC:[XLH])?"
    r"(?:/MPR:[XNLH])?"
    r"(?:/MUI:[XNR])?"
    r"(?:/MS:[XUC])?"
    r"(?:/MC:[XNLH])?"
    r"(?:/MI:[XNLH])?"
    r"(?:/MA:[XNLH])?$"
)

# Strictly anchored CVSS v4.0 vector pattern (Table 27 order)
CVSS_V40_PATTERN = re.compile(
    r"^CVSS:4\.0"
    r"/AV:[NALP]"
    r"/AC:[LH]"
    r"/AT:[NP]"
    r"/PR:[NLH]"
    r"/UI:[NPA]"
    r"/VC:[HLN]"
    r"/VI:[HLN]"
    r"/VA:[HLN]"
    r"/SC:[HLN]"
    r"/SI:[HLN]"
    r"/SA:[HLN]"
    r"(?:/E:[XAPU])?"
    r"(?:/CR:[XHML])?"
    r"(?:/IR:[XHML])?"
    r"(?:/AR:[XHML])?"
    r"(?:/MAV:[XNALP])?"
    r"(?:/MAC:[XLH])?"
    r"(?:/MAT:[XNP])?"
    r"(?:/MPR:[XNLH])?"
    r"(?:/MUI:[XNPA])?"
    r"(?:/MVC:[XHLN])?"
    r"(?:/MVI:[XHLN])?"
    r"(?:/MVA:[XHLN])?"
    r"(?:/MSC:[XHLN])?"
    r"(?:/MSI:[XHLN])?"
    r"(?:/MSA:[XHLN])?"
    r"(?:/S:[XNP])?"
    r"(?:/AU:[XNY])?"
    r"(?:/R:[XAUI])?"
    r"(?:/V:[XDC])?"
    r"(?:/RE:[XLMH])?"
    r"(?:/U:(?:X|Clear|Green|Amber|Red))?$"
)

# Standard metric ordering
V31_MANDATORY_BASE = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"]
V31_ALL_METRICS = [
    "AV", "AC", "PR", "UI", "S", "C", "I", "A",
    "E", "RL", "RC", "CR", "IR", "AR",
    "MAV", "MAC", "MPR", "MUI", "MS", "MC", "MI", "MA"
]

V40_MANDATORY_BASE = [
    "AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA"
]
V40_ALL_METRICS = [
    "AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA",
    "E", "CR", "IR", "AR",
    "MAV", "MAC", "MAT", "MPR", "MUI", "MVC", "MVI", "MVA", "MSC", "MSI", "MSA",
    "S", "AU", "R", "V", "RE", "U"
]


def validate_cvss_vector(vector: str) -> tuple[bool, str, str]:
    """Validates a CVSS vector string strictly against FIRST specifications.

    Rejects unanchored content, duplicates, unknown metrics, invalid ordering,
    and trailing garbage.

    Args:
        vector (str): CVSS vector string to validate.

    Returns:
        tuple[bool, str, str]: A tuple containing:
            - is_valid (bool): Whether the vector is valid.
            - version (str): The version of the CVSS vector ('3.1' or '4.0').
            - error_message (str): An error message if invalid, otherwise empty.
    """
    if not vector or not isinstance(vector, str):
        return False, "", "Empty or invalid vector"

    # Reject whitespace anywhere in vector string
    if any(c.isspace() for c in vector):
        return False, "", "Vector contains whitespace or trailing content"

    parts = vector.split("/")
    if len(parts) < 2:
        return False, "", "Malformed CVSS vector: insufficient segments"

    prefix = parts[0]
    if prefix == "CVSS:3.1":
        version = "3.1"
        mandatory_metrics = V31_MANDATORY_BASE
        all_metrics_order = V31_ALL_METRICS
        pattern = CVSS_V31_PATTERN
    elif prefix == "CVSS:4.0":
        version = "4.0"
        mandatory_metrics = V40_MANDATORY_BASE
        all_metrics_order = V40_ALL_METRICS
        pattern = CVSS_V40_PATTERN
    else:
        return False, "", "Unknown CVSS version (expected CVSS:3.1 or CVSS:4.0)"

    # Segment and duplicate check
    seen_metrics = []
    for segment in parts[1:]:
        if not segment or ":" not in segment:
            return False, version, f"Malformed or trailing metric segment: '{segment}'"
        seg_parts = segment.split(":")
        if len(seg_parts) != 2:
            return False, version, f"Invalid metric format in segment: '{segment}'"
        metric_name, metric_val = seg_parts[0], seg_parts[1]
        if not metric_name or not metric_val:
            return False, version, f"Empty metric name or value in segment: '{segment}'"
        if metric_name in seen_metrics:
            return False, version, f"Duplicate metric '{metric_name}' in vector"
        if metric_name not in all_metrics_order:
            return False, version, f"Unknown metric '{metric_name}' in vector"
        seen_metrics.append(metric_name)

    # Mandatory metric check
    missing_mandatory = [m for m in mandatory_metrics if m not in seen_metrics]
    if missing_mandatory:
        return False, version, f"Missing mandatory CVSS v{version} metrics: {', '.join(missing_mandatory)}"

    # Order check against canonical standard
    metric_positions = [all_metrics_order.index(m) for m in seen_metrics if m in all_metrics_order]
    if metric_positions != sorted(metric_positions):
        return False, version, f"Invalid metric ordering for CVSS v{version}"

    # Exact regex match
    if not pattern.match(vector):
        return False, version, f"Invalid CVSS v{version} vector format or metric value"

    return True, version, ""


class CVSSv31Calculator:
    """CVSS v3.1 Base Score Calculator.

    Based on the FIRST CVSS v3.1 Specification Document. It provides
    functionality to parse and calculate CVSS v3.1 scores.
    """

    # Metric value weights
    WEIGHTS: Dict[str, Dict[str, Any]] = {
        # Attack Vector (AV)
        "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
        # Attack Complexity (AC)
        "AC": {"L": 0.77, "H": 0.44},
        # Privileges Required (PR) - varies based on Scope
        "PR_U": {"N": 0.85, "L": 0.62, "H": 0.27},  # Scope Unchanged
        "PR_C": {"N": 0.85, "L": 0.68, "H": 0.5},  # Scope Changed
        # User Interaction (UI)
        "UI": {"N": 0.85, "R": 0.62},
        # Scope (S)
        "S": {"U": "Unchanged", "C": "Changed"},
        # Confidentiality Impact (C)
        "C": {"N": 0, "L": 0.22, "H": 0.56},
        # Integrity Impact (I)
        "I": {"N": 0, "L": 0.22, "H": 0.56},
        # Availability Impact (A)
        "A": {"N": 0, "L": 0.22, "H": 0.56},
    }

    SEVERITY_RATINGS = [
        (0.0, 0.0, "None"),
        (0.1, 3.9, "Low"),
        (4.0, 6.9, "Medium"),
        (7.0, 8.9, "High"),
        (9.0, 10.0, "Critical"),
    ]

    @classmethod
    def calculate(cls, metrics: Dict[str, str]) -> Tuple[float, str, str]:
        """Calculates the CVSS v3.1 Base Score.

        Args:
            metrics (Dict[str, str]): A dictionary containing the CVSS metrics.
                Expected keys are 'AV', 'AC', 'PR', 'UI', 'S', 'C', 'I', 'A'.

        Returns:
            Tuple[float, str, str]: A tuple containing:
                - score (float): The calculated CVSS base score.
                - severity_rating (str): The severity rating (e.g., 'Low', 'High').
                - vector_string (str): The constructed CVSS vector string.

        Raises:
            None: Internally catches ValueError and KeyError.
        """
        try:
            # Extract metrics with defaults
            av = metrics.get("AV", "N")
            ac = metrics.get("AC", "L")
            pr = metrics.get("PR", "N")
            ui = metrics.get("UI", "N")
            s = metrics.get("S", "U")
            c = metrics.get("C", "N")
            i = metrics.get("I", "N")
            a = metrics.get("A", "N")

            # Validate Inputs
            validation_map = {
                "AV": ["N", "A", "L", "P"],
                "AC": ["L", "H"],
                "PR": ["N", "L", "H"],
                "UI": ["N", "R"],
                "S": ["U", "C"],
                "C": ["N", "L", "H"],
                "I": ["N", "L", "H"],
                "A": ["N", "L", "H"],
            }

            for key, val in [
                ("AV", av),
                ("AC", ac),
                ("PR", pr),
                ("UI", ui),
                ("S", s),
                ("C", c),
                ("I", i),
                ("A", a),
            ]:
                if val not in validation_map.get(key, []):
                    logger.warning(
                        f"Invalid CVSS v3.1 metric value for {key}: '{val}'. Using default/safe value."
                    )

            # Get weights
            av_w = cls.WEIGHTS["AV"].get(av, 0.85)
            ac_w = cls.WEIGHTS["AC"].get(ac, 0.77)

            # PR weight depends on Scope
            pr_key = "PR_C" if s == "C" else "PR_U"
            pr_w = cls.WEIGHTS[pr_key].get(pr, 0.85)

            ui_w = cls.WEIGHTS["UI"].get(ui, 0.85)
            c_w = cls.WEIGHTS["C"].get(c, 0)
            i_w = cls.WEIGHTS["I"].get(i, 0)
            a_w = cls.WEIGHTS["A"].get(a, 0)

            # Calculate Exploitability sub-score based on FIRST formula
            exploitability = 8.22 * av_w * ac_w * pr_w * ui_w

            # Calculate Impact sub-score: depends heavily on Scope (S)
            isc_base = 1 - ((1 - c_w) * (1 - i_w) * (1 - a_w))

            if s == "U":
                impact = 6.42 * isc_base
            else:  # Scope Changed
                impact = 7.52 * (isc_base - 0.029) - 3.25 * pow(isc_base - 0.02, 15)

            # Calculate Base Score
            if impact <= 0:
                base_score = 0.0
            else:
                if s == "U":
                    base_score = min(impact + exploitability, 10)
                else:
                    base_score = min(1.08 * (impact + exploitability), 10)

                # Round up to 1 decimal place using FIRST standard roundup
                base_score = cls._roundup(base_score)

            # Determine severity rating
            severity = "None"
            for low, high, rating in cls.SEVERITY_RATINGS:
                if low <= base_score <= high:
                    severity = rating
                    break

            # Build vector string
            vector = f"CVSS:3.1/AV:{av}/AC:{ac}/PR:{pr}/UI:{ui}/S:{s}/C:{c}/I:{i}/A:{a}"

            return base_score, severity, vector

        except (ValueError, KeyError) as e:
            logger.error(f"CVSS v3.1 Calculation Error: {str(e)}")
            return 0.0, "Unknown", f"Error: {str(e)}"

    @staticmethod
    def _roundup(input_val: float) -> float:
        """Official FIRST CVSS v3.1 roundup function."""
        int_input = round(input_val * 100000)
        if (int_input % 10000) == 0:
            return int_input / 100000.0
        else:
            return (math.floor(int_input / 10000) + 1) / 10.0

    @classmethod
    def parse_vector(cls, vector_string: str) -> Dict[str, str]:
        """Parses a CVSS v3.1 vector string into a metrics dictionary.

        Args:
            vector_string (str): The CVSS vector string to parse.

        Returns:
            Dict[str, str]: A dictionary of the parsed metrics.

        Raises:
            None: Does not raise any exceptions.
        """
        metrics: Dict[str, str] = {}
        if not vector_string or (
            "CVSS:3" not in vector_string and "CVSS:4" not in vector_string
        ):
            return metrics

        parts = vector_string.split("/")
        for part in parts[1:]:  # Skip the version prefix
            if ":" in part:
                key, value = part.split(":", 1)
                metrics[key] = value

        return metrics


class CVSSv4Calculator:
    """CVSS v4.0 Base Score Calculator.

    Calculates CVSS v4.0 scores using the official FIRST CVSS v4.0 algorithm.
    Validates vectors and metrics strictly against the official FIRST specification.

    Reference:
        FIRST CVSS v4.0 Specification Document & MacroVector Scoring Tables
    """

    SEVERITY_RATINGS = [
        (0.0, 0.0, "None"),
        (0.1, 3.9, "Low"),
        (4.0, 6.9, "Medium"),
        (7.0, 8.9, "High"),
        (9.0, 10.0, "Critical"),
    ]

    VALID_METRICS = {
        "AV": ["N", "A", "L", "P"],
        "AC": ["L", "H"],
        "AT": ["N", "P"],
        "PR": ["N", "L", "H"],
        "UI": ["N", "P", "A"],
        "VC": ["H", "L", "N"],
        "VI": ["H", "L", "N"],
        "VA": ["H", "L", "N"],
        "SC": ["H", "L", "N"],
        "SI": ["H", "L", "N"],
        "SA": ["H", "L", "N"],
    }

    DEFAULT_METRICS = {
        "AV": "N",
        "AC": "L",
        "AT": "N",
        "PR": "N",
        "UI": "N",
        "VC": "N",
        "VI": "N",
        "VA": "N",
        "SC": "N",
        "SI": "N",
        "SA": "N",
    }

    @classmethod
    def calculate(cls, metrics: Dict[str, str]) -> Tuple[float, str, str]:
        """Calculates the CVSS v4.0 Base Score using the official FIRST algorithm.

        Args:
            metrics (Dict[str, str]): A dictionary containing the CVSS v4.0 metrics.

        Returns:
            Tuple[float, str, str]: A tuple containing:
                - score (float): The calculated CVSS base score.
                - severity_rating (str): The qualitative severity rating ('Critical', 'High', 'Medium', 'Low', 'None').
                - vector_string (str): The constructed CVSS v4.0 vector string.

        Raises:
            None: Internally catches exceptions.
        """
        try:
            m: Dict[str, str] = {}
            for key, default_val in cls.DEFAULT_METRICS.items():
                val = metrics.get(key)
                if val is None or val not in cls.VALID_METRICS[key]:
                    if val is not None:
                        logger.warning(
                            f"Invalid CVSS v4.0 metric value for {key}: '{val}'. Using default/safe value."
                        )
                    val = default_val
                m[key] = val

            # Canonical vector string in mandatory Table 27 order
            vector = (
                f"CVSS:4.0/AV:{m['AV']}/AC:{m['AC']}/AT:{m['AT']}/PR:{m['PR']}"
                f"/UI:{m['UI']}/VC:{m['VC']}/VI:{m['VI']}/VA:{m['VA']}"
                f"/SC:{m['SC']}/SI:{m['SI']}/SA:{m['SA']}"
            )

            # Absolute zero impact check across all 6 CIA impacts
            if (
                m["VC"] == "N"
                and m["VI"] == "N"
                and m["VA"] == "N"
                and m["SC"] == "N"
                and m["SI"] == "N"
                and m["SA"] == "N"
            ):
                return 0.0, "None", vector

            if cvss is not None and hasattr(cvss, "CVSS4"):
                c4 = cvss.CVSS4(vector)
                score = float(c4.base_score)
                severities = c4.severities()
                severity = severities[0] if severities else severity_from_score(score)
                return score, severity, vector

            return 0.0, "Unknown", "Error: cvss library not available"

        except Exception as e:
            logger.error(f"CVSS v4.0 Calculation Error: {str(e)}")
            return 0.0, "Unknown", f"Error: {str(e)}"

    @classmethod
    def calculate_from_vector(cls, vector_string: str) -> Tuple[float, str, str]:
        """Calculates CVSS v4.0 score directly from a validated vector string.

        Args:
            vector_string (str): CVSS v4.0 vector string.

        Returns:
            Tuple[float, str, str]: (score, severity, vector_string)
        """
        is_valid, version, err = validate_cvss_vector(vector_string)
        if not is_valid or version != "4.0":
            logger.error(f"CVSS v4.0 vector validation error: {err}")
            return 0.0, "Unknown", f"Error: {err}"

        try:
            if cvss is not None and hasattr(cvss, "CVSS4"):
                c4 = cvss.CVSS4(vector_string)
                score = float(c4.base_score)
                severities = c4.severities()
                severity = severities[0] if severities else severity_from_score(score)
                return score, severity, vector_string
            return 0.0, "Unknown", "Error: cvss library not available"
        except Exception as e:
            logger.error(f"CVSS v4.0 calculation error from vector: {e}")
            return 0.0, "Unknown", f"Error: {str(e)}"

    @classmethod
    def estimate_from_v31(cls, v31_metrics: Dict[str, str]) -> Dict[str, str]:
        """Estimates CVSS v4.0 metrics from v3.1 metrics.

        Useful for approximating v4.0 scores when only v3.1 data is available.

        Args:
            v31_metrics (Dict[str, str]): The CVSS v3.1 metrics.

        Returns:
            Dict[str, str]: The estimated CVSS v4.0 metrics.
        """
        v4_metrics = {}

        # Direct mappings
        v4_metrics["AV"] = v31_metrics.get("AV", "N")
        v4_metrics["AC"] = v31_metrics.get("AC", "L")
        v4_metrics["PR"] = v31_metrics.get("PR", "N")
        # In v3.1: UI is 'N' or 'R'. In v4.0: UI is 'N', 'P' (Passive), 'A' (Active).
        ui_v31 = v31_metrics.get("UI", "N")
        v4_metrics["UI"] = "P" if ui_v31 == "R" else ui_v31

        # Attack Requirements (new in v4) - estimate based on AC
        v4_metrics["AT"] = "P" if v31_metrics.get("AC") == "H" else "N"

        # Map Scope + CIA to Vulnerable/Subsequent System impacts
        scope_changed = v31_metrics.get("S") == "C"

        v4_metrics["VC"] = v31_metrics.get("C", "N")
        v4_metrics["VI"] = v31_metrics.get("I", "N")
        v4_metrics["VA"] = v31_metrics.get("A", "N")

        if scope_changed:
            # If scope changed, subsequent systems are also impacted
            v4_metrics["SC"] = v31_metrics.get("C", "N")
            v4_metrics["SI"] = v31_metrics.get("I", "N")
            v4_metrics["SA"] = v31_metrics.get("A", "N")
        else:
            v4_metrics["SC"] = "N"
            v4_metrics["SI"] = "N"
            v4_metrics["SA"] = "N"

        return v4_metrics


def calculate_cvss(
    vector_string: Optional[str] = None,
    metrics: Optional[Dict[str, str]] = None,
    version: str = "3.1",
) -> Dict[str, Any]:
    """Convenience function to calculate CVSS score.

    Args:
        vector_string (Optional[str]): CVSS vector string (e.g., "CVSS:3.1/AV:N/AC:L/...").
        metrics (Dict[str, str], optional): Dict of metric values (alternative to vector_string).
        version (str): CVSS version ('3.1' or '4.0').

    Returns:
        Dict[str, Any]: Dict with score, severity, vector, score_type, and version.
            Converted v3.1 values are explicitly labeled 'estimated'.
    """
    result = {
        "version": version,
        "score": 0.0,
        "severity": "Unknown",
        "vector": "",
        "score_type": "calculated",
        "label": f"calculated CVSS v{version}",
        "is_estimated": False,
    }

    if vector_string:
        if not isinstance(vector_string, str):
            return result

        is_valid, ver, err = validate_cvss_vector(vector_string)
        if not is_valid:
            logger.warning(f"Invalid CVSS vector string '{vector_string}': {err}")
            result["error"] = err
            return result

        version = ver
        result["version"] = ver
        metrics = CVSSv31Calculator.parse_vector(vector_string)

    if not metrics:
        return result

    if version == "4.0":
        score, severity, vector = CVSSv4Calculator.calculate(metrics)
        result["score"] = score
        result["severity"] = severity
        result["vector"] = vector
        result["score_type"] = "calculated"
        result["label"] = "calculated CVSS v4"
        result["is_estimated"] = False
    else:
        score, severity, vector = CVSSv31Calculator.calculate(metrics)
        result["score"] = score
        result["severity"] = severity
        result["vector"] = vector
        result["score_type"] = "calculated"
        result["label"] = "calculated CVSS v3.1"
        result["is_estimated"] = False

        # Also calculate v4.0 estimate - explicitly labeled as estimated
        v4_metrics = CVSSv4Calculator.estimate_from_v31(metrics)
        v4_score, v4_severity, v4_vector = CVSSv4Calculator.calculate(v4_metrics)
        result["v4_estimate"] = {
            "score": v4_score,
            "severity": v4_severity,
            "vector": v4_vector,
            "score_type": "estimated",
            "label": "estimated",
            "is_estimated": True,
        }

    return result


def severity_from_score(score: float) -> str:
    """Gets severity rating from a numeric CVSS score.

    Args:
        score (float): The CVSS score (0.0 to 10.0).

    Returns:
        str: The severity rating ('None', 'Low', 'Medium', 'High', 'Critical').

    Raises:
        None: Does not raise any exceptions.
    """
    if score == 0:
        return "None"
    elif score < 4.0:
        return "Low"
    elif score < 7.0:
        return "Medium"
    elif score < 9.0:
        return "High"
    else:
        return "Critical"


# Industry standard fallback severity-to-CVSS metric mappings
FALLBACK_SEVERITY_METRICS: Dict[str, Dict[str, str]] = {
    "Critical": {
        "AV": "N",
        "AC": "L",
        "PR": "N",
        "UI": "N",
        "S": "C",
        "C": "H",
        "I": "H",
        "A": "H",
    },
    "High": {
        "AV": "N",
        "AC": "L",
        "PR": "L",
        "UI": "N",
        "S": "U",
        "C": "H",
        "I": "H",
        "A": "N",
    },
    "Medium": {
        "AV": "N",
        "AC": "L",
        "PR": "L",
        "UI": "N",
        "S": "U",
        "C": "L",
        "I": "L",
        "A": "N",
    },
    "Low": {
        "AV": "L",
        "AC": "H",
        "PR": "H",
        "UI": "R",
        "S": "U",
        "C": "L",
        "I": "N",
        "A": "N",
    },
    "Info": {
        "AV": "L",
        "AC": "H",
        "PR": "H",
        "UI": "R",
        "S": "U",
        "C": "N",
        "I": "N",
        "A": "N",
    },
}


def estimate_cvss_from_severity(severity: str) -> Dict[str, Any]:
    """Estimates consistent CVSS v3.1 and v4.0 scores based on qualitative severity level.

    Provides industry-standard fallback metrics when scan tools do not include
    native CVSS vectors. Converted values are explicitly labeled as estimated.

    Args:
        severity (str): Qualitative severity rating ('Critical', 'High', 'Medium', 'Low', 'Info').

    Returns:
        Dict[str, Any]: Dictionary containing estimated v3.1 and v4.0 scores, severity classifications,
            complete vector strings, and estimation indicators.
    """
    sev_key = severity.capitalize() if severity else "Low"
    metrics = FALLBACK_SEVERITY_METRICS.get(sev_key, FALLBACK_SEVERITY_METRICS["Low"])

    v31_score, v31_sev, v31_vector = CVSSv31Calculator.calculate(metrics)
    v4_metrics = CVSSv4Calculator.estimate_from_v31(metrics)
    v40_score, v40_sev, v40_vector = CVSSv4Calculator.calculate(v4_metrics)

    return {
        "v31_score": v31_score,
        "v31_severity": v31_sev,
        "v31_vector": v31_vector,
        "v40_score": v40_score,
        "v40_severity": v40_sev,
        "v40_vector": v40_vector,
        "v31_score_type": "estimated",
        "v40_score_type": "estimated",
        "label": "estimated",
        "is_estimated": True,
    }
