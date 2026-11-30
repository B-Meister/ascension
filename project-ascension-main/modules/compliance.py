"""
Project ASCENSION | Compliance Engine Module.

Provides core functionality and utilities for the compliance system, including handling,
validating, caching, and semantically searching across various compliance frameworks
such as NIST 800-53, MITRE ATT&CK, CAPEC, and CWE.

This module is designed for maintainability, robust error handling, and high performance
via vector embedding pre-computation and hybrid caching mechanisms. It enforces strict
schema validation at the boundary to prevent malformed data from propagating into the system.
"""

import hashlib
import json
import os
import re
import typing
from typing import Any, Dict, List, Optional

import pandas as pd

from modules.config import Config
from modules.logger import get_compliance_logger

# Module logger
logger = get_compliance_logger()

# JSON Schema definitions for compliance data validation
NIST_SCHEMA = {
    "required": ["id", "title"],
    "optional": ["keywords", "description"],
}
MITRE_SCHEMA = {
    "required": ["id", "name"],
    "optional": ["description", "tactic"],
}
CAPEC_SCHEMA = {"required": ["id", "name"], "optional": ["description"]}
CWE_SCHEMA = {"required": ["id", "name"], "optional": ["description"]}


def validate_compliance_data(data: List[Dict], schema: Dict, source: str) -> List[Dict]:
    """
    Validates a raw list of compliance records against a defined JSON-like schema.

    This function acts as a safeguard during data ingestion. It ensures that every
    record possesses the mandatory keys and that the values for these keys are
    valid, non-empty strings. Any record failing validation is dropped, and a
    warning is logged.

    Args:
        data (List[Dict]): The raw list of compliance records (parsed from JSON).
        schema (Dict): A dictionary specifying 'required' and 'optional' fields.
        source (str): A string identifier for the data source (used for logging purposes).

    Returns:
        List[Dict]: A filtered list containing only records that strictly conform to the schema.
                    Returns an empty list if the input `data` is not a list.

    Raises:
        None: Malformed data is handled gracefully to ensure uninterrupted execution.
    """
    if not isinstance(data, list):
        logger.error(f"{source}: Expected list, got {type(data).__name__}")
        return []

    valid_records = []
    required_fields = set(schema.get("required", []))

    for i, record in enumerate(data):
        # Ensure the record is a dictionary structure
        if not isinstance(record, dict):
            logger.warning(
                f"{source}[{i}]: Expected dict, got {type(record).__name__}, skipping"
            )
            continue

        # Check for the existence of all required fields defined in the schema
        missing = required_fields - set(record.keys())
        if missing:
            logger.warning(
                f"{source}[{i}]: Missing required fields {missing}, skipping"
            )
            continue

        # Validate that the values of required fields are non-empty strings.
        # This prevents malformed data (like empty titles or null IDs) from
        # breaking the UI.
        invalid_fields = []
        for field in required_fields:
            value = record.get(field)
            if not isinstance(value, str) or not value.strip():
                invalid_fields.append(field)

        if invalid_fields:
            logger.warning(
                f"{source}[{i}]: Invalid values for fields {invalid_fields}, skipping"
            )
            continue

        # If all checks pass, the record is considered valid
        valid_records.append(record)

    if len(valid_records) < len(data):
        logger.info(f"{source}: Validated {len(valid_records)}/{len(data)} records")

    return valid_records


class ComplianceEngine:
    """
    Core engine for managing compliance frameworks and evaluating vulnerabilities against them.

    Handles operations and state management related to compliance data ingestion, embedding
    pre-computation, cache management, and both semantic and keyword-based retrieval.
    It aggregates multiple knowledge sources (NIST, MITRE, CAPEC, CWE) into a unified query interface.

    Attributes:
        data_dir (str): Directory containing the compliance JSON databases.
        nist_controls (List[Dict]): In-memory store for validated NIST 800-53 controls.
        mitre_techniques (List[Dict]): In-memory store for validated MITRE techniques.
        capec_patterns (List[Dict]): In-memory store for validated CAPEC patterns.
        cwe_weaknesses (List[Dict]): In-memory store for validated CWE weaknesses.
        cache_stats (Dict[str, Any]): Runtime metrics tracking cache hits/misses.
    """

    DEFAULT_MIN_CONFIDENCE: float = 0.40

    def __init__(
        self, data_dir: Optional[str] = None, precompute_embeddings: bool = True
    ):
        """
        Initializes the ComplianceEngine instance.

        Args:
            data_dir (Optional[str]): Path to the directory containing compliance data files.
                If None, uses the default from Config.
            precompute_embeddings (bool): Whether to pre-compute embeddings on initialization.
                Defaults to True.

        Returns:
            None

        Raises:
            None
        """
        if data_dir is None:
            # Default to data/compliance from Config
            data_dir = Config.COMPLIANCE_DIR

        self.data_dir = data_dir
        self.nist_controls: list[dict[str, typing.Any]] = []
        self.mitre_techniques: list[dict[str, typing.Any]] = []
        self.capec_patterns: list[dict[str, typing.Any]] = []
        self.cwe_weaknesses: list[dict[str, typing.Any]] = []

        # Cache statistics
        self.cache_stats: Dict[str, Any] = {
            "hits": 0,
            "misses": 0,
            "precomputed": False,
            "version": None,
        }

        self.load_data()

        # Pre-compute embeddings on initialization if requested
        if precompute_embeddings:
            self._precompute_all_embeddings()

    def load_data(self) -> None:
        """
        Loads and validates compliance data from JSON files on disk into memory.

        Reads NIST 800-53, MITRE ATT&CK, CAPEC, and CWE data from the configured data directory.
        Passes each raw dataset through the `validate_compliance_data` function using its
        respective schema to ensure data integrity before caching it in memory.
        Logs warnings if files are missing or contain malformed JSON.

        Args:
            None

        Returns:
            None

        Raises:
            None: Exceptions during file loading are caught and logged.
        """
        # Load NIST 800-53 Controls from the configured directory
        try:
            with open(
                os.path.join(self.data_dir, "nist_800_53.json"), "r", encoding="utf-8"
            ) as f:
                raw_data = json.load(f)
                self.nist_controls = validate_compliance_data(
                    raw_data, NIST_SCHEMA, "NIST"
                )
        except FileNotFoundError:
            logger.warning("NIST data file not found")
        except json.JSONDecodeError as e:
            logger.error(f"NIST data invalid JSON: {e}")

        try:
            with open(
                os.path.join(self.data_dir, "mitre_attack.json"), "r", encoding="utf-8"
            ) as f:
                raw_data = json.load(f)
                self.mitre_techniques = validate_compliance_data(
                    raw_data, MITRE_SCHEMA, "MITRE"
                )
        except FileNotFoundError:
            logger.warning("MITRE data file not found")
        except json.JSONDecodeError as e:
            logger.error(f"MITRE data invalid JSON: {e}")

        try:
            with open(
                os.path.join(self.data_dir, "capec.json"), "r", encoding="utf-8"
            ) as f:
                raw_data = json.load(f)
                self.capec_patterns = validate_compliance_data(
                    raw_data, CAPEC_SCHEMA, "CAPEC"
                )
        except FileNotFoundError:
            logger.warning("CAPEC data file not found")
        except json.JSONDecodeError as e:
            logger.error(f"CAPEC data invalid JSON: {e}")

        try:
            with open(
                os.path.join(self.data_dir, "cwe.json"), "r", encoding="utf-8"
            ) as f:
                raw_data = json.load(f)
                self.cwe_weaknesses = validate_compliance_data(
                    raw_data, CWE_SCHEMA, "CWE"
                )
        except FileNotFoundError:
            logger.warning("CWE data file not found")
        except json.JSONDecodeError as e:
            logger.error(f"CWE data invalid JSON: {e}")

    def _get_data_version(self) -> str:
        """
        Compute SHA-256 hash of all compliance data files for cache versioning.

        Args:
            None

        Returns:
            str: A hex digest version string that changes when data files are updated.

        Raises:
            None: Missing files are simply skipped during hash computation.
        """
        hash_sha256 = hashlib.sha256()

        for filename in [
            "nist_800_53.json",
            "mitre_attack.json",
            "capec.json",
            "cwe.json",
        ]:
            filepath = os.path.join(self.data_dir, filename)
            if os.path.exists(filepath):
                with open(filepath, "rb") as f:
                    for chunk in iter(lambda: f.read(8192), b""):
                        hash_sha256.update(chunk)

        return hash_sha256.hexdigest()

    def _precompute_all_embeddings(self, embedding_func=None) -> None:
        """
        Pre-computes vector embeddings for all loaded compliance frameworks.

        This is a resource-intensive, one-time startup cost that dramatically speeds up
        subsequent semantic queries during active operations. It generates a vector for
        each item by concatenating its name/title and description. The results are cached
        to disk and versioned to avoid re-computation across restarts unless the source
        data files change.

        Args:
            embedding_func (Any, optional): The embedding model interface to use (must support `embed_query`).
                If None, pre-computation is silently skipped. Defaults to None.

        Returns:
            None

        Raises:
            None: Exceptions during pre-computation are logged and treated as non-fatal.
        """
        if embedding_func is None:
            # If no embedding function provided, we can't pre-compute
            # This will be called later when semantic search is used
            return

        try:
            logger.info("Pre-computing compliance framework embeddings...")

            cache_dir = os.path.join(self.data_dir, "cache")
            if not os.path.exists(cache_dir):
                os.makedirs(cache_dir, exist_ok=True)

            cache_file = os.path.join(cache_dir, "compliance_embeddings.json")
            version_file = os.path.join(cache_dir, "cache_version.txt")

            # Check if cache exists and is current
            current_version = self._get_data_version()
            cached_version = None

            if os.path.exists(version_file):
                with open(version_file, "r", encoding="utf-8") as f:
                    cached_version = f.read().strip()

            if current_version == cached_version and os.path.exists(cache_file):
                logger.info("Embeddings cache is up-to-date, skipping pre-computation")
                self.cache_stats["precomputed"] = True
                self.cache_stats["version"] = current_version
                return

            # Pre-compute embeddings for all items
            cached_embeddings = {}

            all_items = [
                ("nist", self.nist_controls, "title"),
                ("mitre", self.mitre_techniques, "name"),
                ("capec", self.capec_patterns, "name"),
                ("cwe", self.cwe_weaknesses, "name"),
            ]

            total_items = sum(len(items) for _, items, _ in all_items)
            processed = 0

            for framework_name, items, name_key in all_items:
                if not items:
                    continue

                logger.info(
                    f"Pre-computing {len(items)} {framework_name.upper()} embeddings..."
                )

                for item in items:
                    item_id = item.get("id")
                    keywords_str = " ".join(item.get("keywords", [])) if item.get("keywords") else ""
                    text_content = (
                        item.get(name_key, "")
                        + " "
                        + keywords_str
                        + " "
                        + item.get("description", "")
                    ).strip()

                    # Compute embedding
                    vec = embedding_func.embed_query(text_content)
                    cached_embeddings[item_id] = vec

                    processed += 1
                    if processed % 50 == 0:
                        logger.info(
                            f"Progress: {processed}/{total_items} embeddings computed"
                        )

            # Save cache
            with open(cache_file, "w", encoding="utf-8") as f:
                json.dump(cached_embeddings, f)

            # Save version
            with open(version_file, "w", encoding="utf-8") as f:
                f.write(current_version)

            self.cache_stats["precomputed"] = True
            self.cache_stats["version"] = current_version

            logger.info(
                f"Pre-computed {len(cached_embeddings)} embeddings successfully"
            )

        except Exception as e:
            logger.warning(f"Failed to pre-compute embeddings: {e}")
            # Non-fatal, will compute on-demand

    def _generate_justification(
        self, framework: str, item: Dict[str, Any], finding_text: str
    ) -> str:
        """
        Generates a concise, professional justification for mapping a compliance control/technique
        to a specific finding.
        """
        item_name = item.get("title", item.get("name", ""))
        desc = item.get("description", "")

        finding_summary = finding_text.strip().split("\n")[0]
        if len(finding_summary) > 60:
            finding_summary = finding_summary[:57] + "..."

        if framework == "nist":
            if desc:
                short_desc = desc.split(".")[0].strip()
                if len(short_desc) > 90:
                    short_desc = short_desc[:87] + "..."
                return f"Addresses {finding_summary} by enforcing {item_name} ({short_desc})."
            return f"Directly mitigates risks associated with {finding_summary} through {item_name} controls."

        elif framework == "mitre":
            tactic = item.get("tactic", "")
            tactic_clause = f" under {tactic} tactic" if tactic else ""
            return f"Adversary technique representing execution/exploitation path for {finding_summary}{tactic_clause}."

        elif framework == "cwe":
            return f"Identifies root weakness '{item_name}' enabling vulnerability {finding_summary}."

        elif framework == "capec":
            return f"Attack pattern modeling exploitation methodology against {finding_summary}."

        return f"Relevant security control for {finding_summary}."

    def get_relevant_controls(
        self, text: str, min_confidence: Optional[float] = None
    ) -> Dict[str, List[Dict[str, Any]]]:
        """
        Finds relevant controls and techniques based on a refined heuristic keyword matching algorithm
        with evidence-based minimum confidence thresholding.

        This method acts as a fast, localized fallback when semantic vector search is unavailable.
        It uses a weighted scoring system based on:
        - ID matches (15 points - highest priority)
        - Exact name matches (12 points)
        - Quoted/Parenthetical alias matches (10 points)
        - Substring containment between title and query (6 to 8 points)
        - Security synonym / concept triggers (6 points)
        - NIST keywords and family matches (3 to 5 points)
        - Token/Keyword overlap for words > 3 characters (1 to 2 points)
        - Description keyword overlap (1 point, capped at 3)

        Args:
            text (str): The search query text or vulnerability description.
            min_confidence (Optional[float]): Minimum confidence threshold (0.0 to 1.0).
                Defaults to DEFAULT_MIN_CONFIDENCE (0.40).

        Returns:
            Dict[str, List[Dict[str, Any]]]: A dictionary containing lists of the top 3-5 relevant items
                for each framework with clear justification, confidence, and provenance metadata.

        Raises:
            None
        """
        text_lower = text.lower()
        eff_min_conf = (
            self.DEFAULT_MIN_CONFIDENCE if min_confidence is None else min_confidence
        )

        def score_item(item, text_lower, id_key="id", name_key="name"):
            score = 0
            item_id = item.get(id_key, "").lower()
            item_name = item.get(name_key, "").lower()

            # 1. ID Match (Highest Priority)
            if item_id:
                if item_id == text_lower or item_id in text_lower:
                    score += 15
                norm_id = item_id.replace("-", " ")
                if norm_id in text_lower:
                    score += 15

            # 2. Exact Name Match
            if item_name and item_name == text_lower:
                score += 12

            # 3. Substring containment between name and query
            if item_name:
                if len(text_lower) > 2 and text_lower in item_name:
                    score += 6
                if len(item_name) > 2 and item_name in text_lower:
                    score += 8

            # 4. Quoted/parenthetical aliases (e.g. CWE titles containing 'SQL Injection' or 'Cross-site Scripting')
            aliases = re.findall(r"['\"]([^'\"]+)['\"]", item_name) + re.findall(r"\(([^)]+)\)", item_name)
            for alias in aliases:
                alias_lower = alias.lower()
                if len(alias_lower) > 2:
                    if alias_lower == text_lower or alias_lower in text_lower or text_lower in alias_lower:
                        score += 10

            # 5. NIST Specific Metadata (keywords and family)
            if "keywords" in item and isinstance(item["keywords"], list):
                for kw in item["keywords"]:
                    kw_lower = kw.lower()
                    if kw_lower in text_lower:
                        score += 5
                    elif any(w in kw_lower for w in text_lower.split() if len(w) > 3):
                        score += 2

            if "family" in item and item["family"]:
                fam_lower = item["family"].lower()
                if fam_lower in text_lower:
                    score += 3

            # 6. Common Security Concept Mapping & Acronym Expansion
            concept_synonyms = {
                "sql": ["sql injection", "sqli", "database", "query", "cwe-89", "t1190", "capec-66", "si-10", "ac-3"],
                "injection": ["sql injection", "command injection", "ldap injection", "injection", "neutralization", "si-10", "cwe-89", "cwe-78"],
                "xss": ["cross-site scripting", "cross site scripting", "scripting", "html", "cwe-79", "t1189", "t1059", "capec-86", "capec-63", "si-10", "sc-18", "si-2"],
                "cross-site scripting": ["xss", "scripting", "cwe-79", "t1189", "t1059", "capec-86", "capec-63", "si-10", "sc-18", "si-2"],
                "command": ["command injection", "os command", "shell", "interpreter", "cwe-78", "t1059", "capec-88", "si-10", "ac-3"],
                "rce": ["remote code execution", "command and scripting", "exploitation for client execution", "cwe-78", "cwe-94", "t1059", "t1203", "t1210", "si-10", "si-2", "ac-3"],
                "remote code execution": ["rce", "command and scripting", "exploitation", "cwe-78", "cwe-94", "t1059", "t1203", "t1210", "si-10", "si-2", "ac-3"],
                "buffer": ["buffer overflow", "memory corruption", "out of bounds", "bounds", "cwe-119", "cwe-120", "cwe-787", "t1203", "si-16", "si-2"],
                "overflow": ["buffer overflow", "integer overflow", "bounds", "cwe-119", "cwe-120", "t1203", "si-16"],
                "traversal": ["path traversal", "directory traversal", "pathname", "restricted directory", "cwe-22", "ac-3", "ac-6", "si-10", "t1083", "capec-126"],
                "path": ["path traversal", "directory traversal", "cwe-22", "ac-3", "si-10", "t1083", "capec-126"],
                "authentication": ["authenticator", "logon", "login", "password", "credential", "account", "ia-5", "ac-2", "ac-7", "t1110"],
                "auth": ["authentication", "logon", "login", "password", "credential", "ia-5", "ac-2", "ac-7", "t1110"],
                "password": ["authenticator", "logon", "password", "ia-5", "ac-7", "t1110", "capec-16", "capec-49"],
                "brute force": ["brute force", "logon", "password", "ac-7", "ia-5", "t1110", "capec-112", "capec-49"],
                "access": ["access control", "access enforcement", "least privilege", "authorization", "ac-3", "ac-6", "t1548", "capec-1"],
                "privilege": ["least privilege", "elevation", "access enforcement", "ac-6", "t1548"],
                "encryption": ["cryptographic", "transmission confidentiality", "sc-8", "sc-13", "sc-28"],
                "crypto": ["cryptographic", "encryption", "sc-8", "sc-13"],
                "validation": ["input validation", "neutralization", "validation", "si-10", "cwe-20"],
                "input": ["input validation", "neutralization", "si-10", "cwe-20"],
                "ssrf": ["server-side request forgery", "request forgery", "capec-664", "cwe-918", "sc-7"],
                "csrf": ["cross-site request forgery", "request forgery", "cwe-352", "si-10"],
            }

            for trigger, related_terms in concept_synonyms.items():
                if trigger in text_lower:
                    for rt in related_terms:
                        if rt in item_name or rt == item_id:
                            score += 6
                            break

            # 7. Significant word overlap in title
            query_words = [w for w in text_lower.split() if len(w) > 3]
            name_words = [w for w in item_name.split() if len(w) > 3]

            for qw in query_words:
                if qw in name_words:
                    score += 2
                elif any(qw in nw for nw in name_words):
                    score += 1

            # 8. Description word overlap
            if "description" in item and item["description"]:
                desc_lower = item["description"].lower()
                desc_matches = sum(1 for qw in query_words if qw in desc_lower)
                score += min(desc_matches, 3)

            return score

        # NIST
        scored_nist = []
        for c in self.nist_controls:
            s = score_item(c, text_lower, id_key="id", name_key="title")
            conf = round(min(1.0, max(0.0, s / 15.0)), 2)
            if conf >= eff_min_conf:
                scored_nist.append((s, conf, c))
        scored_nist.sort(key=lambda x: x[0], reverse=True)

        # MITRE
        scored_mitre = []
        for t in self.mitre_techniques:
            s = score_item(t, text_lower)
            conf = round(min(1.0, max(0.0, s / 15.0)), 2)
            if conf >= eff_min_conf:
                scored_mitre.append((s, conf, t))
        scored_mitre.sort(key=lambda x: x[0], reverse=True)

        # CAPEC
        scored_capec = []
        for p in self.capec_patterns:
            s = score_item(p, text_lower)
            conf = round(min(1.0, max(0.0, s / 15.0)), 2)
            if conf >= eff_min_conf:
                scored_capec.append((s, conf, p))
        scored_capec.sort(key=lambda x: x[0], reverse=True)

        # CWE
        scored_cwe = []
        for w in self.cwe_weaknesses:
            s = score_item(w, text_lower)
            conf = round(min(1.0, max(0.0, s / 15.0)), 2)
            if conf >= eff_min_conf:
                scored_cwe.append((s, conf, w))
        scored_cwe.sort(key=lambda x: x[0], reverse=True)

        # Build output with justifications, extracting top 3-5 relevant controls
        output = {}
        for framework, scored_items in [
            ("nist", scored_nist),
            ("mitre", scored_mitre),
            ("capec", scored_capec),
            ("cwe", scored_cwe),
        ]:
            top_items = []
            for s, conf, raw_item in scored_items[:5]:
                item_dict = dict(raw_item)
                item_dict["confidence"] = conf
                item_dict["provenance"] = f"heuristic_match(score={s})"
                item_dict["mapping_provenance"] = "heuristic"
                justification = self._generate_justification(
                    framework, item_dict, text
                )
                item_dict["justification"] = justification
                item_dict["rationale"] = justification
                item_dict["status"] = "candidate"
                item_dict["mapping_type"] = "candidate"
                top_items.append(item_dict)
            output[framework] = top_items

        return output

    def get_semantic_controls(
        self,
        text: str,
        embedding_func=None,
        reranker=None,
        min_confidence: Optional[float] = None,
    ) -> Dict[str, List[Dict[str, Any]]]:
        """
        Retrieves highly relevant controls using dense semantic similarity vectors, with optional cross-encoder reranking.

        Uses the provided embedding function to project the search query into a vector space and compares
        it against the pre-computed framework vectors using cosine similarity. This allows for conceptual
        matches even when there is zero strict keyword overlap.

        If a cross-encoder reranker is provided, it re-evaluates the top candidate pairs to improve ranking accuracy,
        mitigating the limitations of pure bi-encoder cosine similarity.

        Args:
            text (str): The search query text (e.g., a vulnerability description).
            embedding_func (Any, optional): The embedding model wrapper providing `embed_query` and `embed_documents`.
                If missing, falls back to the keyword-based `get_relevant_controls`.
            reranker (Any, optional): A cross-encoder reranking model providing a `predict` method.

        Returns:
            Dict[str, List[Dict[str, Any]]]: A dictionary grouping the top relevant findings by framework type.

        Raises:
            None
        """
        eff_min_conf = (
            self.DEFAULT_MIN_CONFIDENCE if min_confidence is None else min_confidence
        )
        if not embedding_func:
            # Fallback to lexical search if embeddings are not available
            return self.get_relevant_controls(text, min_confidence=eff_min_conf)

        # Helper to compute cosine similarity
        def cosine_similarity(v1, v2):
            """
            Computes the cosine similarity between two vectors.

            Defensively handles missing/malformed vectors (e.g. ``None`` placeholders
            left behind when an embedding backend returns fewer vectors than requested,
            or a misconfigured/mocked embedding function). Such inputs are treated as
            zero relevance rather than raising, so a single bad embedding can never
            take down report generation for every finding.

            Args:
                v1 (List[float]): The first vector.
                v2 (List[float]): The second vector.

            Returns:
                float: The cosine similarity score, ranging from -1.0 to 1.0, or 0 if
                    either vector is missing/empty, has a zero norm, or is malformed.

            Raises:
                None
            """
            if not v1 or not v2:
                return 0
            try:
                dot_product = sum(a * b for a, b in zip(v1, v2))
                norm_a = sum(a * a for a in v1) ** 0.5
                norm_b = sum(b * b for b in v2) ** 0.5
                return dot_product / (norm_a * norm_b) if norm_a and norm_b else 0
            except (TypeError, ValueError) as e:
                logger.debug(f"Cosine similarity skipped for malformed vector: {e}")
                return 0

        # Embed the query
        query_vec = embedding_func.embed_query(text)

        results: dict[str, list[dict[str, typing.Any]]] = {}

        # CACHING LOGIC with version validation
        cache_dir = os.path.join(self.data_dir, "cache")
        if not os.path.exists(cache_dir):
            os.makedirs(cache_dir, exist_ok=True)

        cache_file = os.path.join(cache_dir, "compliance_embeddings.json")
        version_file = os.path.join(cache_dir, "cache_version.txt")
        cached_embeddings = {}

        # Validate cache version
        current_version = self._get_data_version()

        if os.path.exists(cache_file) and os.path.exists(version_file):
            try:
                with open(version_file, "r", encoding="utf-8") as f:
                    cached_version = f.read().strip()

                if cached_version == current_version:
                    with open(cache_file, "r", encoding="utf-8") as f:
                        cached_embeddings = json.load(f)
                    logger.debug("Using valid embeddings cache")
                else:
                    logger.info("Cache version mismatch, will regenerate embeddings")
            except Exception as e:
                logger.warning(f"Failed to load compliance cache: {e}")
                # Corrupted cache, will regenerate

        cache_updated = False
        total_new_embeddings = 0

        for name, data in [
            ("nist", self.nist_controls),
            ("mitre", self.mitre_techniques),
            ("capec", self.capec_patterns),
            ("cwe", self.cwe_weaknesses),
        ]:
            # Optimization: Score all items if dataset is small (< 10k items), which it is.
            # Removing keyword pre-filtering to allow true semantic search (finding
            # items with NO keyword overlap).

            candidates = data
            if not candidates:
                results[name] = []
                continue

            # Check cache for candidates
            candidate_vecs = []
            texts_to_embed = []
            indices_to_embed = []

            for i, cand in enumerate(candidates):
                cand_id = cand.get("id")
                if cand_id in cached_embeddings:
                    self.cache_stats["hits"] = self.cache_stats.get("hits", 0) + 1
                    candidate_vecs.append(cached_embeddings[cand_id])
                else:
                    # Need to embed
                    self.cache_stats["misses"] = self.cache_stats.get("misses", 0) + 1
                    text_content = (
                        cand.get("title", cand.get("name", ""))
                        + " "
                        + cand.get("description", "")
                    )
                    texts_to_embed.append(text_content)
                    indices_to_embed.append(i)
                    candidate_vecs.append(None)  # Placeholder

            if texts_to_embed:
                new_vecs = embedding_func.embed_documents(texts_to_embed) or []
                if len(new_vecs) != len(texts_to_embed):
                    logger.warning(
                        f"embed_documents returned {len(new_vecs)} vectors for "
                        f"{len(texts_to_embed)} requested texts ({name}); "
                        "unmatched candidates will be scored as zero relevance."
                    )
                for idx, vec in zip(indices_to_embed, new_vecs):
                    candidate_vecs[idx] = vec
                    # Update cache
                    cand_id = candidates[idx].get("id")
                    cached_embeddings[cand_id] = vec
                cache_updated = True
                total_new_embeddings += len(new_vecs)

            reranked = []
            for i, cand in enumerate(candidates):
                score = cosine_similarity(query_vec, candidate_vecs[i])
                reranked.append((score, cand))

            # Initial ranking by cosine similarity
            reranked.sort(
                key=lambda x: x[0],
                reverse=True,
            )
            top_candidates = [x[1] for x in reranked[:20]]

            # Advanced RAG: Cross-encoder Reranking Phase
            # Rerankers assess the (Query, Document) pair together rather than comparing pre-computed vectors,
            # providing much higher accuracy at the cost of latency. We only rerank
            # the top few candidates.
            if reranker is not None and top_candidates:
                try:
                    pairs = [
                        (
                            text,
                            cand.get("title", cand.get("name", ""))
                            + " "
                            + cand.get("description", ""),
                        )
                        for cand in top_candidates
                    ]
                    scores = reranker.predict(pairs)
                    reranked_with_scores = list(zip(top_candidates, scores))
                    # Sort candidates by the refined cross-encoder score
                    reranked_with_scores.sort(key=lambda x: float(x[1]), reverse=True)
                    results[name] = [x[0] for x in reranked_with_scores[:5]]
                except Exception as e:
                    logger.warning(
                        f"Reranking failed for {name}, falling back to vector score: {e}"
                    )
                    results[name] = top_candidates[:5]
            else:
                results[name] = top_candidates[:5]

        # Attach justifications and ensure structured output
        for name in ["nist", "mitre", "capec", "cwe"]:
            formatted_list = []
            for raw_item in results.get(name, []):
                item_dict = dict(raw_item)
                if "justification" not in item_dict:
                    item_dict["justification"] = self._generate_justification(
                        name, item_dict, text
                    )
                formatted_list.append(item_dict)
            results[name] = formatted_list

        if cache_updated:
            try:
                with open(cache_file, "w", encoding="utf-8") as f:
                    json.dump(cached_embeddings, f)
                # Update version file
                with open(version_file, "w", encoding="utf-8") as f:
                    f.write(current_version)
                logger.debug(
                    f"Updated embeddings cache with {total_new_embeddings} new entries"
                )
            except Exception as e:
                logger.warning(f"Failed to save compliance cache: {e}")

        return results

    def format_compliance_context(
        self, relevant_data: Dict[str, List[Dict[str, Any]]]
    ) -> str:
        """
        Formats the relevant data into a string for the LLM prompt.

        Args:
            relevant_data (Dict[str, List[Dict[str, Any]]]): Dictionary of relevant items from get_relevant_controls.

        Returns:
            str: Formatted string containing suggested controls/techniques grouped by framework with justifications.

        Raises:
            None
        """
        context = []

        if relevant_data.get("nist"):
            context.append("SUGGESTED NIST 800-53 CONTROLS:")
            for c in relevant_data["nist"]:
                justification = c.get("justification", "")
                if justification:
                    context.append(f"- {c['id']}: {c['title']} - Justification: {justification}")
                else:
                    context.append(f"- {c['id']}: {c['title']}")

        if relevant_data.get("mitre"):
            context.append("\nSUGGESTED MITRE ATT&CK TECHNIQUES:")
            for t in relevant_data["mitre"]:
                justification = t.get("justification", "")
                if justification:
                    context.append(f"- {t['id']}: {t['name']} - Justification: {justification}")
                else:
                    context.append(f"- {t['id']}: {t['name']}")

        if relevant_data.get("capec"):
            context.append("\nSUGGESTED CAPEC PATTERNS:")
            for p in relevant_data["capec"]:
                justification = p.get("justification", "")
                if justification:
                    context.append(f"- {p['id']}: {p['name']} - Justification: {justification}")
                else:
                    context.append(f"- {p['id']}: {p['name']}")

        if relevant_data.get("cwe"):
            context.append("\nSUGGESTED CWE WEAKNESSES:")
            for w in relevant_data["cwe"]:
                justification = w.get("justification", "")
                if justification:
                    context.append(f"- {w['id']}: {w['name']} - Justification: {justification}")
                else:
                    context.append(f"- {w['id']}: {w['name']}")

        return "\n".join(context)

    def validate_code(self, framework: str, code: str) -> bool:
        """
        Validates if a specific code exists in the loaded dataset.

        Args:
            framework (str): Framework identifier ('nist', 'mitre', 'capec', 'cwe').
            code (str): The code/ID to validate (case-insensitive).

        Returns:
            bool: True if the code exists in the specified framework, False otherwise.

        Raises:
            None
        """
        code = code.strip().upper()
        if framework == "nist":
            return any(c["id"].upper() == code for c in self.nist_controls)
        elif framework == "mitre":
            return any(t["id"].upper() == code for t in self.mitre_techniques)
        elif framework == "capec":
            return any(p["id"].upper() == code for p in self.capec_patterns)
        elif framework == "cwe":
            return any(w["id"].upper() == code for w in self.cwe_weaknesses)
        return False

    def get_cache_stats(self) -> Dict[str, Any]:
        """
        Returns cache performance statistics.

        Args:
            None

        Returns:
            Dict[str, Any]: Dictionary with cache hits, misses, hit rate, and other metrics.

        Raises:
            None
        """
        hits = self.cache_stats.get("hits", 0)
        misses = self.cache_stats.get("misses", 0)
        total = hits + misses
        hit_rate = (hits / total * 100) if total > 0 else 0

        return {
            "hits": hits,
            "misses": misses,
            "total_queries": total,
            "hit_rate_percent": round(hit_rate, 2),
            "precomputed": self.cache_stats["precomputed"],
            "cache_version": self.cache_stats["version"],
        }

    def reset_cache_stats(self) -> None:
        """
        Resets cache statistics counters.

        Clears hits and misses counters. Does not affect the cache content itself.

        Args:
            None

        Returns:
            None

        Raises:
            None
        """
        self.cache_stats["hits"] = 0
        self.cache_stats["misses"] = 0

    def _empty_compliance_result(self) -> Dict[str, Any]:
        """Returns structured payload representing an empty compliance state."""
        return {
            "has_data": False,
            "total_tested": 0,
            "passing_count": 0,
            "coverage": 0.0,
            "nist_score": 0,
            "nist_passing": 0,
            "nist_total": 0,
            "iso_score": None,
            "iso_status": "Not Assessed",
            "iso_assessed": False,
            "iso_passing": 0,
            "iso_total": 0,
            "iso_message": "Not Assessed: No dedicated ISO 27001 source evidence dataset available",
            "soc2_score": None,
            "soc2_status": "Not Assessed",
            "soc2_assessed": False,
            "soc2_passing": 0,
            "soc2_total": 0,
            "soc2_message": "Not Assessed: No dedicated SOC 2 source evidence dataset available",
            "candidate_mappings": [],
            "tested_controls": [],
            "passing_controls": [],
            "failing_controls": [],
            "failing_families": [],
            "unmapped_findings": [],
        }

    def calculate_compliance_scores(
        self, findings: Any, min_confidence: Optional[float] = None
    ) -> Dict[str, Any]:
        """Calculates evidence-based compliance coverage and alignment scores.

        Derives compliance metrics from actual findings and mapped controls in ComplianceEngine.
        Coverage formula: (Mapped Passing Controls / Total Tested Controls) * 100.
        Separates candidate mappings, tested controls, passing controls, and unmapped findings.
        Does not use automatic fallback to RA-5 for unmapped findings.
        Does not alias NIST families to ISO 27001 / SOC 2; reports 'Not Assessed' when
        no dedicated ISO/SOC evidence dataset exists.

        Args:
            findings (Any): Can be a pandas DataFrame, list of dicts, or list of tuples.
                Finding attributes evaluated: finding text, status ('Tested', 'Exploited',
                'Blocked', 'Remediated'), and severity.
            min_confidence (Optional[float]): Minimum relevance/confidence threshold.
                Defaults to DEFAULT_MIN_CONFIDENCE (0.40).

        Returns:
            Dict[str, Any]: Evidence-based compliance score breakdown.
        """
        if findings is None:
            return self._empty_compliance_result()

        records = []
        if isinstance(findings, pd.DataFrame):
            if findings.empty:
                return self._empty_compliance_result()
            for _, row in findings.iterrows():
                f_name = row.get("Finding") or row.get("finding") or ""
                status = row.get("Status") or row.get("status") or "Tested"
                sev = row.get("Severity") or row.get("severity") or "Medium"
                if str(f_name).strip():
                    records.append((str(f_name).strip(), str(status).strip(), str(sev).strip()))
        elif isinstance(findings, (list, tuple)):
            if not findings:
                return self._empty_compliance_result()
            for item in findings:
                if isinstance(item, dict):
                    f_name = item.get("Finding") or item.get("finding") or ""
                    status = item.get("Status") or item.get("status") or "Tested"
                    sev = item.get("Severity") or item.get("severity") or "Medium"
                elif isinstance(item, (list, tuple)) and len(item) >= 2:
                    f_name = item[0]
                    status = item[1]
                    sev = item[2] if len(item) > 2 else "Medium"
                elif isinstance(item, str):
                    f_name = item
                    status = "Tested"
                    sev = "Medium"
                else:
                    continue
                if str(f_name).strip():
                    records.append((str(f_name).strip(), str(status).strip(), str(sev).strip()))
        else:
            return self._empty_compliance_result()

        if not records:
            return self._empty_compliance_result()

        eff_min_conf = (
            self.DEFAULT_MIN_CONFIDENCE if min_confidence is None else min_confidence
        )

        candidate_mappings = []
        unmapped_findings = []
        control_status_map: Dict[str, list[bool]] = {}
        control_family_map: Dict[str, str] = {}

        for f_name, status, sev in records:
            status_clean = status.lower()
            is_passing = (
                status_clean in ["blocked", "remediated", "passed", "mitigated"]
                or "pass" in status_clean
                or "mitigat" in status_clean
            )

            relevant = self.get_relevant_controls(f_name, min_confidence=eff_min_conf)
            nist_items = relevant.get("nist", [])
            ctrl_ids = [
                str(c["id"]).strip().upper()
                for c in nist_items
                if isinstance(c, dict) and "id" in c
            ]

            if not ctrl_ids:
                # No automatic RA-5 fallback! Record as unmapped finding.
                unmapped_findings.append({
                    "finding": f_name,
                    "status": status,
                    "severity": sev,
                    "reason": f"No candidate controls met minimum confidence threshold ({eff_min_conf})",
                })
                continue

            for c in nist_items:
                c_id = str(c["id"]).strip().upper()
                family = c_id.split("-")[0].upper() if "-" in c_id else c_id[:2].upper()
                c_conf = c.get("confidence", 0.0)
                c_prov = c.get("provenance", "heuristic")
                c_rat = c.get("rationale", c.get("justification", ""))

                candidate_mappings.append({
                    "finding": f_name,
                    "control_id": c_id,
                    "control_title": c.get("title", ""),
                    "confidence": c_conf,
                    "provenance": c_prov,
                    "rationale": c_rat,
                    "mapping_type": "candidate",
                    "status": "passing" if is_passing else "failing",
                })

                if c_id not in control_status_map:
                    control_status_map[c_id] = []
                    control_family_map[c_id] = family
                control_status_map[c_id].append(is_passing)

        # Aggregate across controls: a control is passing only if ALL its associated findings are remediated/mitigated
        all_tested_controls = sorted(list(control_status_map.keys()))
        all_passing_controls = []
        all_failing_controls = []
        failing_families = set()

        for c_id, pass_list in control_status_map.items():
            if all(pass_list):
                all_passing_controls.append(c_id)
            else:
                all_failing_controls.append(c_id)
                failing_families.add(control_family_map[c_id])

        # Evidence dataset check for ISO 27001 and SOC 2
        iso_dataset_path = os.path.join(self.data_dir, "iso_27001.json")
        soc2_dataset_path = os.path.join(self.data_dir, "soc_2.json")
        has_iso = os.path.exists(iso_dataset_path)
        has_soc2 = os.path.exists(soc2_dataset_path)

        total_tested = len(all_tested_controls)
        passing_count = len(all_passing_controls)
        coverage = round((passing_count / total_tested * 100.0), 1) if total_tested > 0 else 0.0

        nist_total = total_tested
        nist_passing_cnt = passing_count
        nist_score = int(round((nist_passing_cnt / nist_total) * 100)) if nist_total > 0 else 0

        return {
            "has_data": total_tested > 0 or len(unmapped_findings) > 0,
            "total_tested": total_tested,
            "passing_count": passing_count,
            "coverage": coverage,
            "nist_score": max(0, min(100, nist_score)),
            "nist_passing": nist_passing_cnt,
            "nist_total": nist_total,
            "iso_assessed": has_iso,
            "iso_status": "Assessed" if has_iso else "Not Assessed",
            "iso_score": 0 if has_iso else None,
            "iso_passing": 0,
            "iso_total": 0,
            "iso_message": "" if has_iso else "Not Assessed: No dedicated ISO 27001 source evidence dataset available",
            "soc2_assessed": has_soc2,
            "soc2_status": "Assessed" if has_soc2 else "Not Assessed",
            "soc2_score": 0 if has_soc2 else None,
            "soc2_passing": 0,
            "soc2_total": 0,
            "soc2_message": "" if has_soc2 else "Not Assessed: No dedicated SOC 2 source evidence dataset available",
            "candidate_mappings": candidate_mappings,
            "tested_controls": all_tested_controls,
            "passing_controls": all_passing_controls,
            "failing_controls": all_failing_controls,
            "failing_families": sorted(list(failing_families)),
            "unmapped_findings": unmapped_findings,
        }
