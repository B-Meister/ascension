"""
Core Parsers Module for Project ASCENSION.

Provides secure, typed parsing infrastructure for processing and normalizing
outputs from supported security scanning tools:
- Nmap XML (with NSE script extraction)
- Nessus XML (with CVSS score & vector extraction)
- Burp Suite XML (web vulnerability exports)
- OWASP ZAP JSON (site alerts)
- Normalized CSV (well-defined schema)

Security Considerations:
- XML External Entity (XXE) Prevention: All XML parsing strictly utilizes
  lxml.etree configured with entity resolution, network access, and DTD loading disabled.
- Parser Input & Resource Limits: Max content size (Config.MAX_SCAN_FILE_SIZE) and
  max findings limits are enforced to prevent memory exhaustion and DoS.
- Safe Content Routing: Ambiguous inputs or unknown formats are rejected with
  clear errors rather than silently misrouted.
- Stable Finding Identity: Findings carry stable identity keys based on
  (Source, Host, Port, Service, Plugin_ID, Finding).
"""

from dataclasses import dataclass, field
import io
import json
from typing import Any, Dict, List, Optional, Tuple, Union

from lxml import etree
import pandas as pd

from modules.config import Config
from modules.cvss_calculator import (
    CVSSv31Calculator,
    CVSSv4Calculator,
)
from modules.logger import get_parser_logger
from modules.schema import (
    compute_finding_id,
    validate_scan_data,
)

logger = get_parser_logger()

try:
    import puremagic

    HAS_MAGIC = True
except ImportError:
    HAS_MAGIC = False

ALLOWED_MIME_TYPES = {
    "xml": ["application/xml", "text/xml"],
    "json": ["application/json", "text/json", "text/plain"],
    "pdf": ["application/pdf"],
    "txt": ["text/plain"],
    "csv": ["text/csv", "text/plain", "application/csv"],
}

SUPPORTED_SCANNER_TOOLS = {"Nmap", "Nessus", "Burp Suite", "ZAP", "CSV Import"}
SUPPORTED_EXTENSIONS = (".xml", ".json", ".csv")
MAX_FINDINGS_PER_FILE = 50000


@dataclass
class ParseResult:
    """Typed result returned by scan parsing operations."""

    findings: pd.DataFrame
    source: str
    warnings: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    success: bool = True
    metadata: Dict[str, Any] = field(default_factory=dict)

    @property
    def df(self) -> pd.DataFrame:
        """Alias for findings DataFrame."""
        return self.findings

    @property
    def source_tool(self) -> str:
        """Alias for source tool name."""
        return self.source

    @property
    def clio_data(self) -> Dict[str, Any]:
        """Alias for metadata dictionary."""
        return self.metadata

    def __iter__(self):
        """Allow 4-tuple unpacking: (findings, source, warnings, errors)."""
        return iter((self.findings, self.source, self.warnings, self.errors))

    def __getitem__(self, index: int) -> Any:
        return (self.findings, self.source, self.warnings, self.errors)[index]

    def __len__(self) -> int:
        return 4


def validate_file_type(file_path: str, expected_type: str) -> Tuple[bool, str]:
    """Validates file type using puremagic with fallback to extension check."""
    try:
        if HAS_MAGIC:
            try:
                mime_type = puremagic.from_file(file_path, mime=True)
            except (puremagic.PureError, ValueError, OSError):
                mime_type = None

            if mime_type:
                if expected_type == "xml":
                    return ("xml" in mime_type or "text" in mime_type), mime_type
                elif expected_type == "json":
                    return ("json" in mime_type or "text" in mime_type), mime_type
                elif expected_type == "csv":
                    return ("csv" in mime_type or "text" in mime_type or "excel" in mime_type), mime_type
                return True, mime_type

        import mimetypes

        mime_type, _ = mimetypes.guess_type(file_path)
        if mime_type:
            if expected_type == "xml":
                return ("xml" in mime_type), mime_type
            elif expected_type == "json":
                return ("json" in mime_type), mime_type
            elif expected_type == "csv":
                return ("csv" in mime_type or "text" in mime_type or "excel" in mime_type), mime_type

        if expected_type in ["xml", "json", "csv", "txt"]:
            return True, "text/plain"
        elif expected_type == "pdf":
            return False, "application/octet-stream"
        return False, "application/octet-stream"
    except Exception as e:
        logger.error(f"Error validating file type: {e}")
        return False, "application/octet-stream"


def _get_secure_parser() -> etree.XMLParser:
    """Returns a secure XML parser that prevents XXE attacks."""
    return etree.XMLParser(
        resolve_entities=False,
        no_network=True,
        dtd_validation=False,
        load_dtd=False,
        huge_tree=False,
    )


def _parse_xml(content: Union[bytes, str]) -> etree._Element:
    """Parses XML content securely using lxml with XXE protection."""
    parser = _get_secure_parser()
    if isinstance(content, str):
        content = content.encode("utf-8")
    return etree.fromstring(content, parser)


def safe_get_text(element: Any, child_name: str, default: str = "") -> str:
    """Safely extracts text from an XML child element."""
    if element is None:
        return default
    child = element.find(child_name)
    return child.text.strip() if child is not None and child.text else default


def estimate_cvss_from_severity(severity: str) -> Dict[str, Any]:
    """Estimates CVSS v3.1 and v4.0 scores based on severity level."""
    from modules.cvss_calculator import estimate_cvss_from_severity as _calc_est

    return _calc_est(severity)


def _determine_nse_severity(script_id: str, output: str) -> str:
    """Determines severity for Nmap NSE script findings based on heuristic keywords."""
    sev = "Low"
    script_id_lower = script_id.lower()
    output_lower = output.lower()
    heuristics = Config.PARSER_HEURISTICS

    if any(k in script_id_lower or k in output_lower for k in heuristics.get("Critical", [])):
        sev = "Critical"
    elif any(k in script_id_lower or k in output_lower for k in heuristics.get("High", [])):
        sev = "High"
    elif any(k in script_id_lower or k in output_lower for k in heuristics.get("Medium", [])):
        sev = "Medium"

    if "vuln" in script_id_lower and sev == "Low":
        sev = "High"
    return sev


def _to_str(content: Union[bytes, str]) -> str:
    """Decode bytes to str if needed, trying utf-8 then iso-8859-1."""
    if isinstance(content, bytes):
        try:
            return content.decode("utf-8")
        except UnicodeDecodeError:
            return content.decode("iso-8859-1", errors="replace")
    return content


def _empty_df() -> pd.DataFrame:
    """Return an empty validated DataFrame with standard columns."""
    df = pd.DataFrame(
        columns=[
            "Host",
            "Port",
            "Service",
            "Finding",
            "Severity",
            "CVSS",
            "CVSS_v4",
            "Details",
        ]
    )
    return validate_scan_data(df)


def _check_content_size(content: Union[bytes, str]) -> None:
    """Enforces parser resource limits on input content size."""
    size = len(content.encode("utf-8")) if isinstance(content, str) else len(content)
    max_size = getattr(Config, "MAX_SCAN_FILE_SIZE", 100 * 1024 * 1024)
    if size > max_size:
        raise ValueError(
            f"Input content size ({size / (1024 * 1024):.1f}MB) exceeds "
            f"maximum parser limit ({max_size / (1024 * 1024):.0f}MB)."
        )


def parse_nmap(file_content: Union[bytes, str], raise_on_error: bool = False) -> pd.DataFrame:
    """Parses Nmap XML output with NSE Script extraction."""
    try:
        _check_content_size(file_content)
        root = _parse_xml(file_content)
        if root.tag != "nmaprun":
            raise ValueError(f"Root tag <{root.tag}> is not <nmaprun>.")

        data: List[Dict[str, Any]] = []
        for host in root.findall("host"):
            ip_addr = "Unknown"
            address = host.find("address")
            if address is not None:
                addr_val = address.get("addr")
                ip_addr = str(addr_val) if addr_val is not None else "Unknown"

            ports = host.find("ports")
            if ports is not None:
                for port in ports.findall("port"):
                    if len(data) >= MAX_FINDINGS_PER_FILE:
                        break
                    port_id = port.get("portid") or "unknown"
                    protocol = port.get("protocol") or "tcp"

                    state_elem = port.find("state")
                    state = state_elem.get("state") if state_elem is not None else "unknown"

                    service = port.find("service")
                    service_name = service.get("name") if service is not None else "unknown"

                    if state == "open":
                        finding_name = f"Open Port: {service_name}"
                        port_str = f"{port_id}/{protocol}"
                        item_dict = {
                            "Host": ip_addr,
                            "Port": port_str,
                            "Service": service_name,
                            "Finding": finding_name,
                            "Severity": "Info",
                            "CVSS": "0.0",
                            "CVSS_v4": "0.0",
                            "Details": f"Product: {service.get('product', 'Unknown') if service is not None else 'Unknown'}",
                            "Source": "Nmap",
                            "Plugin_ID": f"port-{port_id}",
                        }
                        item_dict["Finding_ID"] = compute_finding_id(item_dict)
                        data.append(item_dict)

                    for script in port.findall("script"):
                        if len(data) >= MAX_FINDINGS_PER_FILE:
                            break
                        script_id = script.get("id") or "unknown"
                        output = script.get("output") or ""
                        sev = _determine_nse_severity(str(script_id), output)
                        cvss_data = estimate_cvss_from_severity(sev)

                        finding_name = f"NSE: {script_id}"
                        port_str = f"{port_id}/{protocol}"
                        item_dict = {
                            "Host": ip_addr,
                            "Port": port_str,
                            "Service": service_name,
                            "Finding": finding_name,
                            "Severity": sev,
                            "CVSS": str(cvss_data.get("v31_score", "0.0")),
                            "CVSS_v4": str(cvss_data.get("v40_score", "0.0")),
                            "Details": output[: Config.MAX_DETAIL_LEN],
                            "Source": "Nmap",
                            "Plugin_ID": str(script_id),
                        }
                        item_dict["Finding_ID"] = compute_finding_id(item_dict)
                        data.append(item_dict)

        df = pd.DataFrame(data)
        return validate_scan_data(df)

    except Exception as e:
        logger.error(f"Nmap Parse Error: {e}")
        if raise_on_error:
            raise
        return _empty_df()


def map_severity(severity_id: str) -> str:
    """Maps Nessus severity ID to a standard severity string."""
    mapping = {
        "0": "Info",
        "1": "Low",
        "2": "Medium",
        "3": "High",
        "4": "Critical",
    }
    return mapping.get(str(severity_id), "Unknown")


def parse_nessus(file_content: Union[bytes, str], raise_on_error: bool = False) -> pd.DataFrame:
    """Parses Nessus XML export with CVSS & Vector Extraction."""
    try:
        _check_content_size(file_content)
        root = _parse_xml(file_content)
        if root.tag not in ("NessusClientData", "NessusClientData_v2") and root.find("./Report/ReportHost") is None:
            raise ValueError(f"Root element <{root.tag}> is not a valid Nessus report.")

        data: List[Dict[str, Any]] = []
        for report_host in root.findall("./Report/ReportHost"):
            host_name = report_host.get("name") or "Unknown"

            for item in report_host.findall("ReportItem"):
                if len(data) >= MAX_FINDINGS_PER_FILE:
                    break
                severity_id = item.get("severity") or "0"
                plugin_id = item.get("pluginID") or ""
                plugin_name = item.get("pluginName") or "Unknown Vulnerability"
                port = item.get("port") or "0"
                svc_name = item.get("svc_name") or "unknown"
                severity = map_severity(severity_id)

                cvss = item.find("cvss_base_score")
                cvss_score = cvss.text.strip() if cvss is not None and cvss.text else ""
                cvss_vec = item.find("cvss_vector")
                cvss_vector = cvss_vec.text.strip() if cvss_vec is not None and cvss_vec.text else ""

                if cvss_score and cvss_score not in ["N/A", "TBD", ""]:
                    try:
                        if cvss_vector:
                            v31_metrics = CVSSv31Calculator.parse_vector(cvss_vector)
                            if v31_metrics:
                                v4_metrics = CVSSv4Calculator.estimate_from_v31(v31_metrics)
                                v40_score, _, v40_vector = CVSSv4Calculator.calculate(v4_metrics)
                            else:
                                cvss_data = estimate_cvss_from_severity(severity)
                                v40_score = cvss_data["v40_score"]
                                v40_vector = cvss_data["v40_vector"]
                        else:
                            cvss_data = estimate_cvss_from_severity(severity)
                            v40_score = cvss_data["v40_score"]
                            v40_vector = cvss_data["v40_vector"]
                    except Exception:
                        cvss_data = estimate_cvss_from_severity(severity)
                        v40_score = cvss_data["v40_score"]
                        v40_vector = cvss_data["v40_vector"]
                else:
                    cvss_data = estimate_cvss_from_severity(severity)
                    cvss_score = str(cvss_data["v31_score"])
                    v40_score = cvss_data["v40_score"]
                    v40_vector = cvss_data["v40_vector"]

                plugin_output = item.find("plugin_output")
                desc = item.find("description")
                raw_details = (
                    (plugin_output.text if plugin_output is not None and plugin_output.text else "")
                    or (desc.text if desc is not None and desc.text else "")
                )

                full_details = (
                    f"CVSS v3.1 Vector: {cvss_vector}\nCVSS v4.0 Vector: {v40_vector}\n\n"
                    f"Technical Output:\n{raw_details[: Config.PARSER_CONTEXT_MAX_CHARS]}"
                )

                item_dict = {
                    "Host": host_name,
                    "Port": port,
                    "Service": svc_name,
                    "Finding": plugin_name,
                    "Severity": severity,
                    "CVSS": cvss_score,
                    "CVSS_v4": str(v40_score),
                    "Details": full_details,
                    "Source": "Nessus",
                    "Plugin_ID": plugin_id,
                }
                item_dict["Finding_ID"] = compute_finding_id(item_dict)
                data.append(item_dict)

        df = pd.DataFrame(data)
        return validate_scan_data(df)

    except Exception as e:
        logger.error(f"Nessus Parse Error: {e}")
        if raise_on_error:
            raise
        return _empty_df()


def parse_burp(file_content: Union[bytes, str], raise_on_error: bool = False) -> pd.DataFrame:
    """Parses Burp Suite XML export."""
    try:
        _check_content_size(file_content)
        root = _parse_xml(file_content)
        if root.tag != "issues" and root.find("issue") is None:
            raise ValueError(f"Root element <{root.tag}> is not a valid Burp issues report.")

        data: List[Dict[str, Any]] = []
        for issue in root.findall("issue"):
            if len(data) >= MAX_FINDINGS_PER_FILE:
                break
            name = safe_get_text(issue, "name", "Unknown Issue")
            severity = safe_get_text(issue, "severity", "Info")

            host_node = issue.find("host")
            host = host_node.get("ip") if host_node is not None else None
            if not host and host_node is not None:
                host = host_node.text or "Unknown"
            elif not host:
                host = "Unknown"

            port = safe_get_text(issue, "port", "80")
            protocol = safe_get_text(issue, "protocol", "http")
            detail = safe_get_text(issue, "issueDetail", "No details provided.")
            type_id = safe_get_text(issue, "type", safe_get_text(issue, "serialNumber", ""))

            if severity == "Information":
                severity = "Info"

            cvss_data = estimate_cvss_from_severity(severity)

            item_dict = {
                "Host": host,
                "Port": f"{port}/{protocol}",
                "Service": protocol,
                "Finding": name,
                "Severity": severity,
                "CVSS": str(cvss_data["v31_score"]),
                "CVSS_v4": str(cvss_data["v40_score"]),
                "Details": f"CVSS v3.1: {cvss_data['v31_vector']}\nCVSS v4.0: {cvss_data['v40_vector']}\n\n{detail}",
                "Source": "Burp Suite",
                "Plugin_ID": type_id,
            }
            item_dict["Finding_ID"] = compute_finding_id(item_dict)
            data.append(item_dict)

        df = pd.DataFrame(data)
        return validate_scan_data(df)

    except Exception as e:
        logger.error(f"Burp Parse Error: {e}")
        if raise_on_error:
            raise
        return _empty_df()


def parse_zap(file_content: Union[bytes, str], raise_on_error: bool = False) -> pd.DataFrame:
    """Parses OWASP ZAP JSON export."""
    try:
        _check_content_size(file_content)
        text_content = _to_str(file_content)
        json_data = json.loads(text_content)
        if not isinstance(json_data, dict) or "site" not in json_data:
            raise ValueError("ZAP JSON export must contain a top-level 'site' attribute.")

        data: List[Dict[str, Any]] = []
        sites = json_data.get("site", [])
        if isinstance(sites, dict):
            sites = [sites]

        for site in sites:
            host = site.get("@host", "Unknown")
            port = site.get("@port", "Unknown")
            site_name = site.get("@name", "")
            service = "http"
            if "://" in site_name:
                service = site_name.split("://")[0]

            alerts = site.get("alerts", [])
            for alert in alerts:
                if len(data) >= MAX_FINDINGS_PER_FILE:
                    break
                name = alert.get("alert", alert.get("name", "Unknown Finding"))
                risk_code = alert.get("riskcode", "0")
                plugin_id = str(alert.get("pluginid") or alert.get("pluginId") or "")

                severity_map = {
                    "0": "Info",
                    "1": "Low",
                    "2": "Medium",
                    "3": "High",
                }
                risk_str = str(risk_code).strip()
                severity = severity_map.get(risk_str, "Low")
                try:
                    if int(risk_str) > 3:
                        severity = "Critical"
                except (ValueError, TypeError):
                    pass

                desc = alert.get("desc", "")
                solution = alert.get("solution", "")
                other = alert.get("other", "")

                cvss_data = estimate_cvss_from_severity(severity)
                full_details = (
                    f"CVSS v3.1: {cvss_data['v31_vector']}\nCVSS v4.0: {cvss_data['v40_vector']}\n\n"
                    f"Description:\n{desc}\n\nSolution:\n{solution}\n\nOther:\n{other}"
                )

                item_dict = {
                    "Host": host,
                    "Port": port,
                    "Service": service,
                    "Finding": name,
                    "Severity": severity,
                    "CVSS": str(cvss_data["v31_score"]),
                    "CVSS_v4": str(cvss_data["v40_score"]),
                    "Details": full_details,
                    "Source": "ZAP",
                    "Plugin_ID": plugin_id,
                }
                item_dict["Finding_ID"] = compute_finding_id(item_dict)
                data.append(item_dict)

        df = pd.DataFrame(data)
        return validate_scan_data(df)

    except Exception as e:
        logger.error(f"ZAP Parse Error: {e}")
        if raise_on_error:
            raise
        return _empty_df()


def parse_csv(file_content: Union[bytes, str], raise_on_error: bool = False) -> pd.DataFrame:
    """Parses normalized scan CSV export."""
    try:
        _check_content_size(file_content)
        text_content = _to_str(file_content)
        csv_df = pd.read_csv(io.StringIO(text_content))

        if csv_df.empty:
            return _empty_df()

        # Normalize column names case-insensitively
        std_columns = {
            "host": "Host",
            "port": "Port",
            "service": "Service",
            "finding": "Finding",
            "severity": "Severity",
            "cvss": "CVSS",
            "cvss_v4": "CVSS_v4",
            "details": "Details",
            "status": "Status",
            "source": "Source",
            "timestamp": "Timestamp",
            "phase": "Phase",
            "plugin_id": "Plugin_ID",
            "pluginid": "Plugin_ID",
        }
        col_rename = {}
        for c in csv_df.columns:
            clean = str(c).strip().lower()
            if clean in std_columns:
                col_rename[c] = std_columns[clean]

        if col_rename:
            csv_df = csv_df.rename(columns=col_rename)

        if "Host" not in csv_df.columns or "Finding" not in csv_df.columns:
            raise ValueError(
                "Normalized CSV requires at least 'Host' and 'Finding' columns."
            )

        if "Source" not in csv_df.columns:
            csv_df["Source"] = "CSV Import"
        if "Plugin_ID" not in csv_df.columns:
            csv_df["Plugin_ID"] = ""

        csv_df["Finding_ID"] = csv_df.apply(
            lambda r: compute_finding_id(r, default_source="CSV Import"), axis=1
        )

        return validate_scan_data(csv_df)

    except Exception as e:
        logger.error(f"CSV Parse Error: {e}")
        if raise_on_error:
            raise
        return _empty_df()


def _detect_xml_format(content: str) -> Tuple[Optional[str], List[str]]:
    """Analyzes XML content to determine specific scanner type without guessing.

    Returns:
        Tuple of (detected_format, errors).
    """
    matches = []
    content_peek = content[:5000].lower()

    if "<nmaprun" in content_peek:
        matches.append("Nmap")
    if "<nessusclientdata" in content_peek or ("<report " in content_peek and "<reporthost" in content_peek):
        matches.append("Nessus")
    if "<issues" in content_peek:
        matches.append("Burp Suite")

    if len(matches) > 1:
        return None, [f"Ambiguous XML input: matches multiple signatures ({', '.join(matches)})."]
    if len(matches) == 1:
        return matches[0], []

    # If no peek match, attempt secure parse to check root tag
    try:
        root = _parse_xml(content)
        tag = root.tag.lower()
        if tag == "nmaprun":
            return "Nmap", []
        if tag in ("nessusclientdata", "nessusclientdata_v2") or root.find("./Report/ReportHost") is not None:
            return "Nessus", []
        if tag == "issues" or "burpversion" in [k.lower() for k in root.attrib.keys()]:
            return "Burp Suite", []
        return None, [f"Unknown XML format with root <{root.tag}>. Expected Nmap, Nessus, or Burp XML."]
    except etree.XMLSyntaxError as e:
        return None, [f"Malformed XML file: {e}"]
    except Exception as e:
        return None, [f"Failed to inspect XML structure: {e}"]


def route_and_parse(
    filename: str, content: Union[bytes, str]
) -> ParseResult:
    """Routes parsing based on strict file extension and content validation.

    Does not silently route unknown XML to Nmap or unknown JSON dictionaries to ZAP.
    Rejects ambiguous or unsupported input with a typed ParseResult.

    Args:
        filename: Name of the uploaded file.
        content: Raw content of the file.

    Returns:
        ParseResult containing findings DataFrame, source name, warnings, and errors.
    """
    fname_lower = filename.lower()
    text_content = _to_str(content)

    # Size limit check
    try:
        _check_content_size(content)
    except ValueError as size_err:
        return ParseResult(
            findings=_empty_df(),
            source="Oversized File",
            errors=[str(size_err)],
            success=False,
        )

    # Extension check: reject unsupported formats explicitly
    ext = fname_lower.rsplit(".", 1)[-1] if "." in fname_lower else ""
    if ext in ("jsonl", "txt", "log", "pot"):
        return ParseResult(
            findings=_empty_df(),
            source="Unsupported",
            errors=[
                f"Unsupported format '.{ext}' for file '{filename}'. "
                f"Supported formats: Nmap XML, Nessus XML, Burp XML, ZAP JSON, and normalized CSV."
            ],
            success=False,
        )

    if not fname_lower.endswith(SUPPORTED_EXTENSIONS):
        return ParseResult(
            findings=_empty_df(),
            source="Unsupported",
            errors=[
                f"Unsupported file extension '.{ext}'. "
                f"Expected .xml, .json, or .csv."
            ],
            success=False,
        )

    # 1. XML Formats (Nmap, Nessus, Burp)
    if fname_lower.endswith(".xml"):
        tool, errors = _detect_xml_format(text_content)
        if not tool or errors:
            return ParseResult(
                findings=_empty_df(),
                source="Unknown XML",
                errors=errors or ["Unsupported or unrecognized XML scanner format."],
                success=False,
            )

        try:
            if tool == "Nmap":
                df = parse_nmap(text_content, raise_on_error=True)
            elif tool == "Nessus":
                df = parse_nessus(text_content, raise_on_error=True)
            elif tool == "Burp Suite":
                df = parse_burp(text_content, raise_on_error=True)
            else:
                return ParseResult(
                    findings=_empty_df(),
                    source="Unsupported",
                    errors=[f"Unsupported XML tool: {tool}"],
                    success=False,
                )

            return ParseResult(
                findings=df,
                source=tool,
                warnings=[] if not df.empty else [f"Valid {tool} XML scan file with 0 findings."],
                errors=[],
                success=True,
            )
        except etree.XMLSyntaxError as e:
            return ParseResult(
                findings=_empty_df(),
                source=tool,
                errors=[f"Malformed {tool} XML: {e}"],
                success=False,
            )
        except Exception as e:
            return ParseResult(
                findings=_empty_df(),
                source=tool,
                errors=[f"Error parsing {tool} scan: {e}"],
                success=False,
            )

    # 2. JSON Formats (OWASP ZAP)
    elif fname_lower.endswith(".json"):
        try:
            json_peek = json.loads(text_content)
        except Exception as e:
            return ParseResult(
                findings=_empty_df(),
                source="ZAP",
                errors=[f"Malformed JSON in scan file '{filename}': {e}"],
                success=False,
            )

        if not isinstance(json_peek, dict) or "site" not in json_peek:
            return ParseResult(
                findings=_empty_df(),
                source="Unknown JSON",
                errors=[
                    "Unknown or unsupported JSON format. "
                    "Expected OWASP ZAP JSON export containing 'site' alerts."
                ],
                success=False,
            )

        try:
            df = parse_zap(text_content, raise_on_error=True)
            return ParseResult(
                findings=df,
                source="ZAP",
                warnings=[] if not df.empty else ["Valid ZAP JSON scan with 0 findings."],
                errors=[],
                success=True,
            )
        except Exception as e:
            return ParseResult(
                findings=_empty_df(),
                source="ZAP",
                errors=[f"Error parsing ZAP JSON: {e}"],
                success=False,
            )

    # 3. CSV Formats (Normalized CSV)
    elif fname_lower.endswith(".csv"):
        try:
            df = parse_csv(text_content, raise_on_error=True)
            return ParseResult(
                findings=df,
                source="CSV Import",
                warnings=[] if not df.empty else ["Valid CSV scan file with 0 findings."],
                errors=[],
                success=True,
            )
        except ValueError as e:
            return ParseResult(
                findings=_empty_df(),
                source="Unknown CSV",
                errors=[f"CSV format error: {e}"],
                success=False,
            )
        except Exception as e:
            return ParseResult(
                findings=_empty_df(),
                source="CSV Import",
                errors=[f"Malformed CSV file: {e}"],
                success=False,
            )

    return ParseResult(
        findings=_empty_df(),
        source="Unknown",
        errors=["Unhandled file routing path."],
        success=False,
    )
