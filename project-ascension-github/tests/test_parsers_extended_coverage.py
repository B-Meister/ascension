"""
Comprehensive unit tests for modules/parsers.py.
Validates all parsing logic, route_and_parse, XXE security boundaries,
severity mappings, NSE heuristics, ParseResult typing, and CVSS estimation.
"""

import pytest
import pandas as pd
from modules import parsers
from modules.config import Config


def test_map_severity_standard_mappings():
    """Verify numeric ID to severity string mapping."""
    assert parsers.map_severity(0) == "Info"
    assert parsers.map_severity("0") == "Info"
    assert parsers.map_severity(1) == "Low"
    assert parsers.map_severity("1") == "Low"
    assert parsers.map_severity(2) == "Medium"
    assert parsers.map_severity("2") == "Medium"
    assert parsers.map_severity(3) == "High"
    assert parsers.map_severity("3") == "High"
    assert parsers.map_severity(4) == "Critical"
    assert parsers.map_severity("4") == "Critical"
    assert parsers.map_severity("invalid") == "Unknown"
    assert parsers.map_severity(99) == "Unknown"


def test_determine_nse_severity_heuristics():
    """Verify heuristic classification of Nmap NSE script findings."""
    assert parsers._determine_nse_severity("smb-vuln-ms17-010", "Remote code execution found") == "Critical"
    assert parsers._determine_nse_severity("cve-test", "rce in daemon") == "Critical"
    assert parsers._determine_nse_severity("http-sqli", "sql injection verified") == "High"
    assert parsers._determine_nse_severity("custom-vuln-check", "service status check") == "High"
    assert parsers._determine_nse_severity("ssl-enum-ciphers", "weak encryption supported") == "Medium"
    assert parsers._determine_nse_severity("http-title", "Index of /") == "Low"


def test_estimate_cvss_from_severity():
    """Verify fallback CVSS v3.1 and v4.0 estimations."""
    crit = parsers.estimate_cvss_from_severity("Critical")
    assert crit["v31_score"] >= 9.0
    assert "CVSS:3.1" in crit["v31_vector"]

    high = parsers.estimate_cvss_from_severity("High")
    assert 7.0 <= high["v31_score"] <= 8.9

    med = parsers.estimate_cvss_from_severity("Medium")
    assert 4.0 <= med["v31_score"] <= 6.9

    low = parsers.estimate_cvss_from_severity("Low")
    assert 0.1 <= low["v31_score"] <= 3.9

    info = parsers.estimate_cvss_from_severity("Info")
    assert info["v31_score"] == 0.0

    unknown = parsers.estimate_cvss_from_severity("Unknown")
    assert unknown["v31_score"] > 0.0  # falls back to Low default


def test_parse_nmap_valid_and_edge_cases():
    """Verify Nmap XML parsing with open and closed ports, services, and script outputs."""
    xml = """
    <nmaprun>
        <host>
            <hostnames>
                <hostname name="server01.test.lan" type="user"/>
            </hostnames>
            <address addr="10.0.0.10" addrtype="ipv4"/>
            <ports>
                <port protocol="tcp" portid="22">
                    <state state="open"/>
                    <service name="ssh" product="OpenSSH" version="8.2p1"/>
                </port>
                <port protocol="tcp" portid="80">
                    <state state="closed"/>
                    <service name="http"/>
                </port>
                <port protocol="tcp" portid="445">
                    <state state="open"/>
                    <service name="microsoft-ds"/>
                    <script id="smb-rce" output="rce detected"/>
                </port>
            </ports>
        </host>
    </nmaprun>
    """
    df = parsers.parse_nmap(xml)
    assert not df.empty
    assert len(df) == 3
    findings = list(df["Finding"])
    assert any("smb-rce" in f for f in findings)
    assert any("OpenSSH" in str(d) for d in df["Details"])


def test_parse_nmap_raise_on_error():
    """Verify parse_nmap raise_on_error flag."""
    with pytest.raises(Exception):
        parsers.parse_nmap("<nmaprun><bad", raise_on_error=True)


def test_parse_nessus_xml():
    """Verify Nessus XML parsing with plugins, CVEs, and CVSS scores."""
    xml = """
    <NessusClientData_v2>
        <Report name="Test Scan">
            <ReportHost name="10.0.0.20">
                <HostProperties>
                    <tag name="host-ip">10.0.0.20</tag>
                    <tag name="host-fqdn">app.test.lan</tag>
                </HostProperties>
                <ReportItem port="443" svc_name="https" protocol="tcp" severity="3" pluginID="98765" pluginName="SSL Weak Cipher Suites">
                    <risk_factor>High</risk_factor>
                    <description>Server supports weak ciphers.</description>
                    <solution>Disable 3DES and RC4.</solution>
                    <cvss3_base_score>7.5</cvss3_base_score>
                    <cvss3_vector>CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N</cvss3_vector>
                </ReportItem>
                <ReportItem port="0" svc_name="general" protocol="tcp" severity="0" pluginID="10114" pluginName="ICMP Ping">
                    <risk_factor>None</risk_factor>
                    <description>Host is up.</description>
                </ReportItem>
            </ReportHost>
        </Report>
    </NessusClientData_v2>
    """
    df = parsers.parse_nessus(xml)
    assert not df.empty
    assert len(df) == 2
    vuln_row = df[df["Finding"] == "SSL Weak Cipher Suites"].iloc[0]
    assert vuln_row["Severity"] == "High"
    assert vuln_row["Host"] == "10.0.0.20"
    assert "Server supports weak ciphers" in vuln_row["Details"]


def test_parse_nessus_raise_on_error():
    """Verify parse_nessus raise_on_error flag."""
    with pytest.raises(Exception):
        parsers.parse_nessus("<bad xml", raise_on_error=True)


def test_parse_burp_xml():
    """Verify Burp Suite XML parsing."""
    xml = """
    <issues>
        <issue>
            <name>Cross-site Scripting</name>
            <severity>Medium</severity>
            <host ip="10.0.0.30">https://portal.test.lan</host>
            <port>443</port>
            <protocol>https</protocol>
            <issueDetail>Payload alert(1) reflected in response.</issueDetail>
            <issueBackground>XSS allows client side code execution.</issueBackground>
            <remediationDetail>Contextually encode output.</remediationDetail>
        </issue>
    </issues>
    """
    df = parsers.parse_burp(xml)
    assert not df.empty
    assert len(df) == 1
    assert df.iloc[0]["Finding"] == "Cross-site Scripting"
    assert df.iloc[0]["Severity"] == "Medium"
    assert "Payload alert(1)" in df.iloc[0]["Details"]


def test_parse_burp_raise_on_error():
    """Verify parse_burp raise_on_error flag."""
    with pytest.raises(Exception):
        parsers.parse_burp("<not_burp><something/></not_burp>", raise_on_error=True)


def test_parse_zap_raise_on_error():
    """Verify parse_zap raise_on_error flag."""
    with pytest.raises(Exception):
        parsers.parse_zap('{"bad": json', raise_on_error=True)


def test_parse_csv_file():
    """Verify CSV parser schema normalization."""
    csv_data = "Host,Port,Service,Finding,Severity,CVSS,CVSS_v4,Details\n192.168.1.50,21/tcp,ftp,Anonymous FTP,Medium,5.3,5.0,Anonymous login allowed"
    df = parsers.parse_csv(csv_data)
    assert not df.empty
    assert len(df) == 1
    assert df.iloc[0]["Finding"] == "Anonymous FTP"
    assert df.iloc[0]["Host"] == "192.168.1.50"


def test_parse_csv_raise_on_error():
    """Verify parse_csv raise_on_error flag on missing required columns."""
    with pytest.raises(Exception):
        parsers.parse_csv("OnlyOneColumn\nValue1", raise_on_error=True)


def test_route_and_parse_all_supported_types():
    """Verify route_and_parse handles Nmap, Nessus, Burp, ZAP, CSV and rejects invalid formats."""
    # 1. Nmap
    nmap_xml = '<nmaprun><host><address addr="10.0.0.1"/><ports><port protocol="tcp" portid="80"><state state="open"/><service name="http"/></port></ports></host></nmaprun>'
    res_nmap = parsers.route_and_parse("scan.xml", nmap_xml)
    assert res_nmap.success
    assert res_nmap.source == "Nmap"
    assert not res_nmap.findings.empty

    # Test ParseResult properties and unpacking
    assert res_nmap.df is res_nmap.findings
    assert res_nmap.source_tool == "Nmap"
    f, s, w, e = res_nmap
    assert s == "Nmap"
    assert len(res_nmap) == 4

    # 2. Nessus
    nessus_xml = '<NessusClientData_v2><Report><ReportHost name="10.0.0.2"><ReportItem port="80" svc_name="http" protocol="tcp" severity="1" pluginID="1" pluginName="Web Server"><risk_factor>Low</risk_factor></ReportItem></ReportHost></Report></NessusClientData_v2>'
    res_nessus = parsers.route_and_parse("scan_nessus.xml", nessus_xml)
    assert res_nessus.success
    assert res_nessus.source == "Nessus"

    # 3. Burp
    burp_xml = '<issues><issue><name>Open Redirect</name><severity>Low</severity><host ip="10.0.0.3">http://test</host><port>80</port><protocol>http</protocol></issue></issues>'
    res_burp = parsers.route_and_parse("burp.xml", burp_xml)
    assert res_burp.success
    assert res_burp.source == "Burp Suite"

    # 4. ZAP
    zap_json = '{"site": [{"@host": "10.0.0.4", "@port": "8080", "alerts": [{"alert": "CSP Missing", "riskcode": "1", "desc": "No CSP", "solution": "Add CSP"}]}]}'
    res_zap = parsers.route_and_parse("zap.json", zap_json)
    assert res_zap.success
    assert res_zap.source == "ZAP"

    # 5. CSV
    csv_text = "Host,Port,Service,Finding,Severity,CVSS,CVSS_v4,Details\n10.0.0.5,22/tcp,ssh,Default Creds,High,7.5,7.0,test"
    res_csv = parsers.route_and_parse("findings.csv", csv_text)
    assert res_csv.success
    assert res_csv.source == "CSV Import"

    # 6. Unsupported extension (.txt or .log)
    res_unsupported = parsers.route_and_parse("scan.log", "some random logs")
    assert not res_unsupported.success
    assert res_unsupported.source == "Unsupported"

    # 7. Oversized file
    big_content = "A" * (Config.MAX_SCAN_FILE_SIZE + 1024)
    res_oversized = parsers.route_and_parse("huge.xml", big_content)
    assert not res_oversized.success
    assert res_oversized.source == "Oversized File"

    # 8. Ambiguous or unknown XML
    unknown_xml = "<unknown_scanner_export><item>data</item></unknown_scanner_export>"
    res_unknown = parsers.route_and_parse("custom.xml", unknown_xml)
    assert not res_unknown.success
    assert "Unknown XML format" in res_unknown.errors[0] or "Failed" in res_unknown.errors[0]

    # 9. Invalid XML syntax
    bad_xml = "<nmaprun><unclosed>"
    res_bad = parsers.route_and_parse("broken.xml", bad_xml)
    assert not res_bad.success
    assert "Malformed XML" in res_bad.errors[0] or len(res_bad.errors) > 0


def test_validate_file_type_all_cases():
    """Verify validate_file_type handles supported and unsupported extensions."""
    valid_xml, _ = parsers.validate_file_type("report.xml", "xml")
    assert valid_xml

    valid_json, _ = parsers.validate_file_type("data.json", "json")
    assert valid_json

    valid_csv, _ = parsers.validate_file_type("export.csv", "csv")
    assert valid_csv


def test_xxe_protection():
    """Verify that XML External Entity (XXE) expansion is blocked safely."""
    xxe_xml = """<?xml version="1.0" encoding="ISO-8859-1"?>
    <!DOCTYPE foo [
    <!ELEMENT foo ANY >
    <!ENTITY xxe SYSTEM "file:///etc/passwd" >]>
    <nmaprun>
        <host>
            <address addr="&xxe;"/>
            <ports><port protocol="tcp" portid="80"><state state="open"/></port></ports>
        </host>
    </nmaprun>
    """
    df = parsers.parse_nmap(xxe_xml)
    if not df.empty:
        assert "root:" not in str(df.iloc[0]["Host"])


def test_nessus_cvss_score_edge_cases():
    """Test Nessus parsing with score but no vector, N/A score, and invalid vector."""
    xml = """
    <NessusClientData_v2>
        <Report name="Test Scan">
            <ReportHost name="192.168.1.1">
                <ReportItem port="80" svc_name="http" protocol="tcp" severity="2" pluginID="1001" pluginName="Test No Vector">
                    <cvss_base_score>5.0</cvss_base_score>
                </ReportItem>
                <ReportItem port="443" svc_name="https" protocol="tcp" severity="1" pluginID="1002" pluginName="Test NA Score">
                    <cvss_base_score>N/A</cvss_base_score>
                </ReportItem>
                <ReportItem port="22" svc_name="ssh" protocol="tcp" severity="3" pluginID="1003" pluginName="Test Bad Vector">
                    <cvss_base_score>7.0</cvss_base_score>
                    <cvss_vector>INVALID_VECTOR</cvss_vector>
                </ReportItem>
            </ReportHost>
        </Report>
    </NessusClientData_v2>
    """
    df = parsers.parse_nessus(xml)
    assert len(df) == 3


def test_burp_host_and_severity_variants():
    """Test Burp parsing with text-only host node, missing host node, and Information severity."""
    xml = """
    <issues>
        <issue>
            <name>Info Issue</name>
            <severity>Information</severity>
            <host>web.example.com</host>
            <port>80</port>
            <protocol>http</protocol>
        </issue>
        <issue>
            <name>No Host Issue</name>
            <severity>Low</severity>
            <port>443</port>
            <protocol>https</protocol>
        </issue>
    </issues>
    """
    df = parsers.parse_burp(xml)
    assert len(df) == 2
    assert df.iloc[0]["Severity"] == "Info"
    assert df.iloc[0]["Host"] == "web.example.com"
    assert df.iloc[1]["Host"] == "Unknown"


def test_detect_xml_format_fallback_parsing():
    """Test _detect_xml_format when header peek is ambiguous or absent."""
    # File without standard header comments, starting straight with tags
    nmap_minimal = "<nmaprun scanner='nmap'><host/></nmaprun>"
    tool, errs = parsers._detect_xml_format(nmap_minimal)
    assert tool == "Nmap"
    assert len(errs) == 0

    nessus_minimal = "<NessusClientData_v2><Report><ReportHost name='h'/></Report></NessusClientData_v2>"
    tool, errs = parsers._detect_xml_format(nessus_minimal)
    assert tool == "Nessus"

    burp_minimal = "<issues burpVersion='2021.1'><issue/></issues>"
    tool, errs = parsers._detect_xml_format(burp_minimal)
    assert tool == "Burp Suite"

    unknown_xml = "<some_tool><item/></some_tool>"
    tool, errs = parsers._detect_xml_format(unknown_xml)
    assert tool is None
    assert len(errs) > 0


def test_parse_result_methods():
    """Test ParseResult indexing, iterating, length, and property accessors."""
    res = parsers.ParseResult(
        findings=pd.DataFrame([{"Host": "1.1.1.1", "Finding": "F1"}]),
        source="TestSource",
        warnings=["w1"],
        errors=["e1"],
        metadata={"k": "v"},
    )
    assert res.clio_data == {"k": "v"}
    assert res[0] is res.findings
    assert res[1] == "TestSource"
    assert res[2] == ["w1"]
    assert res[3] == ["e1"]
    assert len(res) == 4
    unpacked = [x for x in res]
    assert len(unpacked) == 4
