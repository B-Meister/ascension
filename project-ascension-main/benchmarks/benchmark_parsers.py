"""Parser Performance Benchmarks.

This module is designed to evaluate the parsing performance and latency of the
various security tool ingestors. It measures how quickly the system can
deserialize and normalize raw XML and JSON outputs from popular vulnerability
scanners (Nmap, Nessus, Burp Suite, and OWASP ZAP). It also benchmarks the
computation speed of CVSS v3.1 score calculations.
"""

from typing import Dict

from benchmarks import BenchmarkRunner
from modules import parsers


def create_test_data() -> Dict[str, bytes]:
    """Generate mock scan data for various security tools to be used in parser benchmarks.

    Creates raw byte strings simulating the output of Nmap, Nessus, Burp Suite,
    and OWASP ZAP to accurately test the parsing performance of the application's
    data ingestion modules.

    Args:
        None: Takes no arguments.

    Returns:
        Dict[str, bytes]: A mapping of tool names to their corresponding mock raw scan data.

    Raises:
        Exception: Captures any encoding or generation errors.
    """

    # Small Nmap scan (1 host, 3 ports)
    nmap_small = b"""<?xml version="1.0"?>
<nmaprun>
    <host>
        <address addr="192.168.1.1" />
        <ports>
            <port protocol="tcp" portid="22">
                <state state="open" />
                <service name="ssh" product="OpenSSH" version="7.4" />
            </port>
            <port protocol="tcp" portid="80">
                <state state="open" />
                <service name="http" product="Apache" version="2.4.6" />
            </port>
            <port protocol="tcp" portid="443">
                <state state="open" />
                <service name="https" product="Apache" version="2.4.6" />
            </port>
        </ports>
    </host>
</nmaprun>"""

    # Medium Nessus scan (5 findings)
    nessus_medium = (
        b"""<?xml version="1.0"?>
<NessusClientData_v2>
    <Report name="Test Scan">"""
        + b"""
        <ReportHost name="192.168.1.100">
            <ReportItem port="22" svc_name="ssh" protocol="tcp" pluginID="10001" pluginName="SSH Server Detected" severity="0">
                <description>An SSH server is running.</description>
                <solution>N/A</solution>
                <plugin_output>SSH-2.0-OpenSSH_7.4</plugin_output>
            </ReportItem>
            <ReportItem port="80" svc_name="www" protocol="tcp" pluginID="10002" pluginName="Apache Server Detected" severity="1">
                <description>An Apache server is running.</description>
                <solution>Keep Apache updated.</solution>
                <cvss_base_score>5.0</cvss_base_score>
                <cvss_vector>CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L</cvss_vector>
            </ReportItem>
            <ReportItem port="443" svc_name="www" protocol="tcp" pluginID="10003" pluginName="SSL Certificate Expiring Soon" severity="2">
                <description>SSL certificate expires in 30 days.</description>
                <solution>Renew certificate.</solution>
                <cvss_base_score>7.5</cvss_base_score>
                <cvss_vector>CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N</cvss_vector>
            </ReportItem>
            <ReportItem port="3306" svc_name="mysql" protocol="tcp" pluginID="10004" pluginName="MySQL Remote Root Access" severity="3">
                <description>MySQL allows remote root access.</description>
                <solution>Disable remote root access.</solution>
                <cvss_base_score>9.8</cvss_base_score>
                <cvss_vector>CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H</cvss_vector>
            </ReportItem>
            <ReportItem port="21" svc_name="ftp" protocol="tcp" pluginID="10005" pluginName="Anonymous FTP Enabled" severity="3">
                <description>FTP allows anonymous access.</description>
                <solution>Disable anonymous FTP.</solution>
                <cvss_base_score>8.6</cvss_base_score>
                <cvss_vector>CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L</cvss_vector>
            </ReportItem>
        </ReportHost>
    </Report>
</NessusClientData_v2>"""
    )

    # Burp scan
    burp_scan = b"""<?xml version="1.0"?>
<issues burpVersion="2024.1" exportTime="Mon Jan 01 00:00:00 UTC 2024">
    <issue>
        <serialNumber>1234567890</serialNumber>
        <type>2097408</type>
        <name>SQL Injection</name>
        <host ip="192.168.1.100">https://example.com</host>
        <path><![CDATA[/api/users]]></path>
        <location><![CDATA[/api/users [id parameter]]]></location>
        <severity>High</severity>
        <confidence>Certain</confidence>
        <issueBackground><![CDATA[SQL injection vulnerabilities arise when user input is incorporated into SQL queries.]]></issueBackground>
        <remediationBackground><![CDATA[Use parameterized queries.]]></remediationBackground>
        <issueDetail><![CDATA[The id parameter appears to be vulnerable to SQL injection.]]></issueDetail>
    </issue>
    <issue>
        <serialNumber>1234567891</serialNumber>
        <type>2097152</type>
        <name>Cross-site scripting (reflected)</name>
        <host ip="192.168.1.100">https://example.com</host>
        <path><![CDATA[/search]]></path>
        <location><![CDATA[/search [query parameter]]]></location>
        <severity>High</severity>
        <confidence>Firm</confidence>
        <issueDetail><![CDATA[Reflected XSS in query parameter.]]></issueDetail>
    </issue>
</issues>"""

    # ZAP scan
    zap_scan = b"""{
    "site": [{
        "@name": "https://example.com",
        "@host": "example.com",
        "@port": "443",
        "@ssl": "true",
        "alerts": [{
            "pluginid": "40018",
            "alert": "SQL Injection",
            "name": "SQL Injection",
            "riskcode": "3",
            "confidence": "2",
            "riskdesc": "High (Medium)",
            "desc": "SQL injection may be possible.",
            "instances": [{
                "uri": "https://example.com/api/users",
                "method": "GET",
                "param": "id",
                "evidence": "' OR '1'='1"
            }],
            "solution": "Use prepared statements."
        },
        {
            "pluginid": "40012",
            "alert": "Cross Site Scripting (Reflected)",
            "name": "Cross Site Scripting (Reflected)",
            "riskcode": "3",
            "confidence": "2",
            "riskdesc": "High (Medium)",
            "desc": "XSS vulnerability detected.",
            "instances": [{
                "uri": "https://example.com/search",
                "method": "GET",
                "param": "q",
                "evidence": "<script>alert(1)</script>"
            }],
            "solution": "Encode output."
        }]
    }]
}"""

    return {
        "nmap_small": nmap_small,
        "nessus_medium": nessus_medium,
        "burp_scan": burp_scan,
        "zap_scan": zap_scan,
    }


def run_parser_benchmarks(iterations: int = 10) -> BenchmarkRunner:
    """Execute parsing performance benchmarks for all supported security tools.

    Generates test data for various tools and uses the benchmark runner to measure
    the time taken to parse XML and JSON outputs from Nmap, Nessus, Burp, and ZAP,
    as well as the time required to compute CVSS v3.1 scores.

    Args:
        iterations (int, optional): The number of times to execute each parsing task
            to calculate an average latency. Defaults to 10.

    Returns:
        BenchmarkRunner: The configured runner containing the executed parser benchmarks.

    Raises:
        Exception: Wraps any exceptions raised during parsing iterations.
    """
    runner = BenchmarkRunner(iterations=iterations)
    # Generate the mock in-memory payloads to simulate file I/O being already completed
    test_data = create_test_data()

    # Nmap benchmarks: Tests XML parsing of standard port/service scan data
    runner.benchmark(
        "Parsers",
        "Nmap XML (small - 1 host, 3 ports)",
        parsers.parse_nmap,
        test_data["nmap_small"],
    )

    # Nessus benchmarks: Tests XML parsing of vulnerability findings and plugin data
    runner.benchmark(
        "Parsers",
        "Nessus XML (medium - 5 findings)",
        parsers.parse_nessus,
        test_data["nessus_medium"],
    )

    # Burp benchmarks: Tests XML parsing of web application security issues
    runner.benchmark(
        "Parsers", "Burp XML (2 issues)", parsers.parse_burp, test_data["burp_scan"]
    )

    # ZAP benchmarks: Tests JSON parsing of DAST alerts
    runner.benchmark(
        "Parsers", "ZAP JSON (2 alerts)", parsers.parse_zap, test_data["zap_scan"]
    )

    # CVSS calculation benchmark: Tests the regex and mathematical operations
    # required to compute scores from raw vector strings.
    from modules.cvss_calculator import CVSSv31Calculator

    runner.benchmark(
        "Parsers",
        "CVSS v3.1 calculation",
        CVSSv31Calculator.parse_vector,
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    )

    return runner


if __name__ == "__main__":
    print("Running Parser Benchmarks...")
    print("=" * 80)
    runner = run_parser_benchmarks(iterations=20)
    runner.print_summary()
    runner.save_results("benchmarks/parser_results.json")
