"""Test Parsers Module.

Provides comprehensive unit tests for various vulnerability scanner parsers
such as Nmap, Nessus, Burp Suite, and OWASP ZAP. These tests verify the
ability of each parser to accurately ingest XML and JSON outputs, properly
extract relevant security findings, and normalize them into a standardized
Pandas DataFrame format.

By validating both expected behaviors and boundary conditions (such as
malformed inputs or missing fields), this module ensures the reliability
and robustness of the data ingestion pipeline, which is critical for
downstream vulnerability analysis and reporting.
"""

import os
import unittest
from unittest.mock import MagicMock, patch

from modules import parsers


class TestNmapParser:
    """Test suite for the NmapParser component.

    What is tested: Expected behavior, boundary conditions, and error handling for parsing Nmap XML reports.
    Setup/Mocking: None.
    Assertions: Accurate extraction of open ports, services, and NSE script outputs.
    """

    def test_parse_nmap_open_port(self):
        """Verify that an open port entry is correctly parsed into a DataFrame.

        What is tested: Parsing of an open port entry from Nmap XML into a DataFrame.
        Setup/Mocking: Simulates standard Nmap XML output with a single host and one open TCP port.
        Assertions: Asserts parser identifies the host, constructs port string, and assigns 'Info' severity.
        """
        # Simulate Nmap XML output with a single open port
        xml_content = """
        <nmaprun>
            <host>
                <address addr="192.168.1.1"/>
                <ports>
                    <port protocol="tcp" portid="80">
                        <state state="open"/>
                        <service name="http" product="Apache"/>
                    </port>
                </ports>
            </host>
        </nmaprun>
        """
        df = parsers.parse_nmap(xml_content)

        assert not df.empty
        assert len(df) == 1
        assert df.iloc[0]["Host"] == "192.168.1.1"
        assert df.iloc[0]["Port"] == "80/tcp"
        assert df.iloc[0]["Service"] == "http"
        assert df.iloc[0]["Severity"] == "Info"

    def test_parse_nmap_script(self):
        """Verify that NSE script output is correctly parsed into a DataFrame finding.

        What is tested: Parsing of NSE script outputs into DataFrame findings.
        Setup/Mocking: Simulates Nmap XML with an open port and an NSE script vulnerability.
        Assertions: Asserts an additional finding row is created for the script output alongside the open port finding.
        """
        # Simulate Nmap XML output with an open port and an NSE script vulnerability
        xml_content = """
        <nmaprun>
            <host>
                <address addr="192.168.1.1"/>
                <ports>
                    <port protocol="tcp" portid="443">
                        <state state="open"/>
                        <script id="ssl-vuln-cve2014-0160" output="VULNERABLE"/>
                    </port>
                </ports>
            </host>
        </nmaprun>
        """
        df = parsers.parse_nmap(xml_content)

        assert not df.empty
        assert len(df) == 2  # Expecting one row for open port, one for script finding

        # Filter the DataFrame to isolate the NSE script finding
        script_row = df[df["Finding"].str.contains("NSE")].iloc[0]
        assert script_row["Severity"] == "High"
        assert "VULNERABLE" in script_row["Details"]

    def test_nmap_heuristics_critical(self):
        """Verify that critical vulnerabilities from NSE scripts map to Critical severity.

        What is tested: Heuristic mapping of critical NSE vulnerabilities to 'Critical' severity.
        Setup/Mocking: Provides mock NSE script execution indicating a system takeover vulnerability.
        Assertions: Validates the heuristic logic maps severe script outputs to 'Critical' severity level.
        """
        # Simulate Nmap XML output with a highly severe NSE script finding
        xml_content = """
        <nmaprun>
            <host>
                <address addr="10.0.0.1"/>
                <ports>
                    <port protocol="tcp" portid="22">
                        <state state="open"/>
                        <script id="ssh-rce-exploit" output="System takeover possible"/>
                    </port>
                </ports>
            </host>
        </nmaprun>
        """
        df = parsers.parse_nmap(xml_content)

        # Isolate the NSE script finding to check severity mapping
        script_row = df[df["Finding"].str.contains("NSE")].iloc[0]
        assert script_row["Severity"] == "Critical"

    def test_nmap_heuristics_high(self):
        """Verify that high vulnerabilities from NSE scripts map to High severity.

        What is tested: Heuristic mapping of high-risk NSE vulnerabilities to 'High' severity.
        Setup/Mocking: Simulates Nmap XML indicating an SQL injection vulnerability.
        Assertions: Checks the parser categorizes common high-risk vulnerabilities into the 'High' severity bucket.
        """
        # Simulate Nmap XML output indicating an SQL injection vulnerability
        xml_content = """
        <nmaprun>
            <host>
                <address addr="10.0.0.1"/>
                <ports>
                    <port protocol="tcp" portid="80">
                        <state state="open"/>
                        <script id="http-sql-injection" output="SQL Injection found"/>
                    </port>
                </ports>
            </host>
        </nmaprun>
        """
        df = parsers.parse_nmap(xml_content)

        # Isolate the NSE script finding to check severity mapping
        script_row = df[df["Finding"].str.contains("NSE")].iloc[0]
        assert script_row["Severity"] == "High"


class TestNessusParser:
    """Test suite for the NessusParser component.

    What is tested: Expected behavior, boundary conditions, and error handling for parsing Nessus XML reports.
    Setup/Mocking: None.
    Assertions: Validates CVSS scoring and severity mappings.
    """

    def test_parse_nessus(self):
        """Verify that Nessus vulnerabilities are parsed with correct CVSS handling.

        What is tested: Parsing of Nessus vulnerabilities including CVSS handling.
        Setup/Mocking: Supplies synthetic Nessus XML snippet with a CVSS v3.0 vector and base score.
        Assertions: Confirms the parser translates elements into the normalized DataFrame schema.
        """
        # Simulate Nessus XML containing detailed CVSS information
        xml_content = """
        <NessusClientData_v2>
            <Report>
                <ReportHost name="10.0.0.1">
                    <ReportItem port="443" svc_name="https" protocol="tcp" severity="3" pluginID="12345" pluginName="Test Vuln" pluginFamily="General">
                        <cvss_base_score>7.5</cvss_base_score>
                        <cvss_vector>CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N</cvss_vector>
                        <description>Description of vuln</description>
                        <plugin_output>Output proof</plugin_output>
                    </ReportItem>
                </ReportHost>
            </Report>
        </NessusClientData_v2>
        """
        df = parsers.parse_nessus(xml_content)

        assert not df.empty
        assert len(df) == 1
        assert df.iloc[0]["Host"] == "10.0.0.1"
        assert df.iloc[0]["Severity"] == "High"
        assert df.iloc[0]["CVSS"] == "7.5"

        # Ensure CVSS vector information is properly appended to the details column
        assert "CVSS v3.1 Vector:" in df.iloc[0]["Details"]
        assert "CVSS" in df.iloc[0]["Details"]
        assert "CVSS:3.0" in df.iloc[0]["Details"]


class TestBurpParser:
    """Test suite for the BurpParser component.

    What is tested: Expected behavior, boundary conditions, and error handling for parsing Burp Suite XML reports.
    Setup/Mocking: None.
    Assertions: Ensures accurate extraction of web vulnerabilities.
    """

    def test_parse_burp(self):
        """Verify that Burp Suite XML issues are correctly parsed into a DataFrame.

        What is tested: Extraction of key issue details from Burp Suite XML output.
        Setup/Mocking: Simulates Burp Suite XML output detailing a web application issue.
        Assertions: Maps extracted details (name, severity, host IP, port) to expected DataFrame columns.
        """
        # Simulate Burp Suite XML output detailing a web application issue
        xml_content = """
        <issues>
            <issue>
                <name>SQL Injection</name>
                <severity>High</severity>
                <host ip="192.168.1.5">http://192.168.1.5</host>
                <port>80</port>
                <protocol>http</protocol>
                <issueDetail>Detail about SQLi</issueDetail>
            </issue>
        </issues>
        """
        df = parsers.parse_burp(xml_content)

        assert not df.empty
        assert len(df) == 1
        assert df.iloc[0]["Finding"] == "SQL Injection"
        assert df.iloc[0]["Severity"] == "High"
        assert df.iloc[0]["Host"] == "192.168.1.5"


class TestZapParser:
    """Test suite for the ZapParser component.

    What is tested: Expected behavior, boundary conditions, and error handling for parsing OWASP ZAP JSON reports.
    Setup/Mocking: None.
    Assertions: Validation of correct parsing logic.
    """

    def test_parse_zap(self):
        """Verify that ZAP JSON alerts are correctly parsed into a DataFrame.

        What is tested: JSON extraction logic for OWASP ZAP alerts.
        Setup/Mocking: Simulates ZAP JSON output containing a Cross Site Scripting alert.
        Assertions: Ensures numeric 'riskcode' translates into a qualitative severity level.
        """
        # Simulate ZAP JSON output containing a Cross Site Scripting alert
        json_content = """
        {
            "site": [
                {
                    "@host": "192.168.1.10",
                    "@port": "8080",
                    "alerts": [
                        {
                            "alert": "XSS",
                            "riskcode": "3",
                            "desc": "Cross Site Scripting",
                            "solution": "Sanitize input",
                            "other": "Reference"
                        }
                    ]
                }
            ]
        }
        """
        df = parsers.parse_zap(json_content)

        assert not df.empty
        assert len(df) == 1
        assert df.iloc[0]["Finding"] == "XSS"
        assert df.iloc[0]["Severity"] == "High"  # Translates Riskcode 3 to High
        assert df.iloc[0]["Host"] == "192.168.1.10"

    def test_parse_zap_invalid_json(self):
        """Verify that an invalid JSON string results in an empty DataFrame.

        What is tested: Parser error handling for malformed JSON input.
        Setup/Mocking: Provides an invalid JSON string.
        Assertions: Ensures the parser returns an empty DataFrame instead of raising exceptions.
        """
        df = parsers.parse_zap("{invalid_json}")
        assert df.empty

    def test_parse_zap_empty(self):
        """Verify that an empty string results in an empty DataFrame.

        What is tested: Parser handling of completely empty string inputs.
        Setup/Mocking: Provides an empty string.
        Assertions: Ensures the parser returns an empty DataFrame safely.
        """
        df = parsers.parse_zap("")
        assert df.empty


class TestParserNegative:
    """Test suite for negative paths in parsers.

    What is tested: Error handling for malformed inputs to various XML parsers.
    Setup/Mocking: None.
    Assertions: Verifies parsers return an empty DataFrame instead of raising uncaught exceptions.
    """

    def test_parse_nmap_malformed(self):
        """Verify that malformed Nmap XML returns an empty DataFrame.

        What is tested: Robustness of the Nmap parser against truncated or broken XML.
        Setup/Mocking: Provides malformed Nmap XML string.
        Assertions: Returns an empty DataFrame.
        """
        df = parsers.parse_nmap("<nmaprun><unclosed>")
        assert df.empty

    def test_parse_nessus_malformed(self):
        """Verify that malformed Nessus XML returns an empty DataFrame.

        What is tested: Robustness of the Nessus parser against truncated or broken XML.
        Setup/Mocking: Provides malformed Nessus XML string.
        Assertions: Returns an empty DataFrame.
        """
        df = parsers.parse_nessus("<NessusClientData_v2><Report>")
        assert df.empty

    def test_parse_burp_malformed(self):
        """Verify that malformed Burp XML returns an empty DataFrame.

        What is tested: Robustness of the Burp parser against truncated or broken XML.
        Setup/Mocking: Provides malformed Burp XML string.
        Assertions: Returns an empty DataFrame.
        """
        df = parsers.parse_burp("<issues><issue>")
        assert df.empty


class TestParsersCVSS(unittest.TestCase):
    """Test suite for CVSS estimation utilities.

    What is tested: Estimation of CVSS scores and vectors based on severity strings.
    Setup/Mocking: None.
    Assertions: Verifies accurate estimation when precise CVSS data is not available.
    """

    def test_estimate_cvss_critical(self):
        """Verify that 'Critical' severity estimates correctly to a >=9.0 CVSS score.

        What is tested: Heuristic fallback assigning CVSS scores for 'Critical' severity.
        Setup/Mocking: Uses 'Critical' severity string.
        Assertions: Checks assignment of a >=9.0 CVSS score and corresponding vector.
        """
        data = parsers.estimate_cvss_from_severity("Critical")
        self.assertGreaterEqual(data["v31_score"], 9.0)
        self.assertGreaterEqual(data["v40_score"], 9.0)
        self.assertIn("CVSS:3.1", data["v31_vector"])
        self.assertIn("CVSS:4.0", data["v40_vector"])

    def test_estimate_cvss_medium(self):
        """Verify that 'Medium' severity estimates correctly to a 4.0-6.9 CVSS score.

        What is tested: Allocation of CVSS scores for 'Medium' severity findings.
        Setup/Mocking: Uses 'Medium' severity string.
        Assertions: Ensures score falls within the 4.0-6.9 industry standard range.
        """
        data = parsers.estimate_cvss_from_severity("Medium")
        self.assertTrue(4.0 <= data["v31_score"] <= 6.9)
        self.assertTrue(4.0 <= data["v40_score"] <= 6.9)


class TestParsersFallback(unittest.TestCase):
    """Test suite for fallback mechanisms in parsers.

    What is tested: File type validation behavior without the 'puremagic' library.
    Setup/Mocking: None.
    Assertions: Verifies graceful handling when 'puremagic' is unavailable or errors out.
    """

    def test_magic_fallback(self):
        """Verify that validate_file_type works permissively when magic is missing.

        What is tested: Fallback behavior of validate_file_type.
        Setup/Mocking: Patches HAS_MAGIC to False to simulate missing puremagic.
        Assertions: Trusts the provided extension and returns a default MIME type instead of failing.
        """
        # Simulate environment where the puremagic library is not installed
        with patch.object(parsers, "HAS_MAGIC", False):
            is_valid, mime = parsers.validate_file_type("test.txt", "txt")

            # Should return True and a default/fallback mime because validation is
            # bypassed
            self.assertTrue(is_valid)
            self.assertEqual(mime, "text/plain")

    def test_magic_available(self):
        """Verify that validate_file_type uses puremagic when it is available.

        What is tested: Standard execution path of validate_file_type with puremagic present.
        Setup/Mocking: Patches HAS_MAGIC to True and mocks puremagic.from_file.
        Assertions: Accurately determines the file's MIME type based on its contents.
        """
        # Create a mock puremagic module returning a standard text MIME type
        mock_puremagic = MagicMock()
        mock_puremagic.from_file.return_value = "text/plain"

        # Patch HAS_MAGIC flag and puremagic reference in parsers module
        with (
            patch.object(parsers, "HAS_MAGIC", True),
            patch.object(parsers, "puremagic", mock_puremagic, create=True),
        ):
            is_valid, mime = parsers.validate_file_type("test.txt", "txt")

            self.assertTrue(is_valid)
            self.assertEqual(mime, "text/plain")
            mock_puremagic.from_file.assert_called_once_with("test.txt", mime=True)


class TestNewParsers(unittest.TestCase):
    """Test suite for parsers using external demo files.

    What is tested: Parsing logic on real-world, full-scale sample exports.
    Setup/Mocking: None.
    Assertions: Verifies successful processing of demo files rather than isolated strings.
    """

    def test_burp_parser_file(self):
        """Verify that parsing a real-world Burp XML file yields correct findings.

        What is tested: Extraction of issues from a complete demo Burp Suite export file.
        Setup/Mocking: Reads 'demo_burp.xml' from the filesystem.
        Assertions: Asserts all issues are extracted and expected severity distributions are present.
        """
        # Ensure the mock file exists before attempting to read it
        if not os.path.exists("demo_burp.xml"):
            self.skipTest("demo_burp.xml not found")

        with open("demo_burp.xml", "r") as f:
            content = f.read()

        df = parsers.parse_burp(content)

        self.assertFalse(df.empty, "Burp DataFrame should not be empty")
        self.assertIn("Finding", df.columns)
        self.assertEqual(len(df), 9, "Should find 9 issues in demo_burp.xml")
        self.assertEqual(df.iloc[0]["Severity"], "High")

        # Verify the presence of various severities across the parsed findings
        self.assertTrue(
            any(df["Severity"] == "High"), "Should have High severity findings"
        )
        self.assertTrue(
            any(df["Severity"] == "Medium"), "Should have Medium severity findings"
        )
        self.assertTrue(
            any(df["Severity"] == "Low"), "Should have Low severity findings"
        )

    def test_zap_parser_file(self):
        """Verify that parsing a real-world ZAP JSON file yields correct findings.

        What is tested: Extraction and categorization of alerts from a demo ZAP JSON file.
        Setup/Mocking: Reads 'demo_zap.json' from the filesystem.
        Assertions: Asserts all alerts are extracted and categorized correctly.
        """
        # Ensure the mock file exists before attempting to read it
        if not os.path.exists("demo_zap.json"):
            self.skipTest("demo_zap.json not found")

        with open("demo_zap.json", "r") as f:
            content = f.read()

        df = parsers.parse_zap(content)

        self.assertFalse(df.empty, "ZAP DataFrame should not be empty")
        self.assertIn("Finding", df.columns)
        self.assertEqual(len(df), 7, "Should find 7 alerts in demo_zap.json")

        # Verify the presence of various severities across the parsed findings
        self.assertTrue(
            any(df["Severity"] == "Low"),
            "Should have at least one Low severity finding",
        )
        self.assertTrue(
            any(df["Severity"] == "High"),
            "Should have at least one High severity finding",
        )
