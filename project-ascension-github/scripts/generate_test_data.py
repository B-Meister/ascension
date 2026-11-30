#!/usr/bin/env python3
"""
Test Data Generator for Project ASCENSION.

This script acts as the primary utility for generating simulated scan data from
various prominent security tools, including Nmap, Nessus, Burp Suite, and OWASP ZAP.
By producing realistic vulnerability datasets, complete with mapped MITRE ATT&CK
technique IDs, it allows for comprehensive testing of the application's parsing,
ingestion, and dashboard population logic without the need for live, potentially
sensitive scan data.

The generated XML and JSON output files (`demo_nmap.xml`, `demo_nessus.xml`,
`demo_burp.xml`, `demo_zap.json`) adhere closely to the structural conventions
of their respective tools to ensure parsing accuracy during live operations testing.

Usage Example:
    Run the script directly from the command line:
    $ python generate_test_data.py
"""

import xml.etree.ElementTree as ET
import json
import random
import os
import sys

# Add project root for imports
_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

# --- MITRE ATT&CK TECHNIQUES FOR TEST DATA ---
MITRE_TECHNIQUES = {
    "Critical": [
        ("T1190", "Exploit Public-Facing Application"),
        ("T1068", "Exploitation for Privilege Escalation"),
        ("T1210", "Exploitation of Remote Services"),
    ],
    "High": [
        ("T1059.001", "PowerShell"),
        ("T1003.001", "LSASS Memory"),
        ("T1110.001", "Password Guessing"),
        ("T1021.002", "SMB/Windows Admin Shares"),
    ],
    "Medium": [
        ("T1087.002", "Domain Account Discovery"),
        ("T1046", "Network Service Discovery"),
        ("T1135", "Network Share Discovery"),
    ],
    "Low": [
        ("T1082", "System Information Discovery"),
        ("T1083", "File and Directory Discovery"),
    ],
}


def create_nmap_dummy() -> None:
    """Generates a comprehensive Nmap XML scan file with MITRE techniques.

    This function creates a `demo_nmap.xml` file containing simulated hosts,
    open ports, and vulnerabilities (e.g., MS17-010, Ghostcat). Each finding
    includes severity and MITRE ATT&CK technique IDs mapped in the script output.

    Args:
        None: Takes no arguments.

    Raises:
        IOError: If there is an issue writing the 'demo_nmap.xml' file.
        xml.etree.ElementTree.ParseError: Implicitly avoided by correct XML building,
            but XML building errors could arise if tree is improperly structured.

    Returns:
        None
    """
    root = ET.Element("nmaprun", scanner="nmap", args="nmap -sV -sC -O 10.0.0.0/24")
    ET.SubElement(root, "scaninfo", type="syn", protocol="tcp")

    # Define a list of simulated hosts to populate the Nmap report
    hosts = [
        ("10.0.0.5", "DC01.corp.local"),
        ("10.0.0.10", "SQLDB01.corp.local"),
        ("10.0.0.15", "WEBSVR01.corp.local"),
        ("10.0.0.20", "FILESVR01.corp.local"),
        ("10.0.0.25", "WS-PC042.corp.local"),
    ]

    findings = [
        # Critical findings
        {
            "port": "445",
            "name": "microsoft-ds",
            "product": "Microsoft Windows SMB",
            "version": "3.0",
            "finding": "CVE-2017-0144 EternalBlue SMB RCE",
            "severity": "Critical",
            "script": "smb-vuln-ms17-010",
            "output": "VULNERABLE - Host is vulnerable to MS17-010 (EternalBlue). "
            "MITRE: T1210 Exploitation of Remote Services. "
            "This allows remote code execution via crafted SMB packets.",
        },
        {
            "port": "8080",
            "name": "http-proxy",
            "product": "Apache Tomcat",
            "version": "9.0.31",
            "finding": "CVE-2020-1938 Ghostcat Tomcat AJP",
            "severity": "Critical",
            "script": "http-vuln-cve2020-1938",
            "output": "VULNERABLE - Ghostcat vulnerability detected. "
            "MITRE: T1190 Exploit Public-Facing Application. "
            "AJP connector allows reading arbitrary files.",
        },
        # High findings
        {
            "port": "22",
            "name": "ssh",
            "product": "OpenSSH",
            "version": "7.4",
            "finding": "CVE-2018-15473 SSH User Enumeration",
            "severity": "High",
            "script": "ssh-enum-users",
            "output": "VULNERABLE - SSH user enumeration possible. "
            "MITRE: T1087.002 Domain Account Discovery. "
            "Valid usernames: root, admin, backup",
        },
        {
            "port": "3389",
            "name": "ms-wbt-server",
            "product": "Microsoft Terminal Services",
            "version": "",
            "finding": "CVE-2019-0708 BlueKeep RDP Vulnerability",
            "severity": "High",
            "script": "rdp-vuln-ms12-020",
            "output": "POTENTIALLY VULNERABLE - RDP NLA not enforced. "
            "MITRE: T1021.001 Remote Desktop Protocol. "
            "Consider enabling NLA and applying patches.",
        },
        {
            "port": "139",
            "name": "netbios-ssn",
            "product": "Samba",
            "version": "4.7.6",
            "finding": "SMB Signing Not Required",
            "severity": "High",
            "script": "smb-security-mode",
            "output": "WARNING - Message signing disabled. "
            "MITRE: T1557.001 LLMNR/NBT-NS Poisoning. "
            "Allows relay attacks.",
        },
        # Medium findings
        {
            "port": "80",
            "name": "http",
            "product": "nginx",
            "version": "1.18.0",
            "finding": "Directory Listing Enabled",
            "severity": "Medium",
            "script": "http-enum",
            "output": "INFORMATION DISCLOSURE - Directory listing enabled at /uploads/. "
            "MITRE: T1083 File and Directory Discovery. "
            "Sensitive files may be exposed.",
        },
        {
            "port": "3306",
            "name": "mysql",
            "product": "MySQL",
            "version": "5.7.32",
            "finding": "MySQL Remote Access Allowed",
            "severity": "Medium",
            "script": "mysql-info",
            "output": "MySQL accepts connections from any host. "
            "MITRE: T1046 Network Service Discovery. "
            "Database may be targeted for attacks.",
        },
        # Low findings
        {
            "port": "21",
            "name": "ftp",
            "product": "vsftpd",
            "version": "3.0.3",
            "finding": "Anonymous FTP Login Allowed",
            "severity": "Low",
            "script": "ftp-anon",
            "output": "INFORMATIONAL - Anonymous FTP login allowed. "
            "MITRE: T1082 System Information Discovery. "
            "Read-only access to /pub directory.",
        },
        {
            "port": "25",
            "name": "smtp",
            "product": "Postfix",
            "version": "",
            "finding": "SMTP VRFY Command Enabled",
            "severity": "Low",
            "script": "smtp-commands",
            "output": "VRFY command is enabled. "
            "MITRE: T1087.002 Domain Account Discovery. "
            "Can enumerate valid email addresses.",
        },
    ]

    for i, (ip, hostname) in enumerate(hosts):
        host = ET.SubElement(root, "host")
        ET.SubElement(host, "status", state="up", reason="syn-ack")

        ET.SubElement(host, "address", addr=ip, addrtype="ipv4")

        hostnames = ET.SubElement(host, "hostnames")
        ET.SubElement(hostnames, "hostname", name=hostname, type="PTR")

        ports = ET.SubElement(host, "ports")

        # Select a random subset of 2-3 findings to assign to each simulated host
        host_findings = random.sample(findings, min(3, len(findings)))

        for finding in host_findings:
            port = ET.SubElement(ports, "port", protocol="tcp", portid=finding["port"])
            ET.SubElement(port, "state", state="open", reason="syn-ack")
            ET.SubElement(
                port,
                "service",
                name=finding["name"],
                product=finding["product"],
                version=finding["version"],
            )

            script = ET.SubElement(
                port, "script", id=finding["script"], output=finding["output"]
            )

            # Embed finding attributes as a structured table for parser consumption
            table = ET.SubElement(script, "table")
            elem = ET.SubElement(table, "elem", key="finding")
            elem.text = finding["finding"]
            elem2 = ET.SubElement(table, "elem", key="severity")
            elem2.text = finding["severity"]

    # Write the resulting XML tree to a file
    tree = ET.ElementTree(root)
    with open("demo_nmap.xml", "wb") as f:
        tree.write(f, encoding="utf-8", xml_declaration=True)

    print("[+] Generated demo_nmap.xml with MITRE ATT&CK technique IDs")


def create_nessus_dummy() -> None:
    """Generates a comprehensive Nessus XML scan file.

    This function creates a `demo_nessus.xml` file containing simulated hosts
    and detailed vulnerability reports (e.g., Log4Shell, Apache Struts RCE).
    The findings include CVSS scores, remediation advice, and MITRE references.

    Args:
        None: Takes no arguments.

    Raises:
        IOError: If there is an issue writing the 'demo_nessus.xml' file to disk.

    Returns:
        None
    """
    root = ET.Element("NessusClientData_v2")
    report = ET.SubElement(root, "Report", name="Pentest Scan Report")

    hosts = [
        "10.0.0.5",
        "10.0.0.10",
        "10.0.0.15",
        "10.0.0.20",
        "10.0.0.25",
        "192.168.1.50",
        "192.168.1.100",
    ]

    vulnerabilities = [
        # Critical
        {
            "pluginID": "97833",
            "name": "CVE-2024-1234 Apache Struts RCE",
            "severity": "4",
            "description": "Remote code execution vulnerability. MITRE: T1190",
            "solution": "Upgrade to Struts 2.5.30 or later",
            "cvss_base": "9.8",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "cve": "CVE-2024-1234",
        },
        {
            "pluginID": "154567",
            "name": "CVE-2021-44228 Log4Shell",
            "severity": "4",
            "description": "Critical RCE in Log4j. MITRE: T1210",
            "solution": "Update Log4j to 2.17.0 or later",
            "cvss_base": "10.0",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
            "cve": "CVE-2021-44228",
        },
        # High
        {
            "pluginID": "104743",
            "name": "CVE-2024-5678 SQL Injection",
            "severity": "3",
            "description": "SQL injection in login form. MITRE: T1190",
            "solution": "Use parameterized queries",
            "cvss_base": "8.6",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L",
            "cve": "CVE-2024-5678",
        },
        {
            "pluginID": "112345",
            "name": "CVE-2024-7890 XSS Stored",
            "severity": "3",
            "description": "Stored XSS in comments. MITRE: T1059.007",
            "solution": "Implement output encoding",
            "cvss_base": "7.4",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N",
            "cve": "CVE-2024-7890",
        },
        {
            "pluginID": "126789",
            "name": "SMB Signing Not Required",
            "severity": "3",
            "description": "SMB signing disabled. MITRE: T1557.001",
            "solution": "Enable SMB signing via Group Policy",
            "cvss_base": "7.5",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N",
            "cve": "",
        },
        # Medium
        {
            "pluginID": "145678",
            "name": "SSL/TLS Weak Cipher Suites",
            "severity": "2",
            "description": "Weak ciphers detected. MITRE: T1040",
            "solution": "Disable weak cipher suites",
            "cvss_base": "5.3",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
            "cve": "",
        },
        {
            "pluginID": "156789",
            "name": "Missing HTTP Security Headers",
            "severity": "2",
            "description": "Security headers not configured. MITRE: T1189",
            "solution": "Add X-Frame-Options, CSP, HSTS headers",
            "cvss_base": "4.3",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
            "cve": "",
        },
        # Low
        {
            "pluginID": "167890",
            "name": "Server Banner Disclosure",
            "severity": "1",
            "description": "Server version exposed. MITRE: T1082",
            "solution": "Remove or obfuscate server banners",
            "cvss_base": "3.1",
            "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
            "cve": "",
        },
    ]

    for ip in hosts:
        report_host = ET.SubElement(report, "ReportHost", name=ip)

        # Append basic host properties (IP, simulated OS)
        host_props = ET.SubElement(report_host, "HostProperties")
        ET.SubElement(host_props, "tag", name="host-ip").text = ip
        ET.SubElement(
            host_props, "tag", name="operating-system"
        ).text = "Microsoft Windows Server 2019"

        # Dynamically assign between 3 to 5 random vulnerabilities per host
        host_vulns = random.sample(
            vulnerabilities, random.randint(3, min(5, len(vulnerabilities)))
        )

        for vuln in host_vulns:
            # Map the vulnerability to a random port and service for variance
            item = ET.SubElement(
                report_host,
                "ReportItem",
                port=str(random.choice([80, 443, 445, 22, 3389, 8080])),
                svc_name=random.choice(["www", "https", "smb", "ssh", "rdp"]),
                protocol="tcp",
                severity=vuln["severity"],
                pluginID=vuln["pluginID"],
                pluginName=vuln["name"],
            )

            ET.SubElement(item, "description").text = vuln["description"]
            ET.SubElement(item, "solution").text = vuln["solution"]
            ET.SubElement(item, "cvss_base_score").text = vuln["cvss_base"]
            ET.SubElement(item, "cvss_vector").text = vuln["cvss_vector"]

            # Conditionally add CVE data if it exists
            if vuln["cve"]:
                ET.SubElement(item, "cve").text = vuln["cve"]

    # Persist the XML tree to the filesystem
    tree = ET.ElementTree(root)
    with open("demo_nessus.xml", "wb") as f:
        tree.write(f, encoding="utf-8", xml_declaration=True)

    print("[+] Generated demo_nessus.xml with MITRE ATT&CK references")


def create_burp_dummy() -> None:
    """Generates a Burp Suite XML export file.

    This function creates a `demo_burp.xml` file with simulated web application
    vulnerabilities such as SQL Injection, XSS, and SSRF. Findings include
    issue background, severity, and MITRE ATT&CK references.

    Args:
        None: Takes no arguments.

    Raises:
        IOError: If there is an issue writing the 'demo_burp.xml' file to disk.

    Returns:
        None
    """
    root = ET.Element(
        "issues", burpVersion="2024.1.1", exportTime="2024-12-04T12:00:00Z"
    )

    issues = [
        # Critical
        {
            "name": "SQL Injection",
            "severity": "High",
            "detail": "The 'id' parameter is vulnerable to SQL injection. MITRE: T1190. "
            "Payload: ' OR '1'='1'-- returned all database records.",
        },
        {
            "name": "OS Command Injection",
            "severity": "High",
            "detail": "The 'filename' parameter allows command injection. MITRE: T1059.004. "
            "Payload: ; cat /etc/passwd returned system users.",
        },
        # High
        {
            "name": "Cross-site Scripting (Stored XSS)",
            "severity": "High",
            "detail": "The 'comment' field stores malicious script. MITRE: T1059.007. "
            "Payload: <script>alert(1)</script> persists in database.",
        },
        {
            "name": "Server-Side Request Forgery",
            "severity": "High",
            "detail": "The 'url' parameter can be used for SSRF. MITRE: T1090. "
            "Internal services at 127.0.0.1 are accessible.",
        },
        # Medium
        {
            "name": "Cross-site Scripting (Reflected)",
            "severity": "Medium",
            "detail": "The 'search' parameter echoes input without encoding. MITRE: T1189.",
        },
        {
            "name": "Insecure Direct Object Reference",
            "severity": "Medium",
            "detail": "User ID parameter allows access to other users' data. MITRE: T1078.",
        },
        {
            "name": "Missing Content Security Policy",
            "severity": "Medium",
            "detail": "No CSP header detected. MITRE: T1189.",
        },
        # Low
        {
            "name": "Cookie Without Secure Flag",
            "severity": "Low",
            "detail": "Session cookie lacks Secure flag. MITRE: T1539.",
        },
        {
            "name": "Clickjacking Possible",
            "severity": "Low",
            "detail": "X-Frame-Options header missing. MITRE: T1189.",
        },
    ]

    # Iterate over the predefined issues and assemble the XML structure
    for i, issue in enumerate(issues):
        issue_elem = ET.SubElement(root, "issue")
        ET.SubElement(issue_elem, "host", ip="10.0.0.50").text = "http://10.0.0.50"
        ET.SubElement(issue_elem, "port").text = str(
            random.choice([80, 443, 8080, 8443])
        )
        ET.SubElement(issue_elem, "protocol").text = "http"
        ET.SubElement(issue_elem, "name").text = issue["name"]
        ET.SubElement(issue_elem, "severity").text = issue["severity"]
        ET.SubElement(issue_elem, "issueDetail").text = issue["detail"]
        ET.SubElement(issue_elem, "path").text = f"/api/v1/endpoint{i}"
        ET.SubElement(
            issue_elem, "issueBackground"
        ).text = "This is a common web application vulnerability."
        ET.SubElement(
            issue_elem, "remediationBackground"
        ).text = "Follow OWASP guidelines for remediation."

    # Write out the complete XML layout
    with open("demo_burp.xml", "wb") as f:
        f.write(ET.tostring(root))

    print("[+] Generated demo_burp.xml with MITRE ATT&CK references")


def create_zap_dummy() -> None:
    """Generates an OWASP ZAP JSON export file.

    This function creates a `demo_zap.json` file structured as an OWASP ZAP
    alert export. It contains simulated vulnerabilities along with solution
    recommendations, risk codes, and MITRE ATT&CK mappings.

    Args:
        None: Takes no arguments.

    Raises:
        IOError: If the 'demo_zap.json' file cannot be written to disk.
        TypeError: If the data structure contains objects that cannot be JSON serialized.

    Returns:
        None
    """
    # Structure represents standard ZAP JSON reporting format
    data = {
        "site": [
            {
                "@name": "http://10.0.0.50",
                "@host": "10.0.0.50",
                "@port": "80",
                "alerts": [
                    {
                        "pluginid": "40018",
                        "alert": "SQL Injection",
                        "name": "SQL Injection",
                        "riskcode": "3",
                        "reliability": "2",
                        "riskdesc": "High (Medium)",
                        "desc": "<p>SQL injection may be possible. MITRE: T1190</p>",
                        "solution": "<p>Use parameterized queries.</p>",
                        "instances": [
                            {"uri": "http://10.0.0.50/login", "param": "username"}
                        ],
                    },
                    {
                        "pluginid": "40012",
                        "alert": "Cross-Site Scripting (Reflected)",
                        "name": "Cross-Site Scripting (Reflected)",
                        "riskcode": "2",
                        "reliability": "2",
                        "riskdesc": "Medium (Medium)",
                        "desc": "<p>Reflected XSS detected. MITRE: T1189</p>",
                        "solution": "<p>Encode output properly.</p>",
                        "instances": [{"uri": "http://10.0.0.50/search", "param": "q"}],
                    },
                    {
                        "pluginid": "10021",
                        "alert": "X-Content-Type-Options Header Missing",
                        "name": "X-Content-Type-Options Header Missing",
                        "riskcode": "1",
                        "reliability": "2",
                        "riskdesc": "Low (Medium)",
                        "desc": "<p>The Anti-MIME-Sniffing header X-Content-Type-Options was not set to 'nosniff'. MITRE: T1082</p>",
                        "solution": "<p>Ensure the application/web server sets the Content-Type header appropriately</p>",
                        "instances": [{"uri": "http://10.0.0.50/"}],
                    },
                    {
                        "pluginid": "10038",
                        "alert": "Content-Security-Policy Header Not Set",
                        "name": "Content-Security-Policy Header Not Set",
                        "riskcode": "2",
                        "reliability": "2",
                        "riskdesc": "Medium (High)",
                        "desc": "<p>CSP header not found. MITRE: T1189</p>",
                        "solution": "<p>Add appropriate CSP directives.</p>",
                        "instances": [{"uri": "http://10.0.0.50/"}],
                    },
                    {
                        "pluginid": "40025",
                        "alert": "Proxy Disclosure",
                        "name": "Proxy Disclosure",
                        "riskcode": "2",
                        "reliability": "2",
                        "riskdesc": "Medium (Medium)",
                        "desc": "<p>Proxy server information disclosed. MITRE: T1046</p>",
                        "solution": "<p>Configure proxy to remove identifying headers.</p>",
                        "instances": [
                            {
                                "uri": "http://10.0.0.50/",
                                "evidence": "Via: 1.1 proxy.corp.local",
                            }
                        ],
                    },
                ],
            },
            {
                "@name": "http://192.168.1.100:8080",
                "@host": "192.168.1.100",
                "@port": "8080",
                "alerts": [
                    {
                        "pluginid": "90019",
                        "alert": "Server-Side Request Forgery",
                        "name": "Server-Side Request Forgery",
                        "riskcode": "3",
                        "reliability": "2",
                        "riskdesc": "High (Medium)",
                        "desc": "<p>SSRF vulnerability detected. MITRE: T1090</p>",
                        "solution": "<p>Validate and sanitize user input.</p>",
                        "instances": [
                            {"uri": "http://192.168.1.100:8080/fetch", "param": "url"}
                        ],
                    },
                    {
                        "pluginid": "40034",
                        "alert": "Insecure Direct Object Reference",
                        "name": "Insecure Direct Object Reference",
                        "riskcode": "3",
                        "reliability": "2",
                        "riskdesc": "High (Medium)",
                        "desc": "<p>IDOR vulnerability detected. MITRE: T1078</p>",
                        "solution": "<p>Implement proper access controls.</p>",
                        "instances": [
                            {"uri": "http://192.168.1.100:8080/user/123", "param": "id"}
                        ],
                    },
                ],
            },
        ]
    }

    # Save output formatted JSON to a file
    with open("demo_zap.json", "w") as f:
        json.dump(data, f, indent=4)

    print("[+] Generated demo_zap.json with MITRE ATT&CK references")


def main() -> None:
    """Generates all test data files.

    This serves as the main execution flow, sequentially calling the dummy
    generation functions for Nmap, Nessus, Burp, and ZAP, and outputs a
    summary of the generated files to the console. Optionally generates
    extended security tool data if available.

    Args:
        None: Takes no arguments.

    Raises:
        Exception: Re-raises exceptions from sub-generation functions if they
            fail unexpectedly (though some extended generators catch their own).

    Returns:
        None
    """
    print("=" * 60)
    print("Project ASCENSION - Test Data Generator")
    print("=" * 60)

    # Original tool data generation
    create_nmap_dummy()
    create_nessus_dummy()
    create_burp_dummy()
    create_zap_dummy()

    # Attempt to load and invoke extended tool data generation dynamically
    try:
        from generate_extended_test_data import main as generate_extended

        print("\n--- Generating Extended Security Tool Data ---")
        generate_extended()
    except ImportError:
        print("\n[!] Extended test data generator not found. Skipping.")
    except Exception as e:
        print(f"\n[!] Extended test data generation failed: {e}")

    print("\n" + "=" * 60)
    print("Test data generation complete!")
    print("\nGenerated files:")
    print("  - demo_nmap.xml     (Nmap scan with MITRE techniques)")
    print("  - demo_nessus.xml   (Nessus scan with CVSS scores)")
    print("  - demo_burp.xml     (Burp Suite findings)")
    print("  - demo_zap.json     (OWASP ZAP alerts)")
    print("\nTo use: Upload these files in the Live Ops tab of the Streamlit app")
    print("=" * 60)


if __name__ == "__main__":
    main()
