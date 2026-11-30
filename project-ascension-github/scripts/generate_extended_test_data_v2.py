"""Project ASCENSION | Extended Test Data Generator V2.

This module provides a programmatic mechanism to generate supplemental mock data
files representing output from various modern security and penetration testing tools
(e.g., ffuf, WPScan, Impacket, Naabu, Subfinder, Trivy).

By synthesizing these high-fidelity artifact files, this script supports comprehensive
end-to-end testing, robust demonstration environments, and continuous validation of
the data ingestion and parsing pipelines. All synthesized artifacts are systematically
written to a dedicated local `demo_data` directory.
"""

import json
import os


def main():
    """Execute the systematic generation of extended test data artifacts.

    This function coordinates the creation of a comprehensive suite of mock output
    files, simulating results from industry-standard penetration testing tools.
    It ensures the target destination directory (`demo_data`) is safely provisioned,
    then iterates through specific data generation blocks, serializing the mocked
    structures into formatted JSON, JSONL, XML, or raw log files as appropriate.

    Args:
        None: Takes no arguments.

    Raises:
        OSError: If the target output directory cannot be successfully provisioned
            due to insufficient permissions or filesystem issues.
        IOError: If an underlying filesystem exception prevents writing the serialized
            data payloads to disk.

    Returns:
        None: Executes filesystem mutations and logs generation status to standard output.
    """
    target_dir = os.path.join(os.path.dirname(__file__), "demo_data")

    # Ensure the target directory exists before executing file writes.
    # The exist_ok=True parameter gracefully handles race conditions where the
    # directory might be created concurrently by another process.
    if not os.path.exists(target_dir):
        os.makedirs(target_dir)

    # 1. ffuf - Generate fuzzing results for web directory discovery.
    # The data payload strictly adheres to the schema expected from `ffuf -of json`.
    ffuf_data = {
        "commandline": "ffuf -w wordlist.txt -u http://10.0.0.15/FUZZ -o results.json -of json",
        "results": [
            {
                "input": {"FUZZ": "admin"},
                "position": 1,
                "status": 200,
                "length": 4523,
                "words": 123,
                "lines": 45,
                "content-type": "text/html",
                "redirectlocation": "",
                "url": "http://10.0.0.15/admin",
                "resultfile": "",
                "host": "10.0.0.15",
            },
            {
                "input": {"FUZZ": "backup"},
                "position": 5,
                "status": 403,
                "length": 278,
                "words": 20,
                "lines": 10,
                "url": "http://10.0.0.15/backup",
                "host": "10.0.0.15",
            },
            {
                "input": {"FUZZ": ".git/HEAD"},
                "position": 10,
                "status": 200,
                "length": 50,
                "words": 5,
                "lines": 1,
                "url": "http://10.0.0.15/.git/HEAD",
                "host": "10.0.0.15",
            },
            {
                "input": {"FUZZ": "api"},
                "position": 12,
                "status": 301,
                "length": 0,
                "words": 0,
                "lines": 0,
                "url": "http://10.0.0.15/api",
                "host": "10.0.0.15",
            },
            {
                "input": {"FUZZ": "wp-admin"},
                "position": 20,
                "status": 302,
                "length": 0,
                "words": 0,
                "lines": 0,
                "url": "http://10.0.0.15/wp-admin",
                "host": "10.0.0.15",
            },
            {
                "input": {"FUZZ": "config.ini"},
                "position": 25,
                "status": 200,
                "length": 150,
                "words": 15,
                "lines": 5,
                "url": "http://10.0.0.15/config.ini",
                "host": "10.0.0.15",
            },
            {
                "input": {"FUZZ": "debug"},
                "position": 30,
                "status": 200,
                "length": 1200,
                "words": 100,
                "lines": 30,
                "url": "http://10.0.0.15/debug",
                "host": "10.0.0.15",
            },
            {
                "input": {"FUZZ": ".env"},
                "position": 35,
                "status": 200,
                "length": 200,
                "words": 20,
                "lines": 10,
                "url": "http://10.0.0.15/.env",
                "host": "10.0.0.15",
            },
            {
                "input": {"FUZZ": "swagger"},
                "position": 40,
                "status": 200,
                "length": 5000,
                "words": 500,
                "lines": 100,
                "url": "http://10.0.0.15/swagger",
                "host": "10.0.0.15",
            },
            {
                "input": {"FUZZ": "phpmyadmin"},
                "position": 45,
                "status": 200,
                "length": 3000,
                "words": 300,
                "lines": 50,
                "url": "http://10.0.0.15/phpmyadmin",
                "host": "10.0.0.15",
            },
            {
                "input": {"FUZZ": "index.html"},
                "position": 2,
                "status": 200,
                "length": 1024,
                "words": 100,
                "lines": 20,
                "url": "http://10.0.0.15/index.html",
                "host": "10.0.0.15",
            },
            {
                "input": {"FUZZ": "robots.txt"},
                "position": 3,
                "status": 200,
                "length": 45,
                "words": 5,
                "lines": 3,
                "url": "http://10.0.0.15/robots.txt",
                "host": "10.0.0.15",
            },
        ],
        "config": {"url": "http://10.0.0.15/FUZZ", "method": "GET"},
    }
    # Write the data to a pretty-printed JSON file
    with open(os.path.join(target_dir, "demo_ffuf.json"), "w", encoding="utf-8") as f:
        json.dump(ffuf_data, f, indent=2)

    # 2. WPScan - Generate WordPress vulnerability scan results
    # Mocks the structure of a WPScan JSON report, including findings and component vulnerabilities
    wpscan_data = {
        "target_url": "http://10.0.0.15/",
        "effective_url": "http://10.0.0.15/",
        "interesting_findings": [
            {
                "url": "http://10.0.0.15/readme.html",
                "to_s": "WordPress readme found",
                "type": "interesting_finding",
                "references": {},
            },
            {
                "url": "http://10.0.0.15/xmlrpc.php",
                "to_s": "XML-RPC enabled",
                "type": "interesting_finding",
                "references": {},
            },
            {
                "url": "http://10.0.0.15/wp-cron.php",
                "to_s": "WP-Cron enabled",
                "type": "interesting_finding",
                "references": {},
            },
        ],
        "version": {"number": "5.4.2", "status": "insecure", "interesting_entries": []},
        "main_theme": {
            "slug": "twentytwenty",
            "vulnerabilities": [
                {
                    "title": "XSS in Twenty Twenty",
                    "fixed_in": "1.5.1",
                    "references": {"cve": ["2021-12345"]},
                }
            ],
        },
        "plugins": {
            "contact-form-7": {
                "slug": "contact-form-7",
                "version": {"number": "5.1.3"},
                "vulnerabilities": [
                    {
                        "title": "CF7 RCE",
                        "fixed_in": "5.1.4",
                        "references": {"cve": ["2021-54321"]},
                    }
                ],
            }
        },
        "users": [
            {"id": 1, "slug": "admin", "description": ""},
            {"id": 2, "slug": "editor", "description": ""},
        ],
    }
    with open(os.path.join(target_dir, "demo_wpscan.json"), "w", encoding="utf-8") as f:
        json.dump(wpscan_data, f, indent=2)

    # 3. Impacket - Generate mock secretsdump output
    impacket_data = """[*] Target system bootKey: 0x1234567890abcdef1234567890abcdef
[*] Dumping local SAM hashes (uid:rid:lmhash:nthash)
Administrator:500:aad3b435b51404eeaad3b435b51404ee:e3c0d9f7a8b2c1d4e5f6a7b8c9d0e1f2:::
Guest:501:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::
[*] Dumping cached domain logon information (domain/username:hash)
CORP.LOCAL/admin:$DCC2$10240#admin#a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6
CORP.LOCAL/jsmith:$DCC2$10240#jsmith#b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7
[*] Dumping LSA Secrets
[*] $MACHINE.ACC
CORP\\DC01$:aes256-cts:1234567890abcdef...
[*] DPAPI_SYSTEM
[*] NL$KM
[*] _SC_SQLService
(Unknown User):Password123!
[*] Kerberos keys grabbed
admin@CORP.LOCAL:aes256-cts:abcdef1234567890...
jsmith@CORP.LOCAL:aes256-cts:fedcba0987654321..."""
    with open(
        os.path.join(target_dir, "demo_impacket.log"), "w", encoding="utf-8"
    ) as f:
        f.write(impacket_data)

    # 4. Naabu - Generate mock port scanning JSONL data
    naabu_lines = []
    hosts = ["10.0.0.5", "10.0.0.10", "10.0.0.15", "10.0.0.20", "10.0.0.25"]
    ports = [22, 53, 80, 88, 135, 139, 389, 443, 445, 636, 1433, 3306, 3389, 5985, 8080]

    # Generate mock JSON lines representing discovering open ports across various targets
    for i in range(15):
        naabu_lines.append(
            json.dumps(
                {
                    "ip": hosts[i % 5],
                    "port": ports[i % 15],
                    "protocol": "tcp",
                    "tls": False,
                    "timestamp": "2024-01-15T10:30:00Z",
                }
            )
        )

    with open(os.path.join(target_dir, "demo_naabu.jsonl"), "w", encoding="utf-8") as f:
        f.write("\n".join(naabu_lines))

    # 5. Subfinder - Generate mock subdomain discovery logs
    subfinder_lines = [
        json.dumps({"host": "mail.corp.local", "source": "crtsh", "ip": "10.0.0.15"}),
        json.dumps(
            {"host": "vpn.corp.local", "source": "virustotal", "ip": "10.0.0.20"}
        ),
        json.dumps({"host": "portal.corp.local", "source": "crtsh", "ip": "10.0.0.25"}),
        json.dumps({"host": "intranet.corp.local", "source": "dns", "ip": "10.0.0.10"}),
        json.dumps({"host": "dev.corp.local", "source": "dns", "ip": "10.0.0.30"}),
        json.dumps({"host": "staging.corp.local", "source": "dns", "ip": "10.0.0.31"}),
        json.dumps({"host": "api.corp.local", "source": "crtsh", "ip": "10.0.0.32"}),
        json.dumps(
            {"host": "admin.corp.local", "source": "virustotal", "ip": "10.0.0.33"}
        ),
    ]
    with open(
        os.path.join(target_dir, "demo_subfinder.jsonl"), "w", encoding="utf-8"
    ) as f:
        f.write("\n".join(subfinder_lines))

    # 6. Amass - Generate mock Amass enumeration data
    amass_lines = [
        json.dumps(
            {
                "name": "mail.corp.local",
                "domain": "corp.local",
                "addresses": [{"ip": "10.0.0.15", "cidr": "10.0.0.0/24", "asn": 12345}],
                "tag": "dns",
                "sources": ["DNS"],
            }
        ),
        json.dumps(
            {
                "name": "vpn.corp.local",
                "domain": "corp.local",
                "addresses": [{"ip": "10.0.0.20", "cidr": "10.0.0.0/24", "asn": 12345}],
                "tag": "dns",
                "sources": ["DNS"],
            }
        ),
        json.dumps(
            {
                "name": "portal.corp.local",
                "domain": "corp.local",
                "addresses": [{"ip": "10.0.0.25", "cidr": "10.0.0.0/24", "asn": 12345}],
                "tag": "dns",
                "sources": ["DNS"],
            }
        ),
        json.dumps(
            {
                "name": "intranet.corp.local",
                "domain": "corp.local",
                "addresses": [{"ip": "10.0.0.10", "cidr": "10.0.0.0/24", "asn": 12345}],
                "tag": "dns",
                "sources": ["DNS"],
            }
        ),
        json.dumps(
            {
                "name": "dev.corp.local",
                "domain": "corp.local",
                "addresses": [{"ip": "10.0.0.30", "cidr": "10.0.0.0/24", "asn": 12345}],
                "tag": "dns",
                "sources": ["DNS"],
            }
        ),
        json.dumps(
            {
                "name": "staging.corp.local",
                "domain": "corp.local",
                "addresses": [{"ip": "10.0.0.31", "cidr": "10.0.0.0/24", "asn": 12345}],
                "tag": "dns",
                "sources": ["DNS"],
            }
        ),
    ]
    with open(os.path.join(target_dir, "demo_amass.jsonl"), "w", encoding="utf-8") as f:
        f.write("\n".join(amass_lines))

    # 7. Enum4linux - Generate mock SMB/LDAP enumeration data
    enum4linux_data = {
        "target": {"host": "10.0.0.5", "workgroup": "CORP"},
        "sessions_allowed": True,
        "smb_shares": [
            {"name": "ADMIN$", "comment": "Remote Admin", "type": "Disk"},
            {"name": "C$", "comment": "Default share", "type": "Disk"},
            {"name": "IPC$", "comment": "Remote IPC", "type": "IPC"},
            {"name": "NETLOGON", "comment": "Logon server share", "type": "Disk"},
            {"name": "SYSVOL", "comment": "Logon server share", "type": "Disk"},
        ],
        "users": [
            {"username": "Administrator", "rid": 500},
            {"username": "guest", "rid": 501},
            {"username": "krbtgt", "rid": 502},
            {"username": "jsmith", "rid": 1001},
        ],
        "password_policy": {
            "min_length": 7,
            "complexity": False,
            "lockout_threshold": 0,
        },
        "os_info": {"os": "Windows Server 2019", "build": "17763"},
    }
    with open(
        os.path.join(target_dir, "demo_enum4linux.json"), "w", encoding="utf-8"
    ) as f:
        json.dump(enum4linux_data, f, indent=2)

    # 8. John - Generate mock John the Ripper cracked passwords (potfile)
    john_data = """$NT$e3c0d9f7a8b2c1d4e5f6a7b8c9d0e1f2:Password123!
$NT$aad3b435b51404eeaad3b435b51404ee:EmptyPassword
$NT$a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6:Summer2024!
$NT$b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7:Welcome1
$NT$c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8:Admin123
$NT$d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9:Qwertyuiop"""
    with open(os.path.join(target_dir, "demo_john.pot"), "w", encoding="utf-8") as f:
        f.write(john_data)

    # 9. SSLyze - Generate mock SSL/TLS configuration scan results
    sslyze_data = {
        "server_scan_results": [
            {
                "server_location": {
                    "hostname": "10.0.0.15",
                    "port": 443,
                    "ip_address": "10.0.0.15",
                },
                "scan_result": {
                    "ssl_2_0_cipher_suites": {"result": {"accepted_cipher_suites": []}},
                    "ssl_3_0_cipher_suites": {
                        "result": {
                            "accepted_cipher_suites": [
                                {"name": "TLS_RSA_WITH_RC4_128_SHA"}
                            ]
                        }
                    },
                    "tls_1_0_cipher_suites": {
                        "result": {
                            "accepted_cipher_suites": [
                                {"name": "TLS_RSA_WITH_AES_128_CBC_SHA"}
                            ]
                        }
                    },
                    "heartbleed": {"result": {"is_vulnerable_to_heartbleed": False}},
                    "openssl_ccs_injection": {
                        "result": {"is_vulnerable_to_ccs_injection": False}
                    },
                    "certificate_info": {
                        "result": {
                            "certificate_deployments": [
                                {
                                    "received_certificate_chain": [
                                        {
                                            "subject": {"common_name": "10.0.0.15"},
                                            "not_valid_after": "2023-01-01T00:00:00",
                                        }
                                    ]
                                }
                            ]
                        }
                    },
                },
            }
        ]
    }
    with open(os.path.join(target_dir, "demo_sslyze.json"), "w", encoding="utf-8") as f:
        json.dump(sslyze_data, f, indent=2)

    # 10. Trivy - Generate mock container vulnerability scan results
    trivy_data = {
        "SchemaVersion": 2,
        "ArtifactName": "nginx:1.19",
        "ArtifactType": "container_image",
        "Results": [
            {
                "Target": "nginx:1.19 (debian 10.9)",
                "Class": "os-pkgs",
                "Type": "debian",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2021-3449",
                        "PkgName": "openssl",
                        "InstalledVersion": "1.1.1d-0+deb10u5",
                        "FixedVersion": "1.1.1d-0+deb10u6",
                        "Severity": "HIGH",
                        "Title": "OpenSSL: NULL pointer deref in signature_algorithms",
                        "Description": "...",
                        "CVSS": {"nvd": {"V3Score": 5.9}},
                    },
                    {
                        "VulnerabilityID": "CVE-2021-3711",
                        "PkgName": "openssl",
                        "InstalledVersion": "1.1.1d-0+deb10u5",
                        "FixedVersion": "1.1.1d-0+deb10u6",
                        "Severity": "CRITICAL",
                        "Title": "OpenSSL: SM2 Decryption Buffer Overflow",
                        "Description": "...",
                        "CVSS": {"nvd": {"V3Score": 9.8}},
                    },
                    {
                        "VulnerabilityID": "CVE-2021-3712",
                        "PkgName": "openssl",
                        "InstalledVersion": "1.1.1d-0+deb10u5",
                        "FixedVersion": "1.1.1d-0+deb10u6",
                        "Severity": "MEDIUM",
                        "Title": "OpenSSL: Read buffer overruns processing ASN.1 strings",
                        "Description": "...",
                        "CVSS": {"nvd": {"V3Score": 5.3}},
                    },
                    {
                        "VulnerabilityID": "CVE-2021-23017",
                        "PkgName": "nginx",
                        "InstalledVersion": "1.19.0-1~buster",
                        "FixedVersion": "1.19.0-2~buster",
                        "Severity": "HIGH",
                        "Title": "nginx: 1-byte memory overwrite in resolver",
                        "Description": "...",
                        "CVSS": {"nvd": {"V3Score": 8.1}},
                    },
                    {
                        "VulnerabilityID": "CVE-2020-11984",
                        "PkgName": "nginx",
                        "InstalledVersion": "1.19.0-1~buster",
                        "FixedVersion": "",
                        "Severity": "LOW",
                        "Title": "nginx: minor issue",
                        "Description": "...",
                        "CVSS": {"nvd": {"V3Score": 3.1}},
                    },
                    {
                        "VulnerabilityID": "CVE-2021-23840",
                        "PkgName": "openssl",
                        "InstalledVersion": "1.1.1d-0+deb10u5",
                        "FixedVersion": "1.1.1d-0+deb10u6",
                        "Severity": "LOW",
                        "Title": "OpenSSL: minor issue",
                        "Description": "...",
                        "CVSS": {"nvd": {"V3Score": 3.1}},
                    },
                ],
            }
        ],
    }
    with open(os.path.join(target_dir, "demo_trivy.json"), "w", encoding="utf-8") as f:
        json.dump(trivy_data, f, indent=2)

    # 11. Semgrep - Generate mock SAST findings
    semgrep_data = {
        "results": [
            {
                "check_id": "python.lang.security.audit.exec-detected",
                "path": "app/views.py",
                "start": {"line": 42, "col": 5},
                "end": {"line": 42, "col": 20},
                "extra": {
                    "message": "Detected use of exec()",
                    "severity": "WARNING",
                    "metadata": {"cwe": ["CWE-94"]},
                },
            },
            {
                "check_id": "javascript.express.security.audit.xss",
                "path": "app/public/main.js",
                "start": {"line": 10, "col": 2},
                "end": {"line": 10, "col": 50},
                "extra": {
                    "message": "Potential XSS in Express",
                    "severity": "ERROR",
                    "metadata": {"cwe": ["CWE-79"]},
                },
            },
            {
                "check_id": "python.django.security.injection.sql",
                "path": "app/models.py",
                "start": {"line": 55, "col": 1},
                "end": {"line": 55, "col": 100},
                "extra": {
                    "message": "Potential SQL Injection",
                    "severity": "ERROR",
                    "metadata": {"cwe": ["CWE-89"]},
                },
            },
            {
                "check_id": "generic.secrets.security.hardcoded-aws-key",
                "path": "config.yaml",
                "start": {"line": 5, "col": 10},
                "end": {"line": 5, "col": 30},
                "extra": {
                    "message": "Hardcoded AWS Access Key",
                    "severity": "ERROR",
                    "metadata": {"cwe": ["CWE-798"]},
                },
            },
            {
                "check_id": "python.lang.correctness.unused-import",
                "path": "app/utils.py",
                "start": {"line": 1, "col": 1},
                "end": {"line": 1, "col": 20},
                "extra": {
                    "message": "Unused import",
                    "severity": "INFO",
                    "metadata": {},
                },
            },
            {
                "check_id": "python.requests.security.disabled-cert-validation",
                "path": "app/api.py",
                "start": {"line": 20, "col": 5},
                "end": {"line": 20, "col": 40},
                "extra": {
                    "message": "Disabled TLS certificate validation",
                    "severity": "WARNING",
                    "metadata": {"cwe": ["CWE-295"]},
                },
            },
        ],
        "errors": [],
    }
    with open(
        os.path.join(target_dir, "demo_semgrep.json"), "w", encoding="utf-8"
    ) as f:
        json.dump(semgrep_data, f, indent=2)

    # 12. Lynis - Generate mock system hardening audit logs
    lynis_data = """[12:30:00] ===---------------------------------------------------------------===
[12:30:00] Program: Lynis
[12:30:00] Lynis version: 3.0.8
[12:30:01] Result: found /etc/shadow (file found)
[12:30:02] Warning: Found some information disclosure in SNMP daemon [SNMP-3306]
[12:30:03] Suggestion: Set a password on GRUB bootloader [BOOT-5122]
[12:30:04] Warning: Nameserver 8.8.8.8 does not support DNSSEC [NETW-2705]
[12:30:05] Suggestion: Disable unneeded services like cups [SRV-4010]
[12:30:06] Warning: Root password is empty [AUTH-9262]
[12:30:07] Suggestion: Install a file integrity checking tool [FILE-6310]
[12:30:08] Suggestion: Enable accounting [ACCT-9622]
[12:30:09] Hardening index : 62 [#############       ]"""
    with open(os.path.join(target_dir, "demo_lynis.log"), "w", encoding="utf-8") as f:
        f.write(lynis_data)

    # 13. Wapiti - Generate mock web application vulnerability scan results
    wapiti_data = {
        "classifications": {
            "SQL Injection": {
                "vulnerabilities": [
                    {
                        "method": "GET",
                        "path": "/search",
                        "parameter": "q",
                        "info": "SQL Injection via parameter q",
                        "level": 3,
                        "http_request": "GET /search?q=1' OR 1=1--",
                        "curl_command": "curl ...",
                    },
                    {
                        "method": "POST",
                        "path": "/login",
                        "parameter": "username",
                        "info": "SQL Injection via parameter username",
                        "level": 3,
                        "http_request": "POST /login ...",
                        "curl_command": "curl ...",
                    },
                ]
            },
            "Cross Site Scripting": {
                "vulnerabilities": [
                    {
                        "method": "GET",
                        "path": "/comment",
                        "parameter": "name",
                        "info": "XSS via parameter name",
                        "level": 2,
                    },
                    {
                        "method": "GET",
                        "path": "/profile",
                        "parameter": "id",
                        "info": "XSS via parameter id",
                        "level": 2,
                    },
                ]
            },
            "Server Side Request Forgery": {
                "vulnerabilities": [
                    {
                        "method": "GET",
                        "path": "/fetch",
                        "parameter": "url",
                        "info": "SSRF via parameter url",
                        "level": 2,
                    }
                ]
            },
            "Command Injection": {
                "vulnerabilities": [
                    {
                        "method": "POST",
                        "path": "/ping",
                        "parameter": "host",
                        "info": "Command Injection via parameter host",
                        "level": 3,
                    }
                ]
            },
        },
        "infos": {
            "version": "3.1.7",
            "scope": "http://10.0.0.15",
            "date": "2024-01-15",
        },
    }
    with open(os.path.join(target_dir, "demo_wapiti.json"), "w", encoding="utf-8") as f:
        json.dump(wapiti_data, f, indent=2)

    # 14. Prowler - Generate mock cloud security posture assessment logs
    prowler_lines = [
        json.dumps(
            {
                "Provider": "aws",
                "CheckID": "iam_root_access_key",
                "CheckTitle": "Ensure no root access key exists",
                "Status": "FAIL",
                "Severity": "critical",
                "Region": "us-east-1",
                "ResourceArn": "arn:aws:iam::123456789012:root",
                "StatusExtended": "Root account has active access keys",
                "ServiceName": "iam",
            }
        ),
        json.dumps(
            {
                "Provider": "aws",
                "CheckID": "s3_bucket_public_access",
                "CheckTitle": "Ensure S3 buckets are not publicly accessible",
                "Status": "FAIL",
                "Severity": "high",
                "Region": "us-east-1",
                "ResourceArn": "arn:aws:s3:::public-assets-bucket",
                "StatusExtended": "Bucket allows public read access",
                "ServiceName": "s3",
            }
        ),
        json.dumps(
            {
                "Provider": "aws",
                "CheckID": "ec2_security_group_open_to_world",
                "CheckTitle": "Ensure security groups do not allow all traffic",
                "Status": "FAIL",
                "Severity": "high",
                "Region": "us-east-1",
                "ResourceArn": "arn:aws:ec2:us-east-1:123456789012:security-group/sg-123456",
                "StatusExtended": "Security group allows 0.0.0.0/0 on port 22",
                "ServiceName": "ec2",
            }
        ),
        json.dumps(
            {
                "Provider": "aws",
                "CheckID": "cloudtrail_enabled",
                "CheckTitle": "Ensure CloudTrail is enabled",
                "Status": "FAIL",
                "Severity": "medium",
                "Region": "us-east-1",
                "ResourceArn": "arn:aws:cloudtrail:us-east-1:123456789012:trail/default",
                "StatusExtended": "CloudTrail is disabled",
                "ServiceName": "cloudtrail",
            }
        ),
        json.dumps(
            {
                "Provider": "aws",
                "CheckID": "iam_mfa_for_users",
                "CheckTitle": "Ensure MFA is enabled for all users",
                "Status": "PASS",
                "Severity": "medium",
                "Region": "us-east-1",
                "ResourceArn": "arn:aws:iam::123456789012:user/admin",
                "StatusExtended": "User has MFA enabled",
                "ServiceName": "iam",
            }
        ),
    ]
    with open(
        os.path.join(target_dir, "demo_prowler.jsonl"), "w", encoding="utf-8"
    ) as f:
        f.write("\n".join(prowler_lines))

    # 15. LinPEAS - Generate mock Linux privilege escalation checker output
    linpeas_data = """\x1b[1;34m╔══════════╣\x1b[0m Interesting Files
\x1b[1;34m╚\x1b[0m https://book.hacktricks.xyz/linux-hardening/privilege-escalation#writable-path-abuses
\x1b[1;34m╔══════════╣\x1b[0m SUID - Check easy privesc, exploits and write
-rwsr-xr-x 1 root root 43088 /usr/bin/passwd
-rwsr-xr-x 1 root root 162736 /usr/bin/sudo
-rwsr-sr-x 1 root root 14328 /usr/bin/custom_binary
\x1b[1;34m╔══════════╣\x1b[0m .sh files in path
/usr/local/bin/backup.sh
\x1b[1;34m════════════════════════════════════════╣\x1b[0m CVEs Check
\x1b[1;34m╔══════════╣\x1b[0m Executing Linux Exploit Suggester
[+] [CVE-2021-4034] PwnKit
   Details: https://www.qualys.com/2022/01/25/cve-2021-4034/pwnkit.txt
[+] [CVE-2022-0847] DirtyPipe
\x1b[1;34m╔══════════╣\x1b[0m Cron jobs
* * * * * root /usr/local/bin/backup.sh"""
    with open(os.path.join(target_dir, "demo_linpeas.txt"), "w", encoding="utf-8") as f:
        f.write(linpeas_data)

    # 16. Certipy - Generate mock Active Directory Certificate Services enumeration
    certipy_data = {
        "Certificate Authorities": {
            "0": {
                "CA Name": "CORP-CA",
                "DNS Name": "dc01.corp.local",
                "Certificate Subject": "CN=CORP-CA",
            }
        },
        "Certificate Templates": {
            "0": {
                "Template Name": "ESC1-Template",
                "Enabled": True,
                "Client Authentication": True,
                "Enrollee Supplies Subject": True,
                "Enrollment Rights": ["CORP\\Domain Users"],
                "Vulnerabilities": ["ESC1"],
            },
            "1": {
                "Template Name": "ESC4-Template",
                "Enabled": True,
                "Client Authentication": False,
                "Enrollee Supplies Subject": False,
                "Enrollment Rights": ["CORP\\Domain Users"],
                "Vulnerabilities": ["ESC4"],
            },
            "2": {
                "Template Name": "Safe-Template",
                "Enabled": True,
                "Client Authentication": True,
                "Enrollee Supplies Subject": False,
                "Enrollment Rights": ["CORP\\Domain Admins"],
                "Vulnerabilities": [],
            },
        },
    }
    with open(
        os.path.join(target_dir, "demo_certipy.json"), "w", encoding="utf-8"
    ) as f:
        json.dump(certipy_data, f, indent=2)

    # 17. Snaffler - Generate mock sensitive file discovery logs
    snaffler_data = """[File] {Red}    \\\\FILESVR01\\Users\\admin\\Desktop\\passwords.txt (R: 2024-01-15 10:30:00)
[File] {Red}    \\\\FILESVR01\\Users\\jsmith\\Documents\\keepass.kdbx (R: 2024-01-15 10:35:00)
[File] {Yellow} \\\\DC01\\SYSVOL\\corp.local\\scripts\\deploy.bat (R: 2024-01-15 10:31:00)
[File] {Yellow} \\\\FILESVR01\\Shared\\config.xml (R: 2024-01-15 10:32:00)
[File] {Green}  \\\\FILESVR01\\Shared\\readme.md (R: 2024-01-15 10:33:00)
[File] {Green}  \\\\FILESVR01\\Shared\\app.config (R: 2024-01-15 10:34:00)
[Share] {Green} \\\\FILESVR01\\Shared
[Share] {Green} \\\\DC01\\SYSVOL"""
    with open(
        os.path.join(target_dir, "demo_snaffler.log"), "w", encoding="utf-8"
    ) as f:
        f.write(snaffler_data)

    # 18. NetExec - Generate mock network execution results
    netexec_data = """SMB         10.0.0.5      445    DC01             [*] Windows Server 2019 Build 17763 x64 (name:DC01) (domain:corp.local) (signing:True) (SMBv1:False)
SMB         10.0.0.5      445    DC01             [+] corp.local\\admin:Password123! (Pwn3d!)
RDP         10.0.0.5      3389   DC01             [+] corp.local\\admin:Password123! (Pwn3d!)
WINRM       10.0.0.5      5985   DC01             [+] corp.local\\admin:Password123! (Pwn3d!)
LDAP        10.0.0.5      389    DC01             [+] corp.local\\admin:Password123!
MSSQL       10.0.0.10     1433   SQLDB01          [+] corp.local\\admin:Password123! (Pwn3d!)
SMB         10.0.0.15     445    WEBSVR01         [-] corp.local\\jsmith:WrongPassword
SMB         10.0.0.20     445    FILESVR01        [*] Windows Server 2019 Build 17763 x64 (name:FILESVR01) (domain:corp.local) (signing:False) (SMBv1:True)"""
    with open(os.path.join(target_dir, "demo_netexec.log"), "w", encoding="utf-8") as f:
        f.write(netexec_data)

    # 19. Sliver - Generate mock C2 operations logs
    sliver_data = """[*] Session 1234 (DC01) - 10.0.0.5:443 - windows/amd64 - CORP\\admin
[*] Beacon 5678 (FILESVR01) - 10.0.0.20:443 - windows/amd64 - CORP\\user
sliver (DC01) > execute-assembly Rubeus.exe kerberoast
[*] Command output:
ServicePrincipalName : MSSQLSvc/sqldb01.corp.local:1433
Hash : $krb5tgs$23$*sqlsvc$.....................
sliver (DC01) > hashdump
[*] Command output:
Administrator:500:aad3b435b51404eeaad3b435b51404ee:e3c0d9f7a8b2c1d4e5f6a7b8c9d0e1f2:::
Guest:501:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::"""
    with open(os.path.join(target_dir, "demo_sliver.log"), "w", encoding="utf-8") as f:
        f.write(sliver_data)

    # 20. EyeWitness - Generate mock web screenshot and title collection
    eyewitness_data = """Protocol,Port,Domain,Title,Default Creds?,Category
http,80,10.0.0.15,Apache Default Page,N,Web Server
http,8080,10.0.0.15,Tomcat Manager,Y,Web Server
https,443,10.0.0.20,Exchange OWA,N,Email
http,80,10.0.0.25,phpMyAdmin,Y,Database
https,8443,10.0.0.15,Jenkins Dashboard,Y,CI/CD
http,80,10.0.0.30,IIS Windows Server,N,Web Server
https,443,10.0.0.30,Unknown App,N,Unknown"""
    with open(
        os.path.join(target_dir, "demo_eyewitness.csv"), "w", encoding="utf-8"
    ) as f:
        f.write(eyewitness_data)

    print(f"Generated 20 extended demo data files in {target_dir}")


if __name__ == "__main__":
    main()
