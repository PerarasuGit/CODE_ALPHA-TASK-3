#!/usr/bin/env python3
"""
static_analyzer.py
==================
CodeAlpha Cybersecurity Internship — Task 3: Secure Coding Review
Static analysis tool for Java source files.

Detects common security vulnerabilities using pattern-matching rules
(simulating the type of checks performed by tools like SpotBugs, SonarQube,
PMD Security, and OWASP Dependency-Check).

Usage:
    python3 static_analyzer.py <JavaFile.java>
    python3 static_analyzer.py <JavaFile.java> --json
    python3 static_analyzer.py <JavaFile.java> --report findings.txt
"""

import re
import sys
import json
import argparse
from dataclasses import dataclass, field, asdict
from typing import List, Optional
from pathlib import Path
from datetime import datetime


# ─── Severity levels ──────────────────────────────────────────────────────────
CRITICAL = "CRITICAL"
HIGH     = "HIGH"
MEDIUM   = "MEDIUM"
LOW      = "LOW"
INFO     = "INFO"

SEVERITY_ORDER = {CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4}

SEVERITY_COLORS = {
    CRITICAL: "\033[1;31m",   # bold red
    HIGH:     "\033[0;31m",   # red
    MEDIUM:   "\033[0;33m",   # yellow
    LOW:      "\033[0;34m",   # blue
    INFO:     "\033[0;37m",   # grey
}
RESET = "\033[0m"
BOLD  = "\033[1m"
CYAN  = "\033[0;36m"
GREEN = "\033[0;32m"


# ─── Finding data class ───────────────────────────────────────────────────────
@dataclass
class Finding:
    vuln_id:     str
    title:       str
    severity:    str
    cwe_id:      str
    owasp:       str
    line:        int
    snippet:     str
    description: str
    impact:      str
    remediation: str
    references:  List[str] = field(default_factory=list)


# ─── Detection rules ──────────────────────────────────────────────────────────
RULES = [
    # ── SQL Injection ──────────────────────────────────────────────────────────
    {
        "id":          "V-01",
        "title":       "SQL Injection via String Concatenation",
        "severity":    CRITICAL,
        "cwe":         "CWE-89",
        "owasp":       "A03:2021 – Injection",
        "patterns":    [
            r'\"SELECT.*\"\s*\+',
            r'\"INSERT.*\"\s*\+',
            r'\"UPDATE.*\"\s*\+',
            r'\"DELETE.*\"\s*\+',
            r'createStatement\(\)',
            r'stmt\.execute(Query|Update)\(',
        ],
        "description": (
            "User-supplied input is concatenated directly into SQL queries using "
            "string concatenation and Statement (not PreparedStatement). An attacker "
            "can inject arbitrary SQL syntax to bypass authentication, dump data, "
            "modify records, or drop tables."
        ),
        "impact": (
            "Complete database compromise. Authentication bypass. Data exfiltration. "
            "Data destruction. Potential server-side command execution via xp_cmdshell."
        ),
        "remediation": (
            "Replace Statement with PreparedStatement and use positional parameters "
            "(?). Never concatenate user input into SQL strings. Use an ORM (Hibernate, "
            "JPA) or query builder as an additional layer."
        ),
        "refs": [
            "https://owasp.org/www-community/attacks/SQL_Injection",
            "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html",
            "https://cwe.mitre.org/data/definitions/89.html",
        ]
    },
    # ── Hardcoded Credentials ─────────────────────────────────────────────────
    {
        "id":          "V-02",
        "title":       "Hardcoded Credentials in Source Code",
        "severity":    CRITICAL,
        "cwe":         "CWE-798",
        "owasp":       "A07:2021 – Identification and Authentication Failures",
        "patterns":    [
            r'(password|passwd|pwd|secret|apikey|api_key)\s*=\s*"[^"]{4,}"',
            r'DB_PASSWORD\s*=\s*"',
            r'DB_USER\s*=\s*"',
        ],
        "description": (
            "Database credentials (username and password) are hardcoded as string "
            "literals in the source file. Anyone with read access to the repository, "
            "build artefact, or decompiled bytecode can extract these credentials."
        ),
        "impact": (
            "Full database access with the hardcoded credentials. Credentials cannot "
            "be rotated without a code change and redeployment. Leaked via version "
            "control history even if later removed."
        ),
        "remediation": (
            "Load credentials from environment variables (System.getenv()), a secrets "
            "manager (AWS Secrets Manager, HashiCorp Vault), or an encrypted properties "
            "file outside the repository. Never commit credentials to source control."
        ),
        "refs": [
            "https://cwe.mitre.org/data/definitions/798.html",
            "https://owasp.org/www-project-top-ten/2021/A07_2021-Identification_and_Authentication_Failures",
        ]
    },
    # ── Plaintext Password Storage ────────────────────────────────────────────
    {
        "id":          "V-03",
        "title":       "Plaintext Password Storage",
        "severity":    CRITICAL,
        "cwe":         "CWE-256",
        "owasp":       "A02:2021 – Cryptographic Failures",
        "patterns":    [
            r'INSERT INTO users.*password',
            r'VALUES.*password\)',
        ],
        "description": (
            "Passwords are inserted into the database as plain text strings. "
            "A database breach immediately exposes every user's actual password. "
            "These passwords may be reused on other services."
        ),
        "impact": (
            "Complete exposure of all user passwords in the event of a database breach. "
            "Credential stuffing attacks against other services. Regulatory penalties "
            "(GDPR, PCI-DSS)."
        ),
        "remediation": (
            "Hash passwords with BCrypt (work factor ≥12), Argon2id, or scrypt before "
            "storage. Never store, log, or transmit plaintext passwords. Use "
            "BCrypt.hashpw(password, BCrypt.gensalt(12)) and BCrypt.checkpw() for "
            "verification."
        ),
        "refs": [
            "https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html",
            "https://cwe.mitre.org/data/definitions/256.html",
        ]
    },
    # ── XSS ──────────────────────────────────────────────────────────────────
    {
        "id":          "V-04",
        "title":       "Reflected Cross-Site Scripting (XSS)",
        "severity":    HIGH,
        "cwe":         "CWE-79",
        "owasp":       "A03:2021 – Injection",
        "patterns":    [
            r'getParameter\(.*\)',
            r'println\(.*\+.*query',
            r'out\.print.*\+.*req\.',
            r'println.*\+.*param',
        ],
        "description": (
            "User-supplied request parameters are written directly into the HTML "
            "response without HTML encoding. An attacker can inject a script tag "
            "that executes in the victim's browser, stealing session cookies or "
            "performing actions on the user's behalf."
        ),
        "impact": (
            "Session hijacking via cookie theft. Account takeover. Defacement. "
            "Keylogging. Redirection to malicious sites. Drive-by malware installation."
        ),
        "remediation": (
            "HTML-encode all user-controlled output using the OWASP Java Encoder "
            "library: Encode.forHtml(value). Set Content-Security-Policy response "
            "headers. Use a templating engine (Thymeleaf, FreeMarker) with "
            "auto-escaping enabled."
        ),
        "refs": [
            "https://owasp.org/www-community/attacks/xss/",
            "https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html",
            "https://github.com/OWASP/owasp-java-encoder",
        ]
    },
    # ── Path Traversal ────────────────────────────────────────────────────────
    {
        "id":          "V-05",
        "title":       "Path Traversal / Arbitrary File Read",
        "severity":    HIGH,
        "cwe":         "CWE-22",
        "owasp":       "A01:2021 – Broken Access Control",
        "patterns":    [
            r'new File\(".*"\s*\+\s*filename\)',
            r'new FileReader\(file\)',
            r'FileInputStream.*\+.*filename',
        ],
        "description": (
            "The filename parameter is appended to a base directory path without "
            "validation or canonicalisation. An attacker can supply '../../../etc/passwd' "
            "to traverse outside the intended directory and read arbitrary server files."
        ),
        "impact": (
            "Read of sensitive server files: /etc/passwd, /etc/shadow, application "
            "config files, private keys, environment files, source code. "
            "In write contexts: overwrite system files or upload web shells."
        ),
        "remediation": (
            "Resolve the full path with Path.resolve().normalize() and verify it "
            "starts with the allowed base directory using Path.startsWith(). "
            "Whitelist allowed filenames using a strict regex. Reject any filename "
            "containing '..' or absolute path separators."
        ),
        "refs": [
            "https://owasp.org/www-community/attacks/Path_Traversal",
            "https://cwe.mitre.org/data/definitions/22.html",
        ]
    },
    # ── Insecure Deserialization ───────────────────────────────────────────────
    {
        "id":          "V-06",
        "title":       "Insecure Deserialization — Remote Code Execution Risk",
        "severity":    CRITICAL,
        "cwe":         "CWE-502",
        "owasp":       "A08:2021 – Software and Data Integrity Failures",
        "patterns":    [
            r'ObjectInputStream',
            r'readObject\(\)',
            r'new ObjectInputStream',
        ],
        "description": (
            "Java's native ObjectInputStream is used to deserialize data received "
            "directly from the HTTP request body. An attacker can send a crafted "
            "serialized object (gadget chain) that executes arbitrary code on the "
            "server during deserialization — Remote Code Execution (RCE)."
        ),
        "impact": (
            "Remote Code Execution on the server. Full system compromise. "
            "Data exfiltration, ransomware deployment, pivoting to internal network. "
            "Exploited in real-world attacks against Apache Commons, WebLogic, Jenkins."
        ),
        "remediation": (
            "Never deserialize untrusted data using Java's native serialization. "
            "Replace with JSON (Jackson with default typing NONE), XML (with XXE "
            "disabled), or Protocol Buffers. If serialization is unavoidable, use "
            "a serialization filter (ObjectInputFilter, JEP 290) to whitelist allowed classes."
        ),
        "refs": [
            "https://owasp.org/www-community/vulnerabilities/Deserialization_of_untrusted_data",
            "https://cwe.mitre.org/data/definitions/502.html",
            "https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html",
        ]
    },
    # ── Sensitive Data in Logs ────────────────────────────────────────────────
    {
        "id":          "V-07",
        "title":       "Sensitive Data Exposure in Logs",
        "severity":    HIGH,
        "cwe":         "CWE-532",
        "owasp":       "A02:2021 – Cryptographic Failures",
        "patterns":    [
            r'println.*[Pp]assword',
            r'log.*[Pp]assword',
            r'System\.out\.print.*password',
            r'logger\.(info|debug|warn).*password',
        ],
        "description": (
            "User passwords are written to application logs via System.out.println(). "
            "Log files are often forwarded to centralised logging systems (ELK, Splunk), "
            "stored long-term, and accessible to operations staff who should not have "
            "access to plaintext passwords."
        ),
        "impact": (
            "Plaintext password exposure to anyone with log access. Breach of least "
            "privilege. GDPR/PCI-DSS violation. Credential exposure if logs are "
            "stored in unencrypted log aggregation systems."
        ),
        "remediation": (
            "Never log passwords, tokens, credit card numbers, SSNs, or other "
            "sensitive data. Log only non-sensitive identifiers (username, user ID). "
            "Use a structured logging framework (SLF4J + Logback) with log scrubbing. "
            "Implement log retention policies and access controls."
        ),
        "refs": [
            "https://cwe.mitre.org/data/definitions/532.html",
            "https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html",
        ]
    },
    # ── Error Information Disclosure ──────────────────────────────────────────
    {
        "id":          "V-08",
        "title":       "Information Disclosure via Stack Trace in Response",
        "severity":    MEDIUM,
        "cwe":         "CWE-209",
        "owasp":       "A05:2021 – Security Misconfiguration",
        "patterns":    [
            r'e\.printStackTrace\(resp\.getWriter',
            r'printStackTrace\(.*Writer',
            r'e\.getMessage\(\).*resp',
        ],
        "description": (
            "Exception stack traces are written directly to the HTTP response. "
            "Stack traces reveal internal class names, file paths, line numbers, "
            "database schema structure, and framework versions — valuable information "
            "for an attacker planning a targeted attack."
        ),
        "impact": (
            "Information disclosure enabling targeted attacks. Reveals: internal "
            "package structure, DB schema, framework/library versions with known CVEs, "
            "server paths. Reduces attacker effort significantly."
        ),
        "remediation": (
            "Log full exceptions server-side with a correlation ID. Return only a "
            "generic error message and the correlation ID to the client. "
            "Use resp.sendError(SC_INTERNAL_SERVER_ERROR, 'An error occurred'). "
            "Configure a global exception handler (ExceptionMapper, ErrorController)."
        ),
        "refs": [
            "https://cwe.mitre.org/data/definitions/209.html",
            "https://owasp.org/www-project-web-security-testing-guide/",
        ]
    },
    # ── Session Fixation ──────────────────────────────────────────────────────
    {
        "id":          "V-09",
        "title":       "Session Fixation — Session Not Regenerated After Login",
        "severity":    HIGH,
        "cwe":         "CWE-384",
        "owasp":       "A07:2021 – Identification and Authentication Failures",
        "patterns":    [
            r'getSession\(true\)',
            r'getSession\(\)',
        ],
        "description": (
            "The session is obtained with getSession(true) without first invalidating "
            "the pre-authentication session. An attacker who knows or fixes a session "
            "ID before login can hijack the authenticated session after the victim logs in."
        ),
        "impact": (
            "Complete account takeover without knowing credentials. Attacker gains full "
            "access to the victim's authenticated session, bypassing all authentication."
        ),
        "remediation": (
            "Invalidate the existing session before authentication succeeds: "
            "session.invalidate(). Create a new session with req.getSession(true) "
            "after successful authentication. Set HttpOnly and Secure flags on the "
            "session cookie. Implement session timeout (setMaxInactiveInterval)."
        ),
        "refs": [
            "https://owasp.org/www-community/attacks/Session_fixation",
            "https://cwe.mitre.org/data/definitions/384.html",
        ]
    },
    # ── IDOR ──────────────────────────────────────────────────────────────────
    {
        "id":          "V-10",
        "title":       "Insecure Direct Object Reference (IDOR)",
        "severity":    HIGH,
        "cwe":         "CWE-639",
        "owasp":       "A01:2021 – Broken Access Control",
        "patterns":    [
            r'WHERE id\s*=\s*.*userId',
            r'WHERE id\s*=.*\+',
        ],
        "description": (
            "The getUserById endpoint accepts a userId parameter and queries the "
            "database without verifying that the authenticated user is authorised "
            "to view that record. Any authenticated user can access any other user's "
            "data by changing the userId in the request."
        ),
        "impact": (
            "Unauthorised access to all user records in the system. Exposure of PII, "
            "sensitive user data, and internal roles. Full horizontal privilege "
            "escalation across all accounts."
        ),
        "remediation": (
            "Always verify authorisation before serving a resource: check that the "
            "requesting user's session userId matches the requested userId, or that "
            "the user has an administrative role. Implement a centralised authorisation "
            "service (Spring Security, Apache Shiro)."
        ),
        "refs": [
            "https://owasp.org/www-community/attacks/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet",
            "https://cwe.mitre.org/data/definitions/639.html",
        ]
    },
]


# ─── Scanner ──────────────────────────────────────────────────────────────────
def scan_file(filepath: str) -> List[Finding]:
    path = Path(filepath)
    if not path.exists():
        print(f"[ERROR] File not found: {filepath}")
        sys.exit(1)

    lines = path.read_text(encoding="utf-8").splitlines()
    findings: List[Finding] = []

    for rule in RULES:
        hit_lines = []
        for i, line in enumerate(lines, start=1):
            for pat in rule["patterns"]:
                if re.search(pat, line, re.IGNORECASE):
                    hit_lines.append((i, line.strip()))
                    break  # one hit per line per rule

        if hit_lines:
            # report finding for first hit line
            first_line, first_snippet = hit_lines[0]
            findings.append(Finding(
                vuln_id     = rule["id"],
                title       = rule["title"],
                severity    = rule["severity"],
                cwe_id      = rule["cwe"],
                owasp       = rule["owasp"],
                line        = first_line,
                snippet     = first_snippet[:120],
                description = rule["description"],
                impact      = rule["impact"],
                remediation = rule["remediation"],
                references  = rule["refs"],
            ))

    # Sort by severity
    findings.sort(key=lambda f: SEVERITY_ORDER[f.severity])
    return findings


# ─── Reporters ────────────────────────────────────────────────────────────────
def print_banner(filepath: str, findings: List[Finding]):
    print()
    print(f"{BOLD}{'═'*72}{RESET}")
    print(f"{BOLD}  CodeAlpha Secure Coding Review — Static Analyser{RESET}")
    print(f"{BOLD}  Task 3 · Java Security Audit{RESET}")
    print(f"{'═'*72}{RESET}")
    print(f"  {CYAN}File    :{RESET} {filepath}")
    print(f"  {CYAN}Date    :{RESET} {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"  {CYAN}Findings:{RESET} {len(findings)}")

    counts = {s: sum(1 for f in findings if f.severity == s)
              for s in [CRITICAL, HIGH, MEDIUM, LOW, INFO]}

    print(f"  {CYAN}Summary :{RESET} "
          f"{SEVERITY_COLORS[CRITICAL]}{counts[CRITICAL]} CRITICAL{RESET}  "
          f"{SEVERITY_COLORS[HIGH]}{counts[HIGH]} HIGH{RESET}  "
          f"{SEVERITY_COLORS[MEDIUM]}{counts[MEDIUM]} MEDIUM{RESET}  "
          f"{SEVERITY_COLORS[LOW]}{counts[LOW]} LOW{RESET}")
    print(f"{'═'*72}\n")


def print_findings(findings: List[Finding]):
    for f in findings:
        col = SEVERITY_COLORS[f.severity]
        print(f"{col}{'─'*72}{RESET}")
        print(f"  {BOLD}[{f.vuln_id}] {f.title}{RESET}")
        print(f"  {col}Severity :{RESET} {f.severity}   {CYAN}CWE:{RESET} {f.cwe_id}   {CYAN}OWASP:{RESET} {f.owasp}")
        print(f"  {CYAN}Line     :{RESET} {f.line}")
        print(f"  {CYAN}Snippet  :{RESET} {f.snippet}")
        print()
        print(f"  {BOLD}Description:{RESET}")
        for para_line in _wrap(f.description, 68):
            print(f"    {para_line}")
        print()
        print(f"  {BOLD}Impact:{RESET}")
        for para_line in _wrap(f.impact, 68):
            print(f"    {para_line}")
        print()
        print(f"  {BOLD}Remediation:{RESET}")
        for para_line in _wrap(f.remediation, 68):
            print(f"    {para_line}")
        print()
        print(f"  {BOLD}References:{RESET}")
        for ref in f.references:
            print(f"    • {ref}")
        print()

    print(f"{GREEN}{'═'*72}")
    print(f"  Scan complete. {len(findings)} vulnerabilities found.")
    print(f"{'═'*72}{RESET}\n")


def _wrap(text: str, width: int) -> List[str]:
    """Simple word-wrap."""
    words = text.split()
    lines, cur = [], ""
    for w in words:
        if len(cur) + len(w) + 1 > width:
            lines.append(cur)
            cur = w
        else:
            cur = (cur + " " + w).strip()
    if cur:
        lines.append(cur)
    return lines


def save_report(findings: List[Finding], filepath: str, source_file: str):
    with open(filepath, "w", encoding="utf-8") as f:
        f.write("=" * 72 + "\n")
        f.write("CodeAlpha Secure Coding Review — Static Analysis Report\n")
        f.write("Task 3 · Java Security Audit\n")
        f.write("=" * 72 + "\n")
        f.write(f"Source File : {source_file}\n")
        f.write(f"Generated   : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write(f"Total Findings: {len(findings)}\n\n")

        for finding in findings:
            f.write("-" * 72 + "\n")
            f.write(f"[{finding.vuln_id}] {finding.title}\n")
            f.write(f"Severity   : {finding.severity}\n")
            f.write(f"CWE        : {finding.cwe_id}\n")
            f.write(f"OWASP      : {finding.owasp}\n")
            f.write(f"Line       : {finding.line}\n")
            f.write(f"Snippet    : {finding.snippet}\n\n")
            f.write(f"Description:\n  {finding.description}\n\n")
            f.write(f"Impact:\n  {finding.impact}\n\n")
            f.write(f"Remediation:\n  {finding.remediation}\n\n")
            f.write("References:\n")
            for ref in finding.references:
                f.write(f"  - {ref}\n")
            f.write("\n")

        f.write("=" * 72 + "\n")
        f.write(f"End of Report\n")

    print(f"{GREEN}[+] Report saved to: {filepath}{RESET}")


# ─── Entry point ──────────────────────────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(
        description="CodeAlpha Java Static Security Analyser — Task 3"
    )
    parser.add_argument("file",      help="Java source file to analyse")
    parser.add_argument("--json",    action="store_true", help="Output findings as JSON")
    parser.add_argument("--report",  metavar="FILE",      help="Save text report to FILE")
    args = parser.parse_args()

    findings = scan_file(args.file)

    if args.json:
        print(json.dumps([asdict(f) for f in findings], indent=2))
        return

    print_banner(args.file, findings)
    print_findings(findings)

    if args.report:
        save_report(findings, args.report, args.file)


if __name__ == "__main__":
    main()
