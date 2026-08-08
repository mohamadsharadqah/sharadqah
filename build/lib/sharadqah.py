#!/usr/bin/env python3

import argparse
import html
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import time

from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from http.cookies import SimpleCookie
from urllib.parse import urlparse, urljoin

import requests
from bs4 import BeautifulSoup
from concurrent.futures import ThreadPoolExecutor


# =========================================================
# Colors
# =========================================================

G = "\033[92m"
Y = "\033[93m"
R = "\033[91m"
C = "\033[96m"
W = "\033[0m"


# =========================================================
# Finding Model
# =========================================================

@dataclass
class Finding:
    severity: str
    title: str
    evidence: str
    recommendation: str
    category: str = "General"


# =========================================================
# Banner
# =========================================================

def print_banner():
    print(C + r"""
   _____ _                     _             _
  / ____| |                   | |           | |
 | (___ | |__   __ _ _ __ __ _| | __ _  ___| |__
  \___ \| '_ \ / _` | '__/ _` | |/ _` |/ __| '_ \
  ____) | | | | (_| | | | (_| | | (_| | (__| | | |
 |_____/|_| |_|\__,_|_|  \__,_|_|\__,_|\___|_| |_|

        Sharadqah Web Security Scanner
""" + W)

    print(Y + " Academic Web Vulnerability Assessment Framework" + W)
    print(G + " Developed by Mohamad Khaled Sharadqah" + W)
    print("=" * 65)


# =========================================================
# Utility
# =========================================================

def severity_rank(severity):
    order = {
        "CRITICAL": 5,
        "HIGH": 4,
        "MEDIUM": 3,
        "LOW": 2,
        "INFO": 1,
    }

    return order.get(severity.upper(), 0)


def run_external(command, timeout=150):
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            shell=False
        )

        output = result.stdout

        if result.stderr:
            output += "\n" + result.stderr

        return output.strip()

    except subprocess.TimeoutExpired:
        return "Tool execution timed out."

    except FileNotFoundError:
        return f"Tool not installed: {command[0]}"

    except Exception as e:
        return str(e)


# =========================================================
# Scanner
# =========================================================

class SharadqahScanner:

    def __init__(self, target, timeout=7, insecure=False):
        self.original_target = target

        if not target.startswith(("http://", "https://")):
            target = "https://" + target

        parsed = urlparse(target)

        if not parsed.hostname:
            raise ValueError("Invalid target URL")

        self.url = target.rstrip("/")
        self.host = parsed.hostname
        self.scheme = parsed.scheme
        self.port = parsed.port

        self.timeout = timeout
        self.insecure = insecure

        self.findings = []
        self.raw_headers = ""
        self.page_html = ""
        self.final_url = self.url
        self.server_status = None

        self.nmap_output = ""
        self.nikto_output = ""

        self.session = requests.Session()

        self.session.headers.update({
            "User-Agent":
                "Sharadqah-Academic-Security-Scanner/1.0"
        })

        if insecure:
            requests.packages.urllib3.disable_warnings(
                requests.packages.urllib3.exceptions.InsecureRequestWarning
            )

    # -----------------------------------------------------

    def add_finding(
        self,
        severity,
        title,
        evidence,
        recommendation,
        category="General"
    ):

        self.findings.append(
            Finding(
                severity=severity,
                title=title,
                evidence=evidence,
                recommendation=recommendation,
                category=category
            )
        )

    # -----------------------------------------------------

    def request(self, method, url=None, **kwargs):

        if url is None:
            url = self.final_url

        parsed = urlparse(url)

        # Prevent accidentally scanning a different host
        if parsed.hostname != self.host:
            return None

        try:

            response = self.session.request(
                method,
                url,
                timeout=self.timeout,
                verify=not self.insecure,
                allow_redirects=False,
                **kwargs
            )

            return response

        except requests.exceptions.SSLError as e:

            self.add_finding(
                "HIGH",
                "TLS Certificate Validation Failed",
                str(e),
                "Install a valid trusted TLS certificate.",
                "TLS"
            )

            return None

        except requests.RequestException as e:

            self.add_finding(
                "INFO",
                "HTTP Request Error",
                str(e),
                "Verify target availability and network connectivity.",
                "Connectivity"
            )

            return None

    # -----------------------------------------------------
    # Initial Request
    # -----------------------------------------------------

    def initial_request(self):

        current_url = self.url

        for _ in range(5):

            response = self.request(
                "GET",
                current_url
            )

            if response is None:
                return

            self.server_status = response.status_code

            if response.status_code in (
                301, 302, 303, 307, 308
            ):

                location = response.headers.get("Location")

                if not location:
                    break

                next_url = urljoin(
                    current_url,
                    location
                )

                next_parsed = urlparse(next_url)

                if next_parsed.hostname != self.host:

                    self.add_finding(
                        "INFO",
                        "External Redirect Detected",
                        f"{current_url} -> {next_url}",
                        "Review external redirect destination.",
                        "Redirect"
                    )

                    break

                current_url = next_url
                continue

            self.final_url = current_url
            self.raw_headers = "\n".join(
                f"{k}: {v}"
                for k, v in response.headers.items()
            )

            self.page_html = response.text

            self.response = response

            break

    # =====================================================
    # Security Headers
    # =====================================================

    def check_security_headers(self):

        if not hasattr(self, "response"):
            return

        headers = self.response.headers

        required_headers = {

            "Content-Security-Policy": (
                "MEDIUM",
                "Content Security Policy Missing",
                "Implement Content-Security-Policy to reduce browser-based attacks."
            ),

            "Strict-Transport-Security": (
                "MEDIUM",
                "HSTS Header Missing",
                "Enable Strict-Transport-Security on HTTPS websites."
            ),

            "X-Content-Type-Options": (
                "LOW",
                "X-Content-Type-Options Missing",
                "Set X-Content-Type-Options: nosniff."
            ),

            "Referrer-Policy": (
                "LOW",
                "Referrer-Policy Missing",
                "Configure an appropriate Referrer-Policy."
            ),

            "Permissions-Policy": (
                "INFO",
                "Permissions-Policy Missing",
                "Consider defining Permissions-Policy."
            )
        }

        for header, data in required_headers.items():

            if header == "Strict-Transport-Security":

                if urlparse(self.final_url).scheme != "https":
                    continue

            if header not in headers:

                severity, title, recommendation = data

                self.add_finding(
                    severity,
                    title,
                    f"{header} was not returned.",
                    recommendation,
                    "Security Headers"
                )

        # Clickjacking
        xframe = headers.get("X-Frame-Options")
        csp = headers.get(
            "Content-Security-Policy",
            ""
        )

        if not xframe and "frame-ancestors" not in csp.lower():

            self.add_finding(
                "MEDIUM",
                "Potential Clickjacking Protection Missing",
                "Neither X-Frame-Options nor CSP frame-ancestors was found.",
                "Configure X-Frame-Options or CSP frame-ancestors.",
                "Clickjacking"
            )

    # =====================================================
    # Server Disclosure
    # =====================================================

    def check_information_disclosure(self):

        if not hasattr(self, "response"):
            return

        headers = self.response.headers

        server = headers.get("Server")

        if server:

            self.add_finding(
                "LOW",
                "Server Information Disclosure",
                f"Server: {server}",
                "Reduce unnecessary web server version disclosure.",
                "Information Disclosure"
            )

        powered = headers.get("X-Powered-By")

        if powered:

            self.add_finding(
                "LOW",
                "Technology Information Disclosure",
                f"X-Powered-By: {powered}",
                "Remove unnecessary X-Powered-By headers.",
                "Information Disclosure"
            )

    # =====================================================
    # Cookies
    # =====================================================

    def check_cookies(self):

        if not hasattr(self, "response"):
            return

        try:

            headers = self.response.raw.headers

            if hasattr(headers, "getlist"):
                cookie_headers = headers.getlist(
                    "Set-Cookie"
                )
            else:
                value = self.response.headers.get(
                    "Set-Cookie"
                )

                cookie_headers = [value] if value else []

        except Exception:
            cookie_headers = []

        for header in cookie_headers:

            cookie = SimpleCookie()

            try:
                cookie.load(header)
            except Exception:
                continue

            for name, morsel in cookie.items():

                lname = name.lower()

                important = any(
                    word in lname
                    for word in (
                        "session",
                        "sid",
                        "auth",
                        "token",
                        "jwt"
                    )
                )

                if not morsel["httponly"]:

                    self.add_finding(
                        "MEDIUM" if important else "LOW",
                        "Cookie Missing HttpOnly Flag",
                        f"Cookie: {name}",
                        "Set HttpOnly on sensitive cookies.",
                        "Session Security"
                    )

                if (
                    urlparse(self.final_url).scheme == "https"
                    and not morsel["secure"]
                ):

                    self.add_finding(
                        "MEDIUM" if important else "LOW",
                        "Cookie Missing Secure Flag",
                        f"Cookie: {name}",
                        "Set Secure on cookies transmitted over HTTPS.",
                        "Session Security"
                    )

                if not morsel["samesite"]:

                    self.add_finding(
                        "LOW",
                        "Cookie Missing SameSite Attribute",
                        f"Cookie: {name}",
                        "Set SameSite=Lax or Strict where appropriate.",
                        "Session Security"
                    )

    # =====================================================
    # HTTPS
    # =====================================================

    def check_https(self):

        parsed_original = urlparse(self.url)
        parsed_final = urlparse(self.final_url)

        if parsed_original.scheme == "http":

            if parsed_final.scheme != "https":

                self.add_finding(
                    "MEDIUM",
                    "HTTP Not Redirected to HTTPS",
                    self.url,
                    "Redirect all HTTP traffic to HTTPS.",
                    "Transport Security"
                )

    # =====================================================
    # TLS
    # =====================================================

    def check_tls(self):

        parsed = urlparse(self.final_url)

        if parsed.scheme != "https":
            return

        port = parsed.port or 443

        try:

            context = ssl.create_default_context()

            with socket.create_connection(
                (self.host, port),
                timeout=self.timeout
            ) as sock:

                with context.wrap_socket(
                    sock,
                    server_hostname=self.host
                ) as ssock:

                    cert = ssock.getpeercert()

                    tls_version = ssock.version()

                    if tls_version in (
                        "TLSv1",
                        "TLSv1.1"
                    ):

                        self.add_finding(
                            "HIGH",
                            "Deprecated TLS Version",
                            tls_version,
                            "Disable TLS 1.0 and TLS 1.1.",
                            "TLS"
                        )

                    expiry = cert.get("notAfter")

                    if expiry:

                        expires = datetime.strptime(
                            expiry,
                            "%b %d %H:%M:%S %Y %Z"
                        ).replace(
                            tzinfo=timezone.utc
                        )

                        days_left = (
                            expires -
                            datetime.now(timezone.utc)
                        ).days

                        if days_left < 0:

                            self.add_finding(
                                "HIGH",
                                "TLS Certificate Expired",
                                f"Expired {abs(days_left)} days ago.",
                                "Renew the TLS certificate.",
                                "TLS"
                            )

                        elif days_left <= 30:

                            self.add_finding(
                                "MEDIUM",
                                "TLS Certificate Expiring Soon",
                                f"{days_left} days remaining.",
                                "Renew the TLS certificate.",
                                "TLS"
                            )

        except Exception as e:

            self.add_finding(
                "INFO",
                "TLS Inspection Error",
                str(e),
                "Review TLS configuration manually.",
                "TLS"
            )

    # =====================================================
    # CORS
    # =====================================================

    def check_cors(self):

        response = self.request(
            "GET",
            self.final_url,
            headers={
                "Origin":
                    "https://sharadqah-scanner.invalid"
            }
        )

        if response is None:
            return

        origin = response.headers.get(
            "Access-Control-Allow-Origin"
        )

        credentials = response.headers.get(
            "Access-Control-Allow-Credentials",
            ""
        ).lower()

        if origin == "*":

            self.add_finding(
                "LOW",
                "Wildcard CORS Policy",
                "Access-Control-Allow-Origin: *",
                "Restrict allowed origins where sensitive data is exposed.",
                "CORS"
            )

        if (
            origin ==
            "https://sharadqah-scanner.invalid"
            and credentials == "true"
        ):

            self.add_finding(
                "HIGH",
                "Potential CORS Origin Reflection",
                f"Origin reflected with credentials: {origin}",
                "Use a strict allowlist for trusted origins.",
                "CORS"
            )

    # =====================================================
    # HTTP Methods
    # =====================================================

    def check_http_methods(self):

        response = self.request(
            "OPTIONS",
            self.final_url
        )

        if response is None:
            return

        allowed = response.headers.get("Allow")

        if not allowed:
            return

        risky = []

        for method in (
            "PUT",
            "DELETE",
            "TRACE",
            "CONNECT"
        ):

            if method in allowed.upper():
                risky.append(method)

        if risky:

            self.add_finding(
                "MEDIUM",
                "Potentially Risky HTTP Methods Advertised",
                ", ".join(risky),
                "Disable unnecessary HTTP methods.",
                "HTTP Configuration"
            )

    # =====================================================
    # HTML Analysis
    # =====================================================

    def check_html(self):

        if not self.page_html:
            return

        soup = BeautifulSoup(
            self.page_html,
            "html.parser"
        )

        # Directory Listing
        title = (
            soup.title.string.strip()
            if soup.title and soup.title.string
            else ""
        )

        if (
            title.lower().startswith("index of")
            or "Index of /" in self.page_html[:5000]
        ):

            self.add_finding(
                "MEDIUM",
                "Directory Listing Detected",
                title or "Index of / detected",
                "Disable directory indexing.",
                "Information Disclosure"
            )

        # Forms
        forms = soup.find_all("form")

        for form in forms:

            method = form.get(
                "method",
                "GET"
            ).upper()

            action = form.get(
                "action",
                ""
            )

            if method == "POST":

                input_names = [
                    x.get("name", "").lower()
                    for x in form.find_all("input")
                ]

                has_token = any(
                    (
                        "csrf" in name
                        or "xsrf" in name
                    )
                    for name in input_names
                )

                if not has_token:

                    self.add_finding(
                        "LOW",
                        "POST Form Without Obvious CSRF Token",
                        f"Form action: {action or '[current page]'}",
                        "Verify CSRF protection server-side. This is a heuristic finding.",
                        "CSRF"
                    )

            resolved_action = urljoin(
                self.final_url,
                action
            )

            if (
                urlparse(self.final_url).scheme == "https"
                and urlparse(resolved_action).scheme == "http"
            ):

                self.add_finding(
                    "HIGH",
                    "Secure Page Submits Form Over HTTP",
                    resolved_action,
                    "Submit forms exclusively over HTTPS.",
                    "Transport Security"
                )

        # Password fields
        password_fields = soup.find_all(
            "input",
            {
                "type": re.compile(
                    "^password$",
                    re.I
                )
            }
        )

        if (
            password_fields
            and urlparse(self.final_url).scheme == "http"
        ):

            self.add_finding(
                "HIGH",
                "Password Field Served Over HTTP",
                f"{len(password_fields)} password field(s) found.",
                "Serve login and password forms exclusively over HTTPS.",
                "Authentication"
            )

        # Mixed Content
        if urlparse(self.final_url).scheme == "https":

            mixed = []

            for tag in soup.find_all(
                ["script", "img", "iframe", "link"]
            ):

                attribute = (
                    "href"
                    if tag.name == "link"
                    else "src"
                )

                source = tag.get(attribute)

                if source and source.startswith(
                    "http://"
                ):

                    mixed.append(source)

            if mixed:

                self.add_finding(
                    "MEDIUM",
                    "Mixed Content Detected",
                    "\n".join(mixed[:10]),
                    "Load all page resources over HTTPS.",
                    "Transport Security"
                )

        # SRI
        for script in soup.find_all(
            "script",
            src=True
        ):

            src = script.get("src")

            absolute = urljoin(
                self.final_url,
                src
            )

            parsed = urlparse(absolute)

            if (
                parsed.hostname
                and parsed.hostname != self.host
                and not script.get("integrity")
            ):

                self.add_finding(
                    "INFO",
                    "External JavaScript Without SRI",
                    src,
                    "Consider using Subresource Integrity for trusted static third-party assets.",
                    "Client Security"
                )

        # JavaScript libraries
        libraries = []

        patterns = {
            "jQuery":
                r"jquery[-.]?([0-9]+\.[0-9]+(?:\.[0-9]+)?)",

            "Bootstrap":
                r"bootstrap(?:\.min)?[-.]?([0-9]+\.[0-9]+(?:\.[0-9]+)?)"
        }

        for script in soup.find_all(
            "script",
            src=True
        ):

            src = script.get("src", "")

            for library, pattern in patterns.items():

                match = re.search(
                    pattern,
                    src,
                    re.I
                )

                if match:
                    libraries.append(
                        f"{library} {match.group(1)}"
                    )

        if libraries:

            self.add_finding(
                "INFO",
                "JavaScript Libraries Detected",
                ", ".join(sorted(set(libraries))),
                "Review library versions against current security advisories.",
                "Technology"
            )

    # =====================================================
    # robots.txt
    # =====================================================

    def check_robots(self):

        url = urljoin(
            self.final_url,
            "/robots.txt"
        )

        response = self.request(
            "GET",
            url
        )

        if response is None:
            return

        if response.status_code == 200:

            interesting = []

            for line in response.text.splitlines():

                if line.lower().startswith(
                    ("disallow:", "allow:")
                ):
                    interesting.append(
                        line.strip()
                    )

            if interesting:

                self.add_finding(
                    "INFO",
                    "robots.txt Found",
                    "\n".join(
                        interesting[:20]
                    ),
                    "Ensure robots.txt does not disclose sensitive administrative paths.",
                    "Information Disclosure"
                )

    # =====================================================
    # security.txt
    # =====================================================

    def check_security_txt(self):

        url = urljoin(
            self.final_url,
            "/.well-known/security.txt"
        )

        response = self.request(
            "GET",
            url
        )

        if response is None:
            return

        if response.status_code != 200:

            self.add_finding(
                "INFO",
                "security.txt Not Found",
                "/.well-known/security.txt returned "
                + str(response.status_code),
                "Consider publishing security.txt for vulnerability disclosure contact information.",
                "Security Practice"
            )

    # =====================================================
    # Nmap
    # =====================================================

    def run_nmap(self):

        if not shutil.which("nmap"):
            return "Nmap is not installed."

        return run_external(
            [
                "nmap",
                "-Pn",
                "-F",
                "-sV",
                "--version-light",
                self.host
            ],
            timeout=180
        )

    # =====================================================
    # Nikto
    # =====================================================

    def run_nikto(self):

        if not shutil.which("nikto"):
            return "Nikto is not installed."

        return run_external(
            [
                "nikto",
                "-h",
                self.final_url,
                "-maxtime",
                "2m",
                "-nointeractive"
            ],
            timeout=150
        )

    # =====================================================
    # Run Full Scan
    # =====================================================

    def run(self, skip_nmap=False, skip_nikto=False):

        print(Y + "[*] Connecting to target..." + W)

        self.initial_request()

        if not hasattr(self, "response"):
            print(
                R +
                "[!] Could not retrieve target page."
                + W
            )
            return

        print(
            G +
            f"[+] HTTP Status: {self.server_status}"
            + W
        )

        print(
            Y +
            "[*] Running web security checks..."
            + W
        )

        # External tools run in parallel while
        # lightweight HTTP checks run locally.
        executor = ThreadPoolExecutor(
            max_workers=2
        )

        futures = {}

        if not skip_nmap:
            futures["nmap"] = executor.submit(
                self.run_nmap
            )

        if not skip_nikto:
            futures["nikto"] = executor.submit(
                self.run_nikto
            )

        # Lightweight checks
        self.check_security_headers()
        self.check_information_disclosure()
        self.check_cookies()
        self.check_https()
        self.check_tls()
        self.check_cors()
        self.check_http_methods()
        self.check_html()
        self.check_robots()
        self.check_security_txt()

        if "nmap" in futures:
            self.nmap_output = (
                futures["nmap"].result()
            )

        if "nikto" in futures:
            self.nikto_output = (
                futures["nikto"].result()
            )

        executor.shutdown()

        self.findings.sort(
            key=lambda x:
            severity_rank(x.severity),
            reverse=True
        )


# =========================================================
# HTML Report
# =========================================================

def badge_class(severity):

    mapping = {
        "CRITICAL": "bg-dark",
        "HIGH": "bg-danger",
        "MEDIUM": "bg-warning text-dark",
        "LOW": "bg-info text-dark",
        "INFO": "bg-secondary"
    }

    return mapping.get(
        severity,
        "bg-secondary"
    )


def generate_report(scanner, output_file):

    counts = {
        "CRITICAL": 0,
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0,
        "INFO": 0
    }

    for finding in scanner.findings:
        counts[finding.severity] += 1

    findings_html = ""

    for finding in scanner.findings:

        findings_html += f"""
        <tr>
            <td>
                <span class="badge {badge_class(finding.severity)}">
                    {html.escape(finding.severity)}
                </span>
            </td>

            <td>
                <strong>{html.escape(finding.title)}</strong>
            </td>

            <td>
                {html.escape(finding.category)}
            </td>

            <td>
                <pre class="evidence">{html.escape(finding.evidence)}</pre>
            </td>

            <td>
                {html.escape(finding.recommendation)}
            </td>
        </tr>
        """

    if not findings_html:

        findings_html = """
        <tr>
            <td colspan="5" class="text-center text-success">
                No findings were generated by the configured checks.
            </td>
        </tr>
        """

    report = f"""
<!DOCTYPE html>

<html lang="ar" dir="rtl">

<head>

<meta charset="UTF-8">

<meta name="viewport"
      content="width=device-width, initial-scale=1">

<title>Sharadqah Security Report</title>

<link
href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.rtl.min.css"
rel="stylesheet">

<style>

body {{
    background:#0f172a;
    color:#e2e8f0;
}}

.navbar {{
    background:#111827;
    border-bottom:3px solid #3b82f6;
}}

.card {{
    background:#1e293b;
    border:1px solid #334155;
    color:#e2e8f0;
}}

.table {{
    --bs-table-bg:#1e293b;
    --bs-table-color:#e2e8f0;
    --bs-table-border-color:#475569;
}}

.evidence {{
    direction:ltr;
    text-align:left;
    white-space:pre-wrap;
    color:#22c55e;
    background:#020617;
    padding:10px;
    border-radius:8px;
    max-width:450px;
}}

pre.raw {{
    background:#020617;
    color:#22c55e;
    padding:15px;
    border-radius:10px;
    direction:ltr;
    text-align:left;
    white-space:pre-wrap;
}}

.summary-card {{
    min-height:120px;
}}

</style>

</head>

<body>

<nav class="navbar navbar-dark py-3 mb-4">

<div class="container">

<h3>
Sharadqah Security Scanner
</h3>

<span class="badge bg-primary">
Academic Edition
</span>

</div>

</nav>

<div class="container">

<div class="card mb-4">

<div class="card-body">

<h5>معلومات الفحص</h5>

<hr>

<p>
<strong>الهدف:</strong>
<span dir="ltr">
{html.escape(scanner.original_target)}
</span>
</p>

<p>
<strong>الرابط النهائي:</strong>
<span dir="ltr">
{html.escape(scanner.final_url)}
</span>
</p>

<p>
<strong>وقت الفحص:</strong>
{datetime.now().strftime("%Y-%m-%d %H:%M:%S")}
</p>

<p>
<strong>المحلل:</strong>
Mohamad Khaled Sharadqah
</p>

</div>

</div>


<div class="row g-3 mb-4">

<div class="col">
<div class="card summary-card text-center border-danger">
<div class="card-body">
<h2>{counts["HIGH"]}</h2>
HIGH
</div>
</div>
</div>

<div class="col">
<div class="card summary-card text-center border-warning">
<div class="card-body">
<h2>{counts["MEDIUM"]}</h2>
MEDIUM
</div>
</div>
</div>

<div class="col">
<div class="card summary-card text-center border-info">
<div class="card-body">
<h2>{counts["LOW"]}</h2>
LOW
</div>
</div>
</div>

<div class="col">
<div class="card summary-card text-center border-secondary">
<div class="card-body">
<h2>{counts["INFO"]}</h2>
INFO
</div>
</div>
</div>

</div>


<div class="card mb-4">

<div class="card-header">
<h5 class="mb-0">
Vulnerability Findings
</h5>
</div>

<div class="card-body">

<div class="table-responsive">

<table class="table table-bordered align-middle">

<thead>

<tr>

<th>Severity</th>
<th>Finding</th>
<th>Category</th>
<th>Evidence</th>
<th>Recommendation</th>

</tr>

</thead>

<tbody>

{findings_html}

</tbody>

</table>

</div>

</div>

</div>


<div class="card mb-4">

<div class="card-header">
HTTP Headers
</div>

<div class="card-body">

<pre class="raw">
{html.escape(scanner.raw_headers)}
</pre>

</div>

</div>


<div class="card mb-4">

<div class="card-header">
Nmap Results
</div>

<div class="card-body">

<pre class="raw">
{html.escape(scanner.nmap_output)}
</pre>

</div>

</div>


<div class="card mb-4">

<div class="card-header">
Nikto Results
</div>

<div class="card-body">

<pre class="raw">
{html.escape(scanner.nikto_output)}
</pre>

</div>

</div>


<div class="text-center text-secondary my-5">

Sharadqah Academic Security Scanner
<br>

© {datetime.now().year}
Mohamad Khaled Sharadqah

</div>

</div>


<script
src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/js/bootstrap.bundle.min.js">
</script>

</body>

</html>
"""

    with open(
        output_file,
        "w",
        encoding="utf-8"
    ) as f:

        f.write(report)


# =========================================================
# JSON Report
# =========================================================

def generate_json(scanner, filename):

    data = {
        "target": scanner.original_target,
        "final_url": scanner.final_url,
        "timestamp":
            datetime.now().isoformat(),
        "findings": [
            asdict(x)
            for x in scanner.findings
        ]
    }

    with open(
        filename,
        "w",
        encoding="utf-8"
    ) as f:

        json.dump(
            data,
            f,
            indent=4,
            ensure_ascii=False
        )


# =========================================================
# CLI
# =========================================================

def main():

    print_banner()

    parser = argparse.ArgumentParser(
        prog="sharadqah",
        description=
        "Academic Web Vulnerability Assessment Framework"
    )

    parser.add_argument(
        "target",
        help="Target URL"
    )

    parser.add_argument(
        "--i-have-permission",
        action="store_true",
        help="Confirm authorization to scan the target"
    )

    parser.add_argument(
        "--skip-nmap",
        action="store_true",
        help="Skip Nmap scan"
    )

    parser.add_argument(
        "--skip-nikto",
        action="store_true",
        help="Skip Nikto scan"
    )

    parser.add_argument(
        "--insecure",
        action="store_true",
        help="Ignore TLS certificate validation for HTTP requests"
    )

    parser.add_argument(
        "--timeout",
        type=int,
        default=7,
        help="HTTP timeout in seconds"
    )

    parser.add_argument(
        "-o",
        "--output",
        help="HTML report filename"
    )

    args = parser.parse_args()

    if not args.i_have_permission:

        print(
            R +
            "\n[!] Scan cancelled."
            + W
        )

        print(
            Y +
            "Use --i-have-permission only for systems "
            "you own or are authorized to test."
            + W
        )

        sys.exit(1)

    try:

        scanner = SharadqahScanner(
            args.target,
            timeout=args.timeout,
            insecure=args.insecure
        )

    except ValueError as e:

        print(
            R +
            f"[!] {e}"
            + W
        )

        sys.exit(1)

    start = time.time()

    scanner.run(
        skip_nmap=args.skip_nmap,
        skip_nikto=args.skip_nikto
    )

    safe_host = re.sub(
        r"[^a-zA-Z0-9._-]",
        "_",
        scanner.host
    )

    report_name = (
        args.output
        or f"Sharadqah_Report_{safe_host}.html"
    )

    json_name = (
        f"Sharadqah_Report_{safe_host}.json"
    )

    generate_report(
        scanner,
        report_name
    )

    generate_json(
        scanner,
        json_name
    )

    elapsed = round(
        time.time() - start,
        2
    )

    print()
    print(
        G +
        "[✔] Scan completed successfully."
        + W
    )

    print(
        Y +
        f"[*] Findings: {len(scanner.findings)}"
        + W
    )

    print(
        C +
        f"[*] HTML report: {report_name}"
        + W
    )

    print(
        C +
        f"[*] JSON report: {json_name}"
        + W
    )

    print(
        G +
        f"[*] Scan time: {elapsed} seconds"
        + W
    )


if __name__ == "__main__":
    main()
