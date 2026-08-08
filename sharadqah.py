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
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry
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
 ███████╗██╗  ██╗ █████╗ ██████╗  █████╗ ██████╗  ██████╗  █████╗ ██╗  ██╗
 ██╔════╝██║  ██║██╔══██╗██╔══██╗██╔══██╗██╔══██╗██╔═══██╗██╔══██╗██║  ██║
 ███████╗███████║███████║██████╔╝███████║██║  ██║██║   ██║███████║███████║
 ╚════██║██╔══██║██╔══██║██╔══██╗██╔══██║██║  ██║██║▄▄ ██║██╔══██║██╔══██║
 ███████║██║  ██║██║  ██║██║  ██║██║  ██║██████╔╝╚██████╔╝██║  ██║██║  ██║
 ╚══════╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝╚═════╝  ╚══▀▀═╝ ╚═╝  ╚═╝╚═╝  ╚═╝
""" + W)

    print(C + "             SHARADQAH WEB SECURITY SCANNER" + W)
    print(Y + "        Academic Vulnerability Assessment Framework" + W)
    print(G + "              Developed by Mohamad Khaled Sharadqah" + W)
    print(C + "=" * 78 + W)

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

    def __init__(self, target, timeout=15, insecure=False):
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
        
        retry_strategy = Retry(
            total=3,
            backoff_factor=1,
            status_forcelist=[429, 500, 502, 503, 504],
            allowed_methods=["HEAD", "GET", "OPTIONS", "POST"]
        )
        adapter = HTTPAdapter(max_retries=retry_strategy)
        self.session.mount("http://", adapter)
        self.session.mount("https://", adapter)

        self.session.headers.update({
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
        })

        if insecure:
            requests.packages.urllib3.disable_warnings(
                requests.packages.urllib3.exceptions.InsecureRequestWarning
            )

    # -----------------------------------------------------
    def add_finding(self, severity, title, evidence, recommendation, category="General"):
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
    # Initial Request with Auto-Fallback
    # -----------------------------------------------------
    def initial_request(self):
        current_url = self.url

        for attempt in range(5):
            response = self.request("GET", current_url)

            if response is None:
                if attempt == 0 and current_url.startswith("https://"):
                    print(Y + "[!] HTTPS connection failed or timed out. Auto-falling back to HTTP..." + W)
                    
                    self.findings = [
                        f for f in self.findings 
                        if f.title not in ("HTTP Request Error", "TLS Certificate Validation Failed")
                    ]
                    
                    current_url = current_url.replace("https://", "http://", 1)
                    self.url = current_url
                    self.scheme = "http"
                    self.final_url = current_url
                    
                    response = self.request("GET", current_url)
                    if response is None:
                        return
                else:
                    return

            self.server_status = response.status_code

            if response.status_code in (301, 302, 303, 307, 308):
                location = response.headers.get("Location")

                if not location:
                    break

                next_url = urljoin(current_url, location)
                next_parsed = urlparse(next_url)

                if next_parsed.hostname != self.host:
                    self.add_finding(
                        "INFO",
                        "External Redirect Detected",
                        f"{current_url} -> {next_url}",
                        "Review external redirect destination.",
                        "Redirect"
                    )
                    self.host = next_parsed.hostname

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

        xframe = headers.get("X-Frame-Options")
        csp = headers.get("Content-Security-Policy", "")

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
                cookie_headers = headers.getlist("Set-Cookie")
            else:
                value = self.response.headers.get("Set-Cookie")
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
                    for word in ("session", "sid", "auth", "token", "jwt")
                )

                if not morsel["httponly"]:
                    self.add_finding(
                        "MEDIUM" if important else "LOW",
                        "Cookie Missing HttpOnly Flag",
                        f"Cookie: {name}",
                        "Set HttpOnly on sensitive cookies.",
                        "Session Security"
                    )

                if urlparse(self.final_url).scheme == "https" and not morsel["secure"]:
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
            with socket.create_connection((self.host, port), timeout=self.timeout) as sock:
                with context.wrap_socket(sock, server_hostname=self.host) as ssock:
                    cert = ssock.getpeercert()
                    tls_version = ssock.version()

                    if tls_version in ("TLSv1", "TLSv1.1"):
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
                            expiry, "%b %d %H:%M:%S %Y %Z"
                        ).replace(tzinfo=timezone.utc)

                        days_left = (expires - datetime.now(timezone.utc)).days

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
            headers={"Origin": "https://sharadqah-scanner.invalid"}
        )

        if response is None:
            return

        origin = response.headers.get("Access-Control-Allow-Origin")
        credentials = response.headers.get("Access-Control-Allow-Credentials", "").lower()

        if origin == "*":
            self.add_finding(
                "LOW",
                "Wildcard CORS Policy",
                "Access-Control-Allow-Origin: *",
                "Restrict allowed origins where sensitive data is exposed.",
                "CORS"
            )

        if origin == "https://sharadqah-scanner.invalid" and credentials == "true":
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
        response = self.request("OPTIONS", self.final_url)

        if response is None:
            return

        allowed = response.headers.get("Allow")
        if not allowed:
            return

        risky = []
        for method in ("PUT", "DELETE", "TRACE", "CONNECT"):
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

        soup = BeautifulSoup(self.page_html, "html.parser")

        title = soup.title.string.strip() if soup.title and soup.title.string else ""

        if title.lower().startswith("index of") or "Index of /" in self.page_html[:5000]:
            self.add_finding(
                "MEDIUM",
                "Directory Listing Detected",
                title or "Index of / detected",
                "Disable directory indexing.",
                "Information Disclosure"
            )

        forms = soup.find_all("form")
        for form in forms:
            method = form.get("method", "GET").upper()
            action = form.get("action", "")

            if method == "POST":
                input_names = [x.get("name", "").lower() for x in form.find_all("input")]
                has_token = any(("csrf" in name or "xsrf" in name) for name in input_names)

                if not has_token:
                    self.add_finding(
                        "LOW",
                        "POST Form Without Obvious CSRF Token",
                        f"Form action: {action or '[current page]'}",
                        "Verify CSRF protection server-side. This is a heuristic finding.",
                        "CSRF"
                    )

            resolved_action = urljoin(self.final_url, action)

            if urlparse(self.final_url).scheme == "https" and urlparse(resolved_action).scheme == "http":
                self.add_finding(
                    "HIGH",
                    "Secure Page Submits Form Over HTTP",
                    resolved_action,
                    "Submit forms exclusively over HTTPS.",
                    "Transport Security"
                )

        password_fields = soup.find_all("input", {"type": re.compile("^password$", re.I)})

        if password_fields and urlparse(self.final_url).scheme == "http":
            self.add_finding(
                "HIGH",
                "Password Field Served Over HTTP",
                f"{len(password_fields)} password field(s) found.",
                "Serve login and password forms exclusively over HTTPS.",
                "Authentication"
            )

        if urlparse(self.final_url).scheme == "https":
            mixed = []
            for tag in soup.find_all(["script", "img", "iframe", "link"]):
                attribute = "href" if tag.name == "link" else "src"
                source = tag.get(attribute)

                if source and source.startswith("http://"):
                    mixed.append(source)

            if mixed:
                self.add_finding(
                    "MEDIUM",
                    "Mixed Content Detected",
                    "\n".join(mixed[:10]),
                    "Load all page resources over HTTPS.",
                    "Transport Security"
                )

        for script in soup.find_all("script", src=True):
            src = script.get("src")
            absolute = urljoin(self.final_url, src)
            parsed = urlparse(absolute)

            if parsed.hostname and parsed.hostname != self.host and not script.get("integrity"):
                self.add_finding(
                    "INFO",
                    "External JavaScript Without SRI",
                    src,
                    "Consider using Subresource Integrity for trusted static third-party assets.",
                    "Client Security"
                )

        libraries = []
        patterns = {
            "jQuery": r"jquery[-.]?([0-9]+\.[0-9]+(?:\.[0-9]+)?)",
            "Bootstrap": r"bootstrap(?:\.min)?[-.]?([0-9]+\.[0-9]+(?:\.[0-9]+)?)"
        }

        for script in soup.find_all("script", src=True):
            src = script.get("src", "")
            for library, pattern in patterns.items():
                match = re.search(pattern, src, re.I)
                if match:
                    libraries.append(f"{library} {match.group(1)}")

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
        url = urljoin(self.final_url, "/robots.txt")
        response = self.request("GET", url)

        if response is None:
            return

        if response.status_code == 200:
            interesting = []
            for line in response.text.splitlines():
                if line.lower().startswith(("disallow:", "allow:")):
                    interesting.append(line.strip())

            if interesting:
                self.add_finding(
                    "INFO",
                    "robots.txt Found",
                    "\n".join(interesting[:20]),
                    "Ensure robots.txt does not disclose sensitive administrative paths.",
                    "Information Disclosure"
                )

    # =====================================================
    # security.txt
    # =====================================================
    def check_security_txt(self):
        url = urljoin(self.final_url, "/.well-known/security.txt")
        response = self.request("GET", url)

        if response is None:
            return

        if response.status_code != 200:
            self.add_finding(
                "INFO",
                "security.txt Not Found",
                "/.well-known/security.txt returned " + str(response.status_code),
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
            ["nmap", "-Pn", "-F", "-sV", "--version-light", self.host],
            timeout=180
        )

    # =====================================================
    # Nikto
    # =====================================================
    def run_nikto(self):
        if not shutil.which("nikto"):
            return "Nikto is not installed."

        return run_external(
            ["nikto", "-h", self.final_url, "-maxtime", "2m", "-nointeractive"],
            timeout=150
        )

    # =====================================================
    # Run Full Scan
    # =====================================================
    def run(self, skip_nmap=False, skip_nikto=False):
        print(Y + "[*] Connecting to target..." + W)

        self.initial_request()

        if not hasattr(self, "response"):
            print(R + "[!] Could not retrieve target page." + W)
            return

        print(G + f"[+] HTTP Status: {self.server_status}" + W)
        print(Y + "[*] Running web security checks..." + W)

        executor = ThreadPoolExecutor(max_workers=2)
        futures = {}

        if not skip_nmap:
            futures["nmap"] = executor.submit(self.run_nmap)

        if not skip_nikto:
            futures["nikto"] = executor.submit(self.run_nikto)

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
            self.nmap_output = futures["nmap"].result()

        if "nikto" in futures:
            self.nikto_output = futures["nikto"].result()

        executor.shutdown()

        self.findings.sort(
            key=lambda x: severity_rank(x.severity),
            reverse=True
        )

# =========================================================
# HTML Report Output (Self-contained Professional Dashboard)
# =========================================================
def badge_class(severity):
    mapping = {
        "CRITICAL": "sev-critical",
        "HIGH": "sev-high",
        "MEDIUM": "sev-medium",
        "LOW": "sev-low",
        "INFO": "sev-info"
    }
    return mapping.get(severity.upper(), "sev-info")


def generate_report(scanner, output_file):
    counts = {
        "CRITICAL": 0,
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0,
        "INFO": 0
    }

    grouped = {}

    for finding in scanner.findings:
        severity = finding.severity.upper()

        if severity in counts:
            counts[severity] += 1

        grouped.setdefault(finding.category, []).append(finding)

    total_findings = len(scanner.findings)

    # Heuristic risk index for dashboard presentation only.
    risk_score = min(
        100,
        counts["CRITICAL"] * 25
        + counts["HIGH"] * 15
        + counts["MEDIUM"] * 7
        + counts["LOW"] * 3
        + counts["INFO"]
    )

    if counts["CRITICAL"] > 0:
        overall_risk = "CRITICAL"
        risk_message = "Critical findings were detected and require immediate review."
    elif counts["HIGH"] > 0:
        overall_risk = "HIGH"
        risk_message = "High-risk findings were detected and should be prioritized."
    elif counts["MEDIUM"] > 0:
        overall_risk = "MEDIUM"
        risk_message = "Medium-risk findings were detected and should be remediated."
    elif counts["LOW"] > 0:
        overall_risk = "LOW"
        risk_message = "Only low-risk findings were detected by the configured checks."
    else:
        overall_risk = "INFO"
        risk_message = "No high-impact findings were generated by the configured checks."

    max_count = max(counts.values()) if any(counts.values()) else 1

    findings_html = ""

    for index, finding in enumerate(scanner.findings, start=1):
        sev = finding.severity.upper()

        findings_html += f"""
        <tr class="finding-row" data-severity="{html.escape(sev)}"
            data-category="{html.escape(finding.category.lower())}">
            <td class="num-cell">{index}</td>
            <td>
                <span class="severity-badge {badge_class(sev)}">
                    {html.escape(sev)}
                </span>
            </td>
            <td>
                <div class="finding-title">{html.escape(finding.title)}</div>
            </td>
            <td>
                <span class="category-chip">{html.escape(finding.category)}</span>
            </td>
            <td>
                <pre class="evidence-box">{html.escape(finding.evidence)}</pre>
            </td>
            <td class="recommendation-cell">
                {html.escape(finding.recommendation)}
            </td>
        </tr>
        """

    if not findings_html:
        findings_html = """
        <tr class="empty-row">
            <td colspan="6">
                No findings were generated by the configured checks.
            </td>
        </tr>
        """

    category_cards = ""

    for category, items in sorted(
        grouped.items(),
        key=lambda item: len(item[1]),
        reverse=True
    ):
        sev_counts = {
            "CRITICAL": 0,
            "HIGH": 0,
            "MEDIUM": 0,
            "LOW": 0,
            "INFO": 0
        }

        for item in items:
            sev = item.severity.upper()
            if sev in sev_counts:
                sev_counts[sev] += 1

        category_cards += f"""
        <div class="category-card">
            <div class="category-card-top">
                <div>
                    <div class="category-name">{html.escape(category)}</div>
                    <div class="category-subtitle">{len(items)} finding(s)</div>
                </div>
                <div class="category-total">{len(items)}</div>
            </div>

            <div class="mini-badges">
                <span class="mini sev-critical">C {sev_counts["CRITICAL"]}</span>
                <span class="mini sev-high">H {sev_counts["HIGH"]}</span>
                <span class="mini sev-medium">M {sev_counts["MEDIUM"]}</span>
                <span class="mini sev-low">L {sev_counts["LOW"]}</span>
                <span class="mini sev-info">I {sev_counts["INFO"]}</span>
            </div>
        </div>
        """

    if not category_cards:
        category_cards = """
        <div class="category-card">
            <div class="category-name">No categories</div>
            <div class="category-subtitle">No findings were generated.</div>
        </div>
        """

    priority_items = ""

    priority_findings = [
        finding
        for finding in scanner.findings
        if finding.severity.upper() in ("CRITICAL", "HIGH", "MEDIUM")
    ][:6]

    for finding in priority_findings:
        priority_items += f"""
        <div class="priority-item">
            <span class="severity-badge {badge_class(finding.severity)}">
                {html.escape(finding.severity.upper())}
            </span>
            <div>
                <div class="priority-title">{html.escape(finding.title)}</div>
                <div class="priority-rec">{html.escape(finding.recommendation)}</div>
            </div>
        </div>
        """

    if not priority_items:
        priority_items = """
        <div class="muted-block">
            No Critical, High, or Medium findings are present in this report.
        </div>
        """

    severity_bars = ""

    severity_order = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")

    for sev in severity_order:
        width = round((counts[sev] / max_count) * 100, 1) if max_count else 0

        severity_bars += f"""
        <div class="bar-row">
            <div class="bar-label">
                <span>{sev}</span>
                <strong>{counts[sev]}</strong>
            </div>
            <div class="bar-track">
                <div class="bar-fill bar-{sev.lower()}" style="width:{width}%"></div>
            </div>
        </div>
        """

    report_generated = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    server_status = (
        str(scanner.server_status)
        if scanner.server_status is not None
        else "N/A"
    )

    report = f"""<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>
        Sharadqah Security Dashboard - {html.escape(scanner.host)}
    </title>

    <style>
        * {{
            box-sizing: border-box;
        }}

        :root {{
            --bg: #07101f;
            --panel: #0d1728;
            --panel-2: #111d31;
            --panel-3: #0a1323;
            --line: #21314b;
            --text: #e8eef8;
            --muted: #8fa0b8;
            --blue: #58a6ff;
            --critical: #8b1e3f;
            --high: #dc3545;
            --medium: #f59e0b;
            --low: #22a6d5;
            --info: #687386;
            --green: #26c281;
        }}

        body {{
            margin: 0;
            background:
                radial-gradient(circle at top right, rgba(44, 113, 201, .16), transparent 30%),
                radial-gradient(circle at top left, rgba(118, 74, 188, .10), transparent 28%),
                var(--bg);
            color: var(--text);
            font-family: "Segoe UI", Tahoma, Arial, sans-serif;
            min-height: 100vh;
        }}

        a {{
            color: var(--blue);
        }}

        .container {{
            width: min(1600px, calc(100% - 36px));
            margin: 0 auto;
        }}

        .topbar {{
            position: sticky;
            top: 0;
            z-index: 50;
            backdrop-filter: blur(18px);
            background: rgba(7, 16, 31, .88);
            border-bottom: 1px solid var(--line);
        }}

        .topbar-inner {{
            min-height: 74px;
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 18px;
        }}

        .brand {{
            display: flex;
            align-items: center;
            gap: 12px;
        }}

        .brand-mark {{
            width: 42px;
            height: 42px;
            border-radius: 12px;
            display: grid;
            place-items: center;
            background: linear-gradient(135deg, #2b78d0, #6c43c0);
            font-weight: 800;
            box-shadow: 0 10px 30px rgba(48, 111, 203, .25);
        }}

        .brand-title {{
            font-size: 1.1rem;
            font-weight: 800;
            letter-spacing: .2px;
        }}

        .brand-sub {{
            margin-top: 3px;
            color: var(--muted);
            font-size: .82rem;
        }}

        .top-actions {{
            display: flex;
            align-items: center;
            gap: 10px;
        }}

        .button {{
            border: 1px solid #2a3c58;
            background: #101c2e;
            color: #dfe8f5;
            padding: 9px 13px;
            border-radius: 10px;
            cursor: pointer;
            font-weight: 700;
        }}

        .button:hover {{
            background: #17263d;
        }}

        .main {{
            padding: 28px 0 48px;
        }}

        .hero {{
            display: grid;
            grid-template-columns: minmax(0, 1.7fr) minmax(300px, .8fr);
            gap: 18px;
            margin-bottom: 18px;
        }}

        .panel {{
            background: linear-gradient(180deg, rgba(17, 29, 49, .98), rgba(13, 23, 40, .98));
            border: 1px solid var(--line);
            border-radius: 18px;
            box-shadow: 0 18px 45px rgba(0, 0, 0, .18);
        }}

        .hero-main {{
            padding: 26px;
        }}

        .eyebrow {{
            color: #7eb8ff;
            font-size: .8rem;
            letter-spacing: .12em;
            text-transform: uppercase;
            font-weight: 800;
            direction: ltr;
            text-align: left;
        }}

        .hero-title {{
            margin: 8px 0 8px;
            font-size: clamp(1.45rem, 3vw, 2.25rem);
            line-height: 1.2;
            direction: ltr;
            text-align: left;
        }}

        .hero-url {{
            direction: ltr;
            text-align: left;
            word-break: break-all;
            color: #aec4df;
            margin-bottom: 22px;
        }}

        .meta-grid {{
            display: grid;
            grid-template-columns: repeat(4, minmax(0, 1fr));
            gap: 10px;
        }}

        .meta-box {{
            background: rgba(5, 12, 24, .56);
            border: 1px solid #20304a;
            border-radius: 12px;
            padding: 13px;
        }}

        .meta-label {{
            color: var(--muted);
            font-size: .76rem;
            margin-bottom: 5px;
        }}

        .meta-value {{
            direction: ltr;
            text-align: left;
            font-weight: 700;
            word-break: break-word;
        }}

        .risk-panel {{
            padding: 24px;
            display: flex;
            flex-direction: column;
            justify-content: center;
        }}

        .risk-top {{
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 12px;
            margin-bottom: 18px;
        }}

        .risk-score {{
            font-size: 3rem;
            font-weight: 900;
            line-height: 1;
            direction: ltr;
        }}

        .risk-score small {{
            color: var(--muted);
            font-size: .9rem;
            font-weight: 600;
        }}

        .risk-meter {{
            height: 12px;
            background: #07101f;
            border: 1px solid #24334a;
            border-radius: 999px;
            overflow: hidden;
            margin-bottom: 14px;
        }}

        .risk-meter > div {{
            width: {risk_score}%;
            height: 100%;
            background: linear-gradient(90deg, #2ba96f, #f1a73b, #d8464d);
        }}

        .risk-message {{
            color: var(--muted);
            line-height: 1.7;
        }}

        .risk-note {{
            color: #708299;
            font-size: .75rem;
            margin-top: 12px;
        }}

        .stats {{
            display: grid;
            grid-template-columns: repeat(6, minmax(130px, 1fr));
            gap: 12px;
            margin-bottom: 18px;
        }}

        .stat-card {{
            padding: 18px;
            border-radius: 15px;
            border: 1px solid var(--line);
            background: rgba(13, 23, 40, .94);
            position: relative;
            overflow: hidden;
        }}

        .stat-card::before {{
            content: "";
            position: absolute;
            inset: 0 auto 0 0;
            width: 4px;
            background: var(--stat-color);
        }}

        .stat-value {{
            font-size: 2rem;
            font-weight: 900;
            direction: ltr;
            text-align: left;
        }}

        .stat-label {{
            color: var(--muted);
            font-size: .8rem;
            font-weight: 800;
            direction: ltr;
            text-align: left;
            margin-top: 4px;
        }}

        .grid-two {{
            display: grid;
            grid-template-columns: minmax(0, 1.15fr) minmax(330px, .85fr);
            gap: 18px;
            margin-bottom: 18px;
        }}

        .panel-head {{
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 12px;
            padding: 18px 20px;
            border-bottom: 1px solid var(--line);
        }}

        .panel-title {{
            font-weight: 800;
            font-size: 1rem;
        }}

        .panel-body {{
            padding: 20px;
        }}

        .bar-row {{
            margin-bottom: 15px;
        }}

        .bar-row:last-child {{
            margin-bottom: 0;
        }}

        .bar-label {{
            display: flex;
            justify-content: space-between;
            gap: 15px;
            margin-bottom: 6px;
            direction: ltr;
            color: #c7d2e1;
            font-size: .82rem;
            font-weight: 700;
        }}

        .bar-track {{
            height: 10px;
            background: #07101f;
            border: 1px solid #1d2a40;
            border-radius: 999px;
            overflow: hidden;
        }}

        .bar-fill {{
            height: 100%;
            min-width: 0;
        }}

        .bar-critical {{ background: var(--critical); }}
        .bar-high {{ background: var(--high); }}
        .bar-medium {{ background: var(--medium); }}
        .bar-low {{ background: var(--low); }}
        .bar-info {{ background: var(--info); }}

        .priority-item {{
            display: grid;
            grid-template-columns: 92px minmax(0, 1fr);
            gap: 12px;
            align-items: start;
            padding: 12px 0;
            border-bottom: 1px solid #1e2b40;
        }}

        .priority-item:last-child {{
            border-bottom: 0;
            padding-bottom: 0;
        }}

        .priority-title {{
            font-weight: 800;
            direction: ltr;
            text-align: left;
        }}

        .priority-rec {{
            color: var(--muted);
            font-size: .84rem;
            margin-top: 4px;
            line-height: 1.55;
            direction: ltr;
            text-align: left;
        }}

        .muted-block {{
            color: var(--muted);
            line-height: 1.7;
        }}

        .category-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(230px, 1fr));
            gap: 12px;
        }}

        .category-card {{
            border: 1px solid #22324a;
            background: #0b1526;
            border-radius: 14px;
            padding: 15px;
        }}

        .category-card-top {{
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 10px;
        }}

        .category-name {{
            font-weight: 800;
            direction: ltr;
            text-align: left;
        }}

        .category-subtitle {{
            color: var(--muted);
            margin-top: 3px;
            font-size: .8rem;
            direction: ltr;
            text-align: left;
        }}

        .category-total {{
            min-width: 42px;
            height: 42px;
            border-radius: 12px;
            display: grid;
            place-items: center;
            background: #15243a;
            color: #dbe8f7;
            font-weight: 900;
        }}

        .mini-badges {{
            display: flex;
            flex-wrap: wrap;
            gap: 6px;
            margin-top: 13px;
            direction: ltr;
        }}

        .mini {{
            padding: 4px 7px;
            border-radius: 7px;
            font-size: .68rem;
            font-weight: 800;
        }}

        .sev-critical {{
            background: rgba(139, 30, 63, .23);
            color: #ff8eae;
            border: 1px solid rgba(255, 94, 139, .30);
        }}

        .sev-high {{
            background: rgba(220, 53, 69, .16);
            color: #ff818d;
            border: 1px solid rgba(220, 53, 69, .28);
        }}

        .sev-medium {{
            background: rgba(245, 158, 11, .14);
            color: #ffc24f;
            border: 1px solid rgba(245, 158, 11, .28);
        }}

        .sev-low {{
            background: rgba(34, 166, 213, .14);
            color: #62d4ff;
            border: 1px solid rgba(34, 166, 213, .28);
        }}

        .sev-info {{
            background: rgba(104, 115, 134, .18);
            color: #c0c9d6;
            border: 1px solid rgba(153, 166, 184, .22);
        }}

        .severity-badge {{
            display: inline-flex;
            justify-content: center;
            align-items: center;
            min-width: 82px;
            padding: 7px 10px;
            border-radius: 9px;
            font-size: .72rem;
            font-weight: 900;
            letter-spacing: .03em;
            direction: ltr;
        }}

        .findings-panel {{
            margin-bottom: 18px;
        }}

        .tools {{
            display: flex;
            flex-wrap: wrap;
            align-items: center;
            gap: 9px;
            padding: 14px 18px;
            border-bottom: 1px solid var(--line);
        }}

        .search {{
            flex: 1 1 320px;
            min-width: 230px;
            height: 42px;
            border: 1px solid #2b3b55;
            border-radius: 10px;
            background: #091323;
            color: #ecf2fa;
            padding: 0 13px;
            outline: none;
        }}

        .search:focus {{
            border-color: #4e8bd1;
            box-shadow: 0 0 0 3px rgba(78, 139, 209, .12);
        }}

        .filters {{
            display: flex;
            flex-wrap: wrap;
            gap: 7px;
            direction: ltr;
        }}

        .filter-btn {{
            background: #0b1526;
            border: 1px solid #293a54;
            color: #cbd6e5;
            border-radius: 9px;
            padding: 8px 10px;
            cursor: pointer;
            font-weight: 700;
            font-size: .75rem;
        }}

        .filter-btn:hover,
        .filter-btn.active {{
            background: #1b3150;
            border-color: #4b79ae;
            color: #ffffff;
        }}

        .table-wrap {{
            width: 100%;
            overflow-x: auto;
        }}

        table {{
            width: 100%;
            border-collapse: collapse;
            min-width: 1200px;
            direction: ltr;
        }}

        th {{
            background: #0b1526;
            color: #8fa0b8;
            text-align: left;
            padding: 13px 12px;
            font-size: .74rem;
            text-transform: uppercase;
            letter-spacing: .05em;
            border-bottom: 1px solid #263650;
            position: sticky;
            top: 0;
        }}

        td {{
            padding: 13px 12px;
            border-bottom: 1px solid #1d2a40;
            vertical-align: top;
            color: #dce5f2;
        }}

        tr:hover td {{
            background: rgba(26, 43, 67, .34);
        }}

        .num-cell {{
            color: #667991;
            width: 55px;
        }}

        .finding-title {{
            font-weight: 800;
            min-width: 190px;
        }}

        .category-chip {{
            display: inline-block;
            padding: 6px 9px;
            border-radius: 8px;
            background: #142238;
            color: #aec0d7;
            font-size: .75rem;
            white-space: nowrap;
        }}

        .evidence-box {{
            margin: 0;
            min-width: 300px;
            max-width: 520px;
            max-height: 210px;
            overflow: auto;
            white-space: pre-wrap;
            word-break: break-word;
            background: #050b15;
            border: 1px solid #1e2d44;
            color: #8ee6b0;
            border-radius: 10px;
            padding: 10px;
            font-family: Consolas, "Courier New", monospace;
            font-size: .78rem;
            line-height: 1.5;
            text-align: left;
            direction: ltr;
        }}

        .recommendation-cell {{
            min-width: 260px;
            color: #c4d0df;
            line-height: 1.55;
        }}

        .empty-row td {{
            text-align: center;
            color: var(--green);
            padding: 30px;
        }}

        details {{
            border: 1px solid #22324a;
            background: #0b1526;
            border-radius: 12px;
            margin-bottom: 10px;
            overflow: hidden;
        }}

        summary {{
            cursor: pointer;
            padding: 14px 16px;
            font-weight: 800;
            direction: ltr;
            text-align: left;
        }}

        details[open] summary {{
            border-bottom: 1px solid #22324a;
        }}

        .raw-output {{
            margin: 0;
            padding: 16px;
            max-height: 430px;
            overflow: auto;
            white-space: pre-wrap;
            word-break: break-word;
            background: #050b15;
            color: #a9e5bd;
            font-family: Consolas, "Courier New", monospace;
            font-size: .78rem;
            line-height: 1.55;
            direction: ltr;
            text-align: left;
        }}

        .coverage-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
            gap: 9px;
        }}

        .coverage-item {{
            padding: 11px 12px;
            border: 1px solid #22324a;
            border-radius: 10px;
            background: #0a1424;
            direction: ltr;
            text-align: left;
            color: #becbdd;
            font-size: .82rem;
        }}

        .coverage-dot {{
            display: inline-block;
            width: 8px;
            height: 8px;
            border-radius: 50%;
            background: #4cc38a;
            margin-right: 8px;
        }}

        .footer {{
            padding: 26px 0 10px;
            text-align: center;
            color: #71849c;
            font-size: .8rem;
            line-height: 1.7;
            direction: ltr;
        }}

        .hidden {{
            display: none !important;
        }}

        @media (max-width: 1050px) {{
            .hero,
            .grid-two {{
                grid-template-columns: 1fr;
            }}

            .stats {{
                grid-template-columns: repeat(3, 1fr);
            }}

            .meta-grid {{
                grid-template-columns: repeat(2, 1fr);
            }}
        }}

        @media (max-width: 650px) {{
            .container {{
                width: min(100% - 20px, 1600px);
            }}

            .topbar-inner {{
                align-items: flex-start;
                padding: 12px 0;
                flex-direction: column;
            }}

            .stats {{
                grid-template-columns: repeat(2, 1fr);
            }}

            .meta-grid {{
                grid-template-columns: 1fr;
            }}

            .hero-main,
            .risk-panel,
            .panel-body {{
                padding: 16px;
            }}
        }}

        @media print {{
            .topbar,
            .tools,
            .button {{
                display: none !important;
            }}

            body {{
                background: white;
                color: black;
            }}

            .panel,
            .stat-card,
            .category-card,
            details {{
                box-shadow: none;
                break-inside: avoid;
            }}
        }}
    </style>
</head>

<body>

<header class="topbar">
    <div class="container topbar-inner">
        <div class="brand">
            <div class="brand-mark">S</div>

            <div>
                <div class="brand-title">
                    Sharadqah Security Dashboard
                </div>

                <div class="brand-sub">
                    Academic Web Vulnerability Assessment Framework
                </div>
            </div>
        </div>

        <div class="top-actions">
            <button class="button" onclick="window.print()">
                Print / PDF
            </button>
        </div>
    </div>
</header>

<main class="container main">

    <section class="hero">

        <div class="panel hero-main">

            <div class="eyebrow">
                Vulnerability Assessment Report
            </div>

            <h1 class="hero-title">
                {html.escape(scanner.host)}
            </h1>

            <div class="hero-url">
                {html.escape(scanner.final_url)}
            </div>

            <div class="meta-grid">

                <div class="meta-box">
                    <div class="meta-label">Original Target</div>
                    <div class="meta-value">
                        {html.escape(scanner.original_target)}
                    </div>
                </div>

                <div class="meta-box">
                    <div class="meta-label">HTTP Status</div>
                    <div class="meta-value">
                        {html.escape(server_status)}
                    </div>
                </div>

                <div class="meta-box">
                    <div class="meta-label">Generated</div>
                    <div class="meta-value">
                        {html.escape(report_generated)}
                    </div>
                </div>

                <div class="meta-box">
                    <div class="meta-label">Total Findings</div>
                    <div class="meta-value">
                        {total_findings}
                    </div>
                </div>

            </div>

        </div>

        <div class="panel risk-panel">

            <div class="risk-top">
                <div>
                    <div class="meta-label">
                        Overall Risk
                    </div>

                    <span class="severity-badge {badge_class(overall_risk)}">
                        {overall_risk}
                    </span>
                </div>

                <div class="risk-score">
                    {risk_score}<small>/100</small>
                </div>
            </div>

            <div class="risk-meter">
                <div></div>
            </div>

            <div class="risk-message">
                {html.escape(risk_message)}
            </div>

            <div class="risk-note">
                Risk index is a dashboard heuristic, not a CVSS score.
            </div>

        </div>

    </section>

    <section class="stats">

        <div class="stat-card" style="--stat-color:#8b1e3f">
            <div class="stat-value">{counts["CRITICAL"]}</div>
            <div class="stat-label">CRITICAL</div>
        </div>

        <div class="stat-card" style="--stat-color:#dc3545">
            <div class="stat-value">{counts["HIGH"]}</div>
            <div class="stat-label">HIGH</div>
        </div>

        <div class="stat-card" style="--stat-color:#f59e0b">
            <div class="stat-value">{counts["MEDIUM"]}</div>
            <div class="stat-label">MEDIUM</div>
        </div>

        <div class="stat-card" style="--stat-color:#22a6d5">
            <div class="stat-value">{counts["LOW"]}</div>
            <div class="stat-label">LOW</div>
        </div>

        <div class="stat-card" style="--stat-color:#687386">
            <div class="stat-value">{counts["INFO"]}</div>
            <div class="stat-label">INFO</div>
        </div>

        <div class="stat-card" style="--stat-color:#58a6ff">
            <div class="stat-value">{total_findings}</div>
            <div class="stat-label">TOTAL</div>
        </div>

    </section>

    <section class="grid-two">

        <div class="panel">

            <div class="panel-head">
                <div class="panel-title">
                    Severity Distribution
                </div>
            </div>

            <div class="panel-body">
                {severity_bars}
            </div>

        </div>

        <div class="panel">

            <div class="panel-head">
                <div class="panel-title">
                    Priority Actions
                </div>
            </div>

            <div class="panel-body">
                {priority_items}
            </div>

        </div>

    </section>

    <section class="panel" style="margin-bottom:18px">

        <div class="panel-head">
            <div class="panel-title">
                Findings by Category
            </div>
        </div>

        <div class="panel-body">
            <div class="category-grid">
                {category_cards}
            </div>
        </div>

    </section>

    <section class="panel findings-panel">

        <div class="panel-head">
            <div class="panel-title">
                Vulnerability Findings
            </div>

            <div id="visibleCount" class="brand-sub">
                {total_findings} visible
            </div>
        </div>

        <div class="tools">

            <input
                id="searchInput"
                class="search"
                type="text"
                placeholder="Search findings, categories, evidence or recommendations..."
            >

            <div class="filters">
                <button class="filter-btn active" data-filter="ALL">ALL</button>
                <button class="filter-btn" data-filter="CRITICAL">CRITICAL</button>
                <button class="filter-btn" data-filter="HIGH">HIGH</button>
                <button class="filter-btn" data-filter="MEDIUM">MEDIUM</button>
                <button class="filter-btn" data-filter="LOW">LOW</button>
                <button class="filter-btn" data-filter="INFO">INFO</button>
            </div>

        </div>

        <div class="table-wrap">

            <table id="findingsTable">

                <thead>
                    <tr>
                        <th>#</th>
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

    </section>

    <section class="grid-two">

        <div class="panel">

            <div class="panel-head">
                <div class="panel-title">
                    Technical Output
                </div>
            </div>

            <div class="panel-body">

                <details open>
                    <summary>HTTP Response Headers</summary>
                    <pre class="raw-output">{html.escape(scanner.raw_headers or "No HTTP headers captured.")}</pre>
                </details>

                <details>
                    <summary>Nmap Results</summary>
                    <pre class="raw-output">{html.escape(scanner.nmap_output or "No Nmap output available.")}</pre>
                </details>

                <details>
                    <summary>Nikto Results</summary>
                    <pre class="raw-output">{html.escape(scanner.nikto_output or "No Nikto output available.")}</pre>
                </details>

            </div>

        </div>

        <div class="panel">

            <div class="panel-head">
                <div class="panel-title">
                    Configured Scan Coverage
                </div>
            </div>

            <div class="panel-body">

                <div class="coverage-grid">
                    <div class="coverage-item"><span class="coverage-dot"></span>Security Headers</div>
                    <div class="coverage-item"><span class="coverage-dot"></span>Information Disclosure</div>
                    <div class="coverage-item"><span class="coverage-dot"></span>Cookie Security</div>
                    <div class="coverage-item"><span class="coverage-dot"></span>HTTPS Redirect</div>
                    <div class="coverage-item"><span class="coverage-dot"></span>TLS Inspection</div>
                    <div class="coverage-item"><span class="coverage-dot"></span>CORS Policy</div>
                    <div class="coverage-item"><span class="coverage-dot"></span>HTTP Methods</div>
                    <div class="coverage-item"><span class="coverage-dot"></span>HTML / Forms</div>
                    <div class="coverage-item"><span class="coverage-dot"></span>Mixed Content</div>
                    <div class="coverage-item"><span class="coverage-dot"></span>Subresource Integrity</div>
                    <div class="coverage-item"><span class="coverage-dot"></span>robots.txt</div>
                    <div class="coverage-item"><span class="coverage-dot"></span>security.txt</div>
                    <div class="coverage-item"><span class="coverage-dot"></span>Nmap</div>
                    <div class="coverage-item"><span class="coverage-dot"></span>Nikto</div>
                </div>

            </div>

        </div>

    </section>

    <footer class="footer">
        Sharadqah Academic Security Scanner
        <br>
        © {datetime.now().year} Mohamad Khaled Sharadqah
        <br>
        Generated on {html.escape(report_generated)}
    </footer>

</main>

<script>
    const rows = Array.from(
        document.querySelectorAll("#findingsTable tbody .finding-row")
    );

    const searchInput = document.getElementById("searchInput");
    const filterButtons = Array.from(
        document.querySelectorAll(".filter-btn")
    );

    const visibleCount = document.getElementById("visibleCount");

    let activeFilter = "ALL";

    function applyFilters() {{
        const term = (searchInput.value || "").trim().toLowerCase();
        let visible = 0;

        rows.forEach(row => {{
            const matchesSeverity =
                activeFilter === "ALL" ||
                row.dataset.severity === activeFilter;

            const matchesSearch =
                term === "" ||
                row.innerText.toLowerCase().includes(term);

            const show = matchesSeverity && matchesSearch;

            row.classList.toggle("hidden", !show);

            if (show) {{
                visible += 1;
            }}
        }});

        visibleCount.textContent = visible + " visible";
    }}

    searchInput.addEventListener("input", applyFilters);

    filterButtons.forEach(button => {{
        button.addEventListener("click", () => {{
            filterButtons.forEach(btn => btn.classList.remove("active"));
            button.classList.add("active");
            activeFilter = button.dataset.filter;
            applyFilters();
        }});
    }});

    applyFilters();
</script>

</body>
</html>
"""

    with open(output_file, "w", encoding="utf-8") as f:
        f.write(report)

# =========================================================
# JSON Report
# =========================================================
def generate_json(scanner, filename):
    data = {
        "target": scanner.original_target,
        "final_url": scanner.final_url,
        "timestamp": datetime.now().isoformat(),
        "findings": [asdict(x) for x in scanner.findings]
    }

    with open(filename, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=4, ensure_ascii=False)

# =========================================================
# CLI
# =========================================================
def main():
    print_banner()

    parser = argparse.ArgumentParser(
        prog="sharadqah",
        description="Academic Web Vulnerability Assessment Framework"
    )

    parser.add_argument("target", help="Target URL")
    parser.add_argument("--i-have-permission", action="store_true", help="Confirm authorization to scan the target")
    parser.add_argument("--skip-nmap", action="store_true", help="Skip Nmap scan")
    parser.add_argument("--skip-nikto", action="store_true", help="Skip Nikto scan")
    parser.add_argument("--insecure", action="store_true", help="Ignore TLS certificate validation for HTTP requests")
    parser.add_argument("--timeout", type=int, default=15, help="HTTP timeout in seconds")
    parser.add_argument("-o", "--output", help="HTML report filename")

    args = parser.parse_args()

    if not args.i_have_permission:
        print(R + "\n[!] Scan cancelled." + W)
        print(Y + "Use --i-have-permission only for systems you own or are authorized to test." + W)
        sys.exit(1)

    try:
        scanner = SharadqahScanner(
            args.target,
            timeout=args.timeout,
            insecure=args.insecure
        )
    except ValueError as e:
        print(R + f"[!] {e}" + W)
        sys.exit(1)

    start = time.time()
    scanner.run(skip_nmap=args.skip_nmap, skip_nikto=args.skip_nikto)

    safe_host = re.sub(r"[^a-zA-Z0-9._-]", "_", scanner.host)
    report_name = args.output or f"Sharadqah_Report_{safe_host}.html"
    json_name = f"Sharadqah_Report_{safe_host}.json"

    generate_report(scanner, report_name)
    generate_json(scanner, json_name)

    elapsed = round(time.time() - start, 2)

    print()
    print(G + "[✔] Scan completed successfully." + W)
    print(Y + f"[*] Findings: {len(scanner.findings)}" + W)
    print(C + f"[*] HTML report: {report_name}" + W)
    print(C + f"[*] JSON report: {json_name}" + W)
    print(G + f"[*] Scan time: {elapsed} seconds" + W)

if __name__ == "__main__":
    main()
