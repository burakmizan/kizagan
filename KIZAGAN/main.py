print("DEBUG: STARTING KIZAGAN...", flush=True)
import sys
import os
import typer
import asyncio
import socket
from typing import Optional
from rich.console import Console
from urllib.parse import urlparse

# Add current directory to path to ensure imports work
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from core.utils import print_banner, print_disclaimer
from core.requester import Requester
from core.scanner import Scanner
from core.osint import get_subdomains
from core.fingerprint import TechFingerprinter
from core.ssl_checker import SSLChecker
from core.reporter import Reporter
from core.port_scanner import PortScanner
from core.fuzzer import Fuzzer
from core.cvss import CVSS
from core.auditor import CredentialAuditor

app = typer.Typer()
console = Console()

async def run_scan_flow(url: str, proxy: Optional[str]):
    """Runs the full professional scan flow."""
    # Data Aggregation
    scan_results = {
        "target": url,
        "subdomains": [],
        "tech_stack": [],
        "ssl_info": {},
        "open_ports": [],
        "hidden_dirs": [],
        "vulns": [] # Will store list of dicts: {'name', 'score', 'severity', 'color'}
    }

    # 0. Initial Setup & Connectivity
    requester = Requester(proxy=proxy)
    with console.status(f"[bold green]Establishing connection with {url}...[/bold green]", spinner="dots"):
        result = await requester.check_connection(url)
    
    if not result.get("alive"):
         console.print(f"[bold red]✖ Connection Failed:[/bold red] {result.get('error')}")
         return
         
    console.print(f"[bold green]✔ Target is Live![/bold green] (Status: {result.get('status')})")

    # 1. Infrastructure Analysis (Port Scan)
    # Extract Hostname
    parsed = urlparse(url)
    hostname = parsed.netloc
    if ":" in hostname:
         hostname = hostname.split(":")[0]
         
    try:
        target_ip = socket.gethostbyname(hostname)
        console.print(f"   [dim]Target IP: {target_ip}[/dim]")
        port_scanner = PortScanner()
        scan_results["open_ports"] = await port_scanner.scan_ports(target_ip)
        
        # Add high-risk ports to vulns if needed? 
        # For now, let's just create an "Open Port" finding for report consistency if we want scores.
        # Reporter handles open_ports separately for list, but we can also add them to vulns for scoring.
        for p in scan_results["open_ports"]:
             if p['port'] in [21, 22, 3389, 445, 1433, 3306]:
                  # Add as vulnerability for scoring
                  scan_results["vulns"].append(f"Exposed Service: {p['port']}/tcp ({p['service']})")

    except Exception as e:
        console.print(f"   [red]DNS Resolution Failed for Port Scan:[/red] {e}")


    # 2. Tech Fingerprinting
    fingerprinter = TechFingerprinter(requester)
    scan_results["tech_stack"] = await fingerprinter.identify(url)

    # 3. SSL Analysis (Sync)
    if url.startswith("https"):
        ssl_checker = SSLChecker()
        ssl_res = ssl_checker.check(url)
        scan_results["ssl_info"] = ssl_res
        if not ssl_res.get("valid"):
             scan_results["vulns"].append("Expired/Invalid SSL Certificate")

    # 4. OSINT
    domain = hostname
    if domain.startswith("www."): domain = domain[4:]
    scan_results["subdomains"] = list(await get_subdomains(domain))
    
    # 5. Content Discovery (Fuzzing)
    fuzzer = Fuzzer(requester)
    scan_results["hidden_dirs"] = await fuzzer.run(url)

    # 6. Default Credential Audit
    auditor = CredentialAuditor(requester)
    # Combine hidden_dirs and potential root paths
    paths_to_audit = scan_results["hidden_dirs"] + ["/admin", "/login", "/wp-login.php"]
    cred_vulns = await auditor.check_defaults(url, paths_to_audit)
    scan_results["vulns"].extend(cred_vulns)

    # 7. Active Scan
    scanner = Scanner(url, proxy=proxy)
    await scanner.run_full_scan()
    scan_results["vulns"].extend(scanner.vulnerabilities)

    # 8. CVSS Scoring & Normalization
    # Convert string findings to CVSS objects
    normalized_vulns = []
    # Deduplicate findings
    unique_vulns = list(set(scan_results["vulns"]))
    
    for v in unique_vulns:
        score, severity, color = CVSS.get_score(v)
        normalized_vulns.append({
            'name': v,
            'score': score,
            'severity': severity,
            'color': color
        })
    scan_results["vulns"] = normalized_vulns

    # 9. Report Generation
    reporter = Reporter()
    report_path = reporter.generate_report(scan_results)
    console.print(f"\n[bold white on green] REPORT GENERATED: {report_path} [/bold white on green]")

@app.command()
def main(
    target: str = typer.Argument(..., help="Target URL to scan (e.g., http://example.com)"),
    proxy: Optional[str] = typer.Option(None, help="Proxy URL (e.g., http://127.0.0.1:8080)"),
):
    """
    KIZAGAN - Red Team Security Framework
    """
    # Always print banner first
    print_banner()
    print_disclaimer()
    
    # Validate URL
    if not target.startswith(("http://", "https://")):
        console.print("[bold red]Error: Target URL must start with http:// or https://[/bold red]")
        raise typer.Exit(code=1)
        
    # Run async scan flow
    try:
        asyncio.run(run_scan_flow(target, proxy))
    except KeyboardInterrupt:
        console.print("\n[bold red]Scan interrupted by user.[/bold red]")
    except Exception as e:
        console.print(f"[bold red]An unexpected error occurred:[/bold red] {e}")

if __name__ == "__main__":
    try:
        app()
    except Exception as e:
        print(f"CRITICAL ERROR: {e}")