print("DEBUG: STARTING KIZAGAN...", flush=True)
import sys
import os
import typer
import asyncio
import socket
from typing import Optional
from rich.console import Console
from urllib.parse import urlparse

# Add current directory to path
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
from core.param_miner import ParamMiner
from core.spider import Spider
from core.api_auditor import APIAuditor
from core.ssrf_scanner import SSRFScanner
from core.file_inclusion import FileInclusionScanner
from core.cors_auditor import CORSAuditor
from core.secret_finder import SecretFinder
from core.cloud_bucket import CloudBucketScanner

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
        "vulns": [],
        "site_map": {} 
    }

    # 0. Connectivity
    requester = Requester(proxy=proxy)
    with console.status(f"[bold green]Establishing connection with {url}...[/bold green]", spinner="dots"):
        result = await requester.check_connection(url)
    
    if not result.get("alive"):
         console.print(f"[bold red]✖ Connection Failed:[/bold red] {result.get('error')}")
         return
    console.print(f"[bold green]✔ Target is Live![/bold green] (Status: {result.get('status')})")

    # 1. Infrastructure (Ports + Banners + CVEs)
    parsed = urlparse(url)
    hostname = parsed.netloc.split(":")[0]
    try:
        target_ip = socket.gethostbyname(hostname)
        console.print(f"   [dim]Target IP: {target_ip}[/dim]")
        port_scanner = PortScanner()
        scan_results["open_ports"] = await port_scanner.scan_ports(target_ip)
        
        for p in scan_results["open_ports"]:
             if p['port'] in [21, 22, 3389, 445, 1433, 3306]:
                  finding = f"Exposed Service: {p['port']}/tcp ({p['service']})"
                  if p.get('cves'): finding += f" [CVEs: {len(p['cves'])}]"
                  scan_results["vulns"].append(finding)
    except Exception as e:
        console.print(f"   [red]DNS Resolution Failed for Port Scan:[/red] {e}")


    # 2. Tech Fingerprinting
    fingerprinter = TechFingerprinter(requester)
    scan_results["tech_stack"] = await fingerprinter.identify(url)

    # 3. SSL Analysis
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
    
    # 5. Site Mapping (Spider)
    spider = Spider(requester, max_depth=2)
    scan_results["site_map"] = await spider.crawl(url)

    # 6. Content Discovery (Fuzzing)
    fuzzer = Fuzzer(requester)
    scan_results["hidden_dirs"] = await fuzzer.run(url)

    # 7. Parameter Mining
    param_miner = ParamMiner(requester)
    hidden_params = await param_miner.run(url)
    if hidden_params: scan_results["vulns"].extend(hidden_params)

    # 8. Cloud Bucket Discovery (New!)
    cloud_scanner = CloudBucketScanner(requester)
    scan_results["vulns"].extend(await cloud_scanner.run(url))

    # 9. API & NoSQL Audit
    api_auditor = APIAuditor(requester)
    api_vulns = await api_auditor.run(url)
    scan_results["vulns"].extend(api_vulns)

    # 10. Advanced Logic Vulnerabilities (SSRF, LFI, CORS, Secrets)
    
    # SSRF
    ssrf_scanner = SSRFScanner(requester)
    scan_results["vulns"].extend(await ssrf_scanner.run(url))
    
    # LFI
    lfi_scanner = FileInclusionScanner(requester)
    scan_results["vulns"].extend(await lfi_scanner.run(url))
    
    # CORS
    cors_auditor = CORSAuditor(requester)
    scan_results["vulns"].extend(await cors_auditor.run(url))
    
    # Secrets
    secret_finder = SecretFinder(requester)
    scan_results["vulns"].extend(await secret_finder.run(url))

    # 11. Credential Audit
    auditor = CredentialAuditor(requester)
    paths_to_audit = scan_results["hidden_dirs"] + ["/admin", "/login", "/wp-login.php"]
    cred_vulns = await auditor.check_defaults(url, paths_to_audit)
    scan_results["vulns"].extend(cred_vulns)

    # 12. Active Scan (SQLi, XSS, etc.)
    scanner = Scanner(url, proxy=proxy)
    await scanner.run_full_scan()
    scan_results["vulns"].extend(scanner.vulnerabilities)

    # 13. CVSS Scoring & Normalization
    normalized_vulns = []
    unique_vulns = list(set(scan_results["vulns"]))
    for v in unique_vulns:
        score, severity, color = CVSS.get_score(v)
        normalized_vulns.append({'name': v, 'score': score, 'severity': severity, 'color': color})
    scan_results["vulns"] = normalized_vulns

    # 14. Report Generation
    reporter = Reporter()
    report_path = reporter.generate_report(scan_results)
    console.print(f"\n[bold white on green] REPORT GENERATED: {report_path} [/bold white on green]")

@app.command()
def main(
    target: str = typer.Argument(..., help="Target URL (e.g., http://example.com)"),
    proxy: Optional[str] = typer.Option(None, help="Proxy URL (e.g., socks5://127.0.0.1:9050)"),
):
    """
    KIZAGAN - Advanced System Security Arsenal
    """
    print_banner()
    print_disclaimer()
    
    if not target.startswith(("http://", "https://")):
        console.print("[bold red]Error: Target URL must start with http:// or https://[/bold red]")
        raise typer.Exit(code=1)
        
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