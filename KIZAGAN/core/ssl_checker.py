import ssl
import socket
from datetime import datetime
from rich.console import Console
from urllib.parse import urlparse

console = Console()

class SSLChecker:
    """
    Analyzes SSL/TLS Certificates.
    """
    def check(self, target_url: str):
        console.print("[cyan]🔒 [Phase 1.8] SSL/TLS Certificate Analysis...[/cyan]")
        
        parsed = urlparse(target_url)
        hostname = parsed.netloc
        port = 443
        
        context = ssl.create_default_context()
        
        try:
            with socket.create_connection((hostname, port), timeout=5) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    cert = ssock.getpeercert()
                    
                    # Extract Info
                    subject = dict(x[0] for x in cert['subject'])
                    issuer = dict(x[0] for x in cert['issuer'])
                    
                    not_after = datetime.strptime(cert['notAfter'], '%b %d %H:%M:%S %Y %Z')
                    days_left = (not_after - datetime.now()).days
                    
                    protocol = ssock.version()
                    
                    # Report
                    console.print(f"   [green]Issuer:[/green] {issuer.get('organizationName', issuer.get('commonName', 'Unknown'))}")
                    console.print(f"   [green]Protocol:[/green] {protocol}")
                    
                    if days_left < 7:
                        console.print(f"   [bold red]⚠️  Certificate Expiring Soon ({days_left} days left)[/bold red]")
                    elif days_left < 0:
                        console.print(f"   [bold red]⚠️  CERTIFICATE EXPIRED[/bold red]")
                    else:
                        console.print(f"   [green]Valid for:[/green] {days_left} days")
                        
                    return {
                        "issuer": issuer.get('organizationName', issuer.get('commonName')),
                        "days_left": days_left,
                        "protocol": protocol,
                        "valid": days_left > 0
                    }

        except Exception as e:
            console.print(f"   [red]SSL Check Failed:[/red] {e}")
            return {"valid": False, "error": str(e)}
