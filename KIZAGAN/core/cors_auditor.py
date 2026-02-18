import aiohttp
from rich.console import Console
from core.requester import Requester

console = Console()

class CORSAuditor:
    """
    Audits Cross-Origin Resource Sharing (CORS) configurations.
    Checks if the server trusts arbitrary origins.
    """
    def __init__(self, requester: Requester):
        self.requester = requester
        self.vulns = []

    async def run(self, url: str):
        console.print(f"[cyan]🔓 [Phase 7.3] CORS Misconfiguration Audit...[/cyan]")
        
        # Test Origin
        evil_origin = "http://evil-kizagan.com"
        
        # We need to send a custom Origin header.
        # Requester abstraction might be limiting here if we can't inject headers easily via run methods.
        # But 'check_connection' or similar won't work. We need raw session access or a new method in Requester.
        # Since we are in 'core', we can access `self.requester._get_session_args()` as done in `Scanner`.
        
        session_kwargs, request_kwargs = self.requester._get_session_args()
        
        # Add checks for arbitrary origin reflection
        headers = request_kwargs.get("headers", {}).copy()
        headers["Origin"] = evil_origin
        
        try:
            async with aiohttp.ClientSession(**session_kwargs) as session:
                async with session.get(url, headers=headers, **request_kwargs) as resp:
                     # Check Access-Control-Allow-Origin
                     acao = resp.headers.get("Access-Control-Allow-Origin")
                     acac = resp.headers.get("Access-Control-Allow-Credentials")
                     
                     if acao:
                          if acao == "*" or acao == evil_origin:
                               console.print(f"   [bold red]!!! PERMISSIVE CORS DETECTED !!![/bold red]")
                               console.print(f"   Reflected Origin: {acao}")
                               
                               vuln_text = f"Permissive CORS: Reflects {acao}"
                               if acac == "true":
                                    console.print(f"   [bold red]   + Credentials Allowed (CRITICAL)![/bold red]")
                                    vuln_text += " (Credentials Allowed)"
                                    
                               self.vulns.append(vuln_text)
                          else:
                               console.print(f"   [green]CORS Safe-ish:[/green] Allowed Origin: {acao}")
                     else:
                          console.print(f"   [dim]No CORS headers present.[/dim]")
                          
        except Exception as e:
            console.print(f"   [red]CORS Audit Error:[/red] {e}")
            
        return self.vulns
