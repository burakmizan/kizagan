from typing import List, Dict, Any
from bs4 import BeautifulSoup
from core.requester import Requester
from rich.console import Console

console = Console()

class TechFingerprinter:
    """
    Identifies technologies running on the target.
    """
    def __init__(self, requester: Requester):
        self.requester = requester

    async def identify(self, url: str) -> List[str]:
        console.print("[cyan]🔍 [Phase 1.5] Fingerprinting Tech Stack...[/cyan]")
        technologies = set()
        
        # 1. Fetch headers and content
        res = await self.requester.get_text(url)
        if not res.get("success"):
            return []
            
        headers = {} 
        # Since requester doesn't fully return headers in get_text (yet), we will rely on 
        # heuristic check via a new HEAD request if needed or assume we can't fully check headers here.
        # However, check_connection returns 'server'.
        
        # For this MVP, we will do a fresh HEAD request to inspect headers properly
        # accessing the protected _get_session_args to respect proxy settings
        # (This duplicates logic but ensures correctness without refactoring Requester API right now)
        try:
             import aiohttp
             session_kwargs, request_kwargs = self.requester._get_session_args()
             async with aiohttp.ClientSession(**session_kwargs) as session:
                 async with session.head(url, **request_kwargs) as resp:
                     headers = resp.headers
        except:
             pass

        # Header Analysis
        if "Server" in headers:
            technologies.add(headers["Server"])
        if "X-Powered-By" in headers:
            technologies.add(headers["X-Powered-By"])
        
        # Cookie Analysis
        if "Set-Cookie" in headers:
            cookie_str = str(headers["Set-Cookie"])
            if "PHPSESSID" in cookie_str: technologies.add("PHP")
            if "JSESSIONID" in cookie_str: technologies.add("Java/JSP")
            if "wp-settings" in cookie_str: technologies.add("WordPress")
            if "csrftoken" in cookie_str: technologies.add("Django/Python")
            if "ASP.NET_SessionId" in cookie_str: technologies.add("ASP.NET")
            
        # HTML Meta Analysis
        soup = BeautifulSoup(res.get("text", ""), 'html.parser')
        meta_gen = soup.find("meta", attrs={"name": "generator"})
        if meta_gen and meta_gen.get("content"):
            technologies.add(meta_gen.get("content"))
            
        # Common Scripts/Patterns
        html_text = res.get("text", "").lower()
        if "/wp-content/" in html_text: technologies.add("WordPress")
        if "jquery" in html_text: technologies.add("jQuery")
        if "bootstrap" in html_text: technologies.add("Bootstrap")
        if "react" in html_text or "react-dom" in html_text: technologies.add("React")
        
        detected = list(technologies)
        if detected:
            console.print(f"   [green]Detected:[/green] {', '.join(detected)}")
        else:
            console.print("   [dim]No specific technologies identified.[/dim]")
            
        return detected
