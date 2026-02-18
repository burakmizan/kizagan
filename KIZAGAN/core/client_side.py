import re
from rich.console import Console
from bs4 import BeautifulSoup

console = Console()

class ClientSideScanner:
    """
    Checks for DOM-XSS and Clickjacking.
    """
    
    def __init__(self, scanner_obj):
        # We might need scanner object to reuse requester if needed, 
        # or we just take content.
        self.scanner = scanner_obj

    def check_clickjacking(self, headers: dict) -> list:
        """Checks for X-Frame-Options or CSP frame-ancestors."""
        vulns = []
        x_frame = headers.get("X-Frame-Options", "")
        csp = headers.get("Content-Security-Policy", "")
        
        if not x_frame and "frame-ancestors" not in csp:
            console.print("   [yellow]⚠️  Missing Anti-Clickjacking Headers![/yellow]")
            vulns.append("Clickjacking Possible (Missing X-Frame-Options/CSP)")
        return vulns

    def check_dom_xss(self, html_content: str) -> list:
        """Passive scan for dangerous sinks in JS."""
        vulns = []
        
        # Sinks and Sources
        dangerous_sinks = [
            r'eval\(', r'setTimeout\(', r'setInterval\(', r'document\.write\(', 
            r'document\.writeln\(', r'innerHTML\s*=', r'outerHTML\s*='
        ]
        dangerous_sources = [
            r'location\.hash', r'location\.search', r'location\.href', 
            r'document\.referrer', r'window\.name', r'document\.cookie'
        ]

        # Simple grep heuristic
        # We assume if both source and sink appear in the same script block, it's suspicious.
        # This is very prone to false positives, so we only flag if we see a sink.
        
        # Extract script content
        soup = BeautifulSoup(html_content, 'html.parser')
        scripts = soup.find_all("script")
        
        found_sinks = set()
        for script in scripts:
            if script.string:
                js_code = script.string
                for sink in dangerous_sinks:
                    if re.search(sink, js_code):
                        found_sinks.add(sink.replace("\\", ""))
        
        if found_sinks:
            for fs in found_sinks:
                console.print(f"   [yellow]⚠️  Potential DOM-XSS Sink found:[/yellow] {fs}")
                vulns.append(f"Potential DOM-XSS Sink: {fs}")
                
        return vulns
