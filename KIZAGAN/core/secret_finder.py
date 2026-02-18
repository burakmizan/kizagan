import re
import math
from rich.console import Console
from core.requester import Requester

console = Console()

class SecretFinder:
    """
    Scans content for Secrets, Keys, and High Entropy Strings.
    """
    def __init__(self, requester: Requester):
        self.requester = requester
        self.vulns = []
        
        self.regex_db = {
            "AWS Access Key": r"AKIA[0-9A-Z]{16}",
            "Google API Key": r"AIza[0-9A-Za-z\\-_]{35}",
            "Firebase URL": r"[a-z0-9.-]+\.firebaseio\.com",
            "Slack Webhook": r"https://hooks.slack.com/services/T[a-zA-Z0-9_]+/B[a-zA-Z0-9_]+/[a-zA-Z0-9_]+",
            "RSA Private Key": r"-----BEGIN RSA PRIVATE KEY-----",
            "Generic API Key": r"[a-zA-Z0-9]{32,45}" # Can be noisy
        }
        
        self.todo_db = [
            "// TODO", "# TODO", "<!-- TODO", 
            "// FIX", "// FIXME", 
            "// hack", "// password"
        ]

    def shannon_entropy(self, data):
        """Calculates Shannon Entropy."""
        if not data: return 0
        entropy = 0
        for x in range(256):
            p_x = float(data.count(chr(x))) / len(data)
            if p_x > 0:
                entropy += - p_x * math.log(p_x, 2)
        return entropy

    async def run(self, url: str):
        console.print(f"[cyan]🔑 [Phase 7.4] Secret & Entropy Miner...[/cyan]")
        
        # We need the page content.
        # We should accept content as argument to avoid re-fetching, 
        # but for modularity we fetch or assume cache.
        # Let's fetch.
        res = await self.requester.get_text(url)
        if not res.get("success"): return []
        
        content = res.get("text", "")
        
        # 1. Regex Scan
        for name, pattern in self.regex_db.items():
            matches = re.findall(pattern, content)
            for m in matches:
                # Filter out likely false positives for Generic
                if name == "Generic API Key":
                     if self.shannon_entropy(m) < 4.5: continue # Low entropy likely not a key
                
                # Mask output
                masked = m[:4] + "*" * (len(m)-8) + m[-4:] if len(m) > 10 else "***"
                console.print(f"   [bold red]!!! SECRET FOUND ({name}) !!![/bold red]: {masked}")
                self.vulns.append(f"Secret Found: {name}")

        # 2. Comment Scan
        for comment in self.todo_db:
             if comment in content:
                  # Extract snippet
                  idx = content.find(comment)
                  snippet = content[idx:idx+50].replace("\n", " ").strip()
                  console.print(f"   [yellow]Developer Comment:[/yellow] {snippet}...")
                  # Optional: Add to report as INFO?
                  # self.vulns.append(f"Info Leak: Developer Comment ({comment})")

        return self.vulns
