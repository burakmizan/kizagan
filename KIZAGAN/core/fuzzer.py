import asyncio
from typing import List, Dict
from core.requester import Requester
from rich.console import Console
from urllib.parse import urljoin

console = Console()

class Fuzzer:
    """
    Directory/Path Enumeration using generic wordlist.
    """
    def __init__(self, requester: Requester):
        self.requester = requester
        self.wordlist = [
            'admin', 'administrator', 'backup', 'db', 'config', 'uploads', 
            'api', 'test', 'dev', 'logs', 'wp-admin', 'robots.txt', 
            'dashboard', 'private', '.env', '.git'
        ]

    async def run(self, base_url: str) -> List[str]:
        """Fuzzes common directories."""
        console.print(f"[cyan]📂 [Phase 3.5] Content Discovery: Fuzzing {len(self.wordlist)} common paths...[/cyan]")
        
        found_paths = []
        
        # Helper to check a path
        async def check_path(path):
            url = urljoin(base_url, path)
            # Use 'check_connection' style logic or 'get_text' but we only care about status code
            # We use check_connection for speed (HEAD/minimal fetch usually, but our requester does GET)
            # Fuzzer should use GET to be sure, some servers exclude HEAD.
            res = await self.requester.check_connection(url)
            
            if res.get("alive"):
                status = res.get("status")
                if status == 200 or status == 403:
                    return f"{path} (Status: {status})"
            return None

        tasks = [check_path(word) for word in self.wordlist]
        results = await asyncio.gather(*tasks)
        
        found_paths = [r for r in results if r]
        
        if found_paths:
            console.print(f"   [green]Found Directories/Files:[/green]")
            for fp in found_paths:
                console.print(f"    - {fp}")
        else:
            console.print("   [dim]No common hidden paths found.[/dim]")
            
        return found_paths
