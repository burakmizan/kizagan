import asyncio
from typing import List
from core.requester import Requester
from rich.console import Console
from urllib.parse import urljoin, urlparse

console = Console()

class ParamMiner:
    """
    Discovers hidden GET parameters.
    """
    def __init__(self, requester: Requester):
        self.requester = requester
        self.params = [
            "debug", "admin", "test", "dev", "config", "v", "id", "source", 
            "dbg", "debug_mode", "user", "username", "password", "auth", "token", "key"
        ]

    async def run(self, url: str) -> List[str]:
        console.print(f"[cyan]⛏️ [Phase 4.5] Parameter Mining (Heuristic)...[/cyan]")
        
        discovered = []
        
        # 1. Establish Baseline
        res_base = await self.requester.get_text(url)
        if not res_base.get("success"):
            return []
            
        base_len = res_base.get("size", 0)
        base_code = res_base.get("status")
        
        # 2. Fuzz Params
        # We append ?param=random_value
        delimiter = "&" if "?" in url else "?"
        
        # Test one by one (Async)
        
        async def check_param(param):
            # Using a value meant to trigger change, e.g. 'true' or '1'
            test_url = f"{url}{delimiter}{param}=true"
            res = await self.requester.get_text(test_url)
            
            if res.get("success"):
                curr_len = res.get("size", 0)
                curr_code = res.get("status")
                
                # Compare
                # If status code changed, interesting.
                if curr_code != base_code:
                     return f"Hidden Parameter: {param} (Status: {curr_code})"
                     
                # If length changed significantly
                diff = abs(curr_len - base_len)
                ratio = diff / (base_len + 1)
                
                # Heuristic tolerance 5%
                if ratio > 0.05:
                    return f"Hidden Parameter: {param} (Content Change)"
                    
            return None

        tasks = [check_param(p) for p in self.params]
        results = await asyncio.gather(*tasks)
        
        discovered = [r for r in results if r]
        
        if discovered:
            for d in discovered:
                console.print(f"   [green]Found:[/green] {d}")
        else:
            console.print("   [dim]No hidden parameters found.[/dim]")
            
        return discovered
