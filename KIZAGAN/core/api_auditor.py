import asyncio
from rich.console import Console
from core.requester import Requester

console = Console()

class APIAuditor:
    """
    Audits for Modern API Vulnerabilities: NoSQL Injection & GraphQL.
    """
    def __init__(self, requester: Requester):
        self.requester = requester
        self.vulns = []

    async def run(self, url: str):
        console.print(f"[cyan]🧬 [Phase 6.5] API & NoSQL Auditor...[/cyan]")
        
        await self.check_graphql(url)
        await self.check_nosql(url)
        
        return self.vulns

    async def check_graphql(self, base_url: str):
        """Checks for GraphQL endpoints and Introspection."""
        endpoints = ["/graphql", "/gql", "/api/graphql", "/v1/graphql"]
        
        introspection_query = {
            "query": "{ __schema { types { name } } }"
        }
        
        for ep in endpoints:
            if base_url.endswith("/"): target = base_url[:-1] + ep
            else: target = base_url + ep
            
            # 1. Check existence
            res = await self.requester.get_text(target)
            # 400 Bad Request or 200 OK often means it's a GraphQL endpoint waiting for query
            if res.get("status") in [200, 400] and "Cannot GET" not in res.get("text", ""):
                 console.print(f"   [yellow]Possible GraphQL Endpoint:[/yellow] {target}")
                 
                 # 2. Check Introspection
                 post_res = await self.requester.post_json(target, introspection_query)
                 if post_res.get("success"):
                      text = post_res.get("text", "")
                      if "__schema" in text or "types" in text:
                           console.print(f"   [bold red]!!! GraphQL INTROSPECTION EXPOSED !!![/bold red] at {target}")
                           self.vulns.append(f"GraphQL Exposure: Introspection Enabled at {target}")
                           self.vulns.append(f"Schema Exposure: {target}")

    async def check_nosql(self, url: str):
        """Checks URL parameters for NoSQL Injection patterns."""
        # Only meaningful if there are parameters
        if "?" not in url: return
        
        console.print("   [dim]Testing for NoSQL Injection...[/dim]")
        
        # Payloads
        # MongoDB/NoSQL injection often uses objects in injection
        # e.g. ?user[$ne]=null
        
        # We need to parse params.
        # Simple string manipulation for MVP
        
        # Test 1: $ne=null (Not Equal Null - often bypasses auth)
        # Construct payload: replace `param=val` with `param[$ne]=null` ?
        # Or `param[$gt]=`
        
        # Requires identifying params first. We assume `url` has them.
        import urllib.parse
        parsed = urllib.parse.urlparse(url)
        qs = urllib.parse.parse_qs(parsed.query)
        
        if not qs: return
        
        for param in qs:
            # Construct injected query string
            # Python's requests/aiohttp pass dict params differently. 
            # We want to force `key[$ne]=null`.
            # We'll append it manually to URL.
            
            injected_qs = f"{param}[$ne]=null"
            # Replace original param
            # This is tricky with simple string replace if param appears multiple times, roughly:
            new_query = parsed.query.replace(f"{param}={qs[param][0]}", "") # Remove old
            if new_query: new_query += "&"
            new_query += injected_qs
            
            test_url = parsed._replace(query=new_query).geturl()
            
            # Baseline is needed. We assume Scanner established one, but we are isolated here.
            # Compare with original URL response
            res_orig = await self.requester.get_text(url)
            res_inj = await self.requester.get_text(test_url)
            
            if res_orig.get("success") and res_inj.get("success"):
                 # Heuristic: If Content-Length or Code changes drastically, OR 
                 # if it returns data where it shouldn't (bypass)
                 
                 # Logic: If original was a "Login Failed" or empty search, and Injection returns "Success" or data.
                 # Without knowing the app, hard to determine "Bypass".
                 # But we can flag "Anomaly".
                 
                 if res_orig.get("size") != res_inj.get("size"):
                      # Check if error or success
                      if "error" not in res_inj.get("text", "").lower():
                           # Very loose heuristic
                           # console.print(f"   [yellow]NoSQL Anomaly:[/yellow] {test_url}")
                           pass
