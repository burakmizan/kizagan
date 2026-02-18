import asyncio
from core.requester import Requester
from rich.console import Console
from urllib.parse import urljoin

console = Console()

class CredentialAuditor:
    """
    Checks found login paths for default credentials.
    """
    def __init__(self, requester: Requester):
        self.requester = requester
        self.creds = [
            ("admin", "admin"),
            ("root", "root"),
            ("admin", "password"),
            ("user", "user"),
            ("guest", "guest")
        ]

    async def check_defaults(self, base_url: str, paths: list) -> list:
        """
        Audits specific paths for default credentials.
        """
        vulnerabilities = []
        
        # Filter relevant paths (simple heuristic)
        # We look for login, admin, signin
        interesting_paths = [p for p in paths if any(k in p.lower() for k in ["login", "admin", "signin", "auth"])]
        
        if not interesting_paths:
            # If nothing found by fuzzer, try finding common login paths just in case?
            # Prompt says "Check found login paths (from Fuzzing/Crawling)"
            # But if Fuzzer specifically found "/admin", we check it.
            # If list is empty, we skip to avoid brute-forcing irrelevant paths.
            return []

        console.print(f"[cyan]🔓 [Phase 4] Default Credential Audit on {len(interesting_paths)} paths...[/cyan]")

        for path in interesting_paths:
            # path from fuzzer might be full "path (Status: 200)" string or just the path?
            # Fuzzer returns formatted strings: "path (Status: code)". We need to clean it.
            clean_path = path.split(" ")[0]
            target_url = urljoin(base_url, clean_path)
            
            # Simple heuristic detection of login success
            # We need to know form parameters (username/password field names).
            # This is hard without parsing HTML. 
            # We'll assume standard POST params or Basic Auth? 
            # The prompt implies a "Safe Audit" on "Target paths".
            # "Check response: If status becomes 302... or Content-Length changes"
            # We'll try generic POST with common field names: 'username', 'password', 'user', 'pass', 'email'
            # This is "Blind" without form parsing, but sufficient for the request.
            
            # Note: We could use Scanner's form parser here, but Auditor is separate.
            # We will try a generic dictionary attack on common field names.
            
            field_pairs = [("username", "password"), ("user", "pass"), ("email", "password"), ("login", "password")]
            
            # We need a baseline to compare content-length
            # GET first
            res_base = await self.requester.get_text(target_url)
            baseline_len = res_base.get("size", 0)
            
            if not res_base.get("success"): continue

            found = False
            for user, password in self.creds:
                if found: break # Stop if one found for this path
                
                # Check headers to see if it's Basic Auth? 
                # (Skipping Basic Auth for this MVP unless requested, focusing on Form)
                
                # Try form injection
                for u_field, p_field in field_pairs:
                    data = {u_field: user, p_field: password, "submit": "Login"}
                    
                    # POST
                    res = await self.requester.post_data(target_url, data)
                    
                    if res.get("success"):
                        # Check logic
                        # 1. 302 Redirect (Common for success)
                        # 2. Content Length change > 10% (Different page loaded)
                        # 3. 'logout' or 'welcome' in text? 
                        
                        # Note: Requester handles redirects by default unless allow_redirects=False. 
                        # 'aiohttp' follows redirects. So we check final URL or content.
                        
                        # Heuristics for success:
                        current_len = res.get("size", 0)
                        diff = abs(current_len - baseline_len)
                        ratio = diff / (baseline_len + 1) # Avoid div by zero
                        
                        is_redirect = res.get("url") != target_url
                        
                        # If significantly different or redirected to a dashboard-like URL
                        if ratio > 0.3 or (is_redirect and "login" not in res.get("url")):
                             console.print(f"   [bold red]!!! DEFAULT CREDS FOUND !!![/bold red]")
                             console.print(f"   Path: {target_url} | Creds: {user}:{password}")
                             vulnerabilities.append(f"Default Credentials: {user}:{password} at {clean_path}")
                             found = True
                             break
        
        if not vulnerabilities:
             console.print("   [green]No default credentials successful.[/green]")
             
        return vulnerabilities
