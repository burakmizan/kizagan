import asyncio
from rich.console import Console
from bs4 import BeautifulSoup
from urllib.parse import urljoin, urlparse
from core.requester import Requester

console = Console()

class Spider:
    """
    Recursive Site Mapper for content discovery.
    """
    def __init__(self, requester: Requester, max_depth=3):
        self.requester = requester
        self.max_depth = max_depth
        self.visited = set()
        self.site_map = {} # url -> [links]

    async def crawl(self, start_url: str):
        """Starts the crawling process."""
        console.print(f"[cyan]🕸️ [Phase 4.2] Site Mapper (Spidering depth {self.max_depth})...[/cyan]")
        
        # Domain Scope
        parsed = urlparse(start_url)
        self.domain = parsed.netloc
        
        await self._crawl_recursive(start_url, 0)
        
        console.print(f"   [green]Spider completed: Mapped {len(self.site_map)} unique pages.[/green]")
        return self.site_map

    async def _crawl_recursive(self, url: str, depth: int):
        if depth > self.max_depth:
            return
        if url in self.visited:
            return
        
        self.visited.add(url)
        
        # Fetch
        res = await self.requester.get_text(url)
        if not res.get("success"):
            return

        soup = BeautifulSoup(res.get("text", ""), 'html.parser')
        links = []
        
        # Extract links
        for a in soup.find_all("a", href=True):
            href = a['href']
            abs_url = urljoin(url, href)
            # Remove fragment
            abs_url = abs_url.split("#")[0]
            
            # Scope check
            if urlparse(abs_url).netloc == self.domain:
                links.append(abs_url)
                
        self.site_map[url] = list(set(links)) # Unique links from this page
        
        # Recurse (BFS/DFS hybrid via async)
        # We limit concurrency here to avoid swamping: simplistic approach (sequential loop or limited gather)
        # For this tool, let's limit to 5 concurrent sub-crawls per page to stay polite-ish
        
        sub_tasks = []
        for link in list(set(links))[:5]: # Limit fan-out 
             task = self._crawl_recursive(link, depth + 1)
             sub_tasks.append(task)
             
        if sub_tasks:
             await asyncio.gather(*sub_tasks)
             
