import aiohttp
import asyncio
from typing import Optional, Dict, Any
import time
import random
from aiohttp_socks import ProxyConnector

class Requester:
    """
    Async request wrapper with WAF Evasion and SOCKS/HTTP Proxy capabilities.
    """
    def __init__(self, proxy: Optional[str] = None):
        self.proxy = proxy
        self.user_agents = [
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.114 Safari/537.36",
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/92.0.4515.107 Safari/537.36",
            "Mozilla/5.0 (iPhone; CPU iPhone OS 14_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/14.1.1 Mobile/15E148 Safari/604.1",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:89.0) Gecko/20100101 Firefox/89.0"
        ]
        
    def _get_headers(self) -> Dict[str, str]:
        """Returns headers with a random User-Agent."""
        return {
            "User-Agent": random.choice(self.user_agents),
            "Accept": "*/*",
            "Connection": "keep-alive"
        }

    async def _jitter(self):
        """Adds a random delay to avoid WAF rate limiting."""
        delay = random.uniform(0.5, 2.0)
        await asyncio.sleep(delay)

    def _get_session_args(self) -> Dict[str, Any]:
        """
        Determines whether to use a ProxyConnector (for SOCKS) or standard proxy arg.
        Returns a dictionary of kwargs for ClientSession and request method.
        """
        session_kwargs = {"headers": self._get_headers()}
        request_kwargs = {"timeout": 10}
        
        if self.proxy:
            if self.proxy.startswith(("socks4://", "socks5://")):
                connector = ProxyConnector.from_url(self.proxy)
                session_kwargs["connector"] = connector
            else:
                # For HTTP/HTTPS proxies, we can pass it directly to the request
                request_kwargs["proxy"] = self.proxy
                
        return session_kwargs, request_kwargs

    async def check_connection(self, url: str) -> Dict[str, Any]:
        """checks if the target URL is reachable."""
        await self._jitter()
        start_time = time.time()
        session_kwargs, request_kwargs = self._get_session_args()
        
        try:
            async with aiohttp.ClientSession(**session_kwargs) as session:
                async with session.get(url, **request_kwargs) as response:
                    elapsed = time.time() - start_time
                    return {
                        "status": response.status,
                        "server": response.headers.get("Server", "Unknown"),
                        "elapsed": f"{elapsed:.2f}s",
                        "float_elapsed": elapsed,
                        "alive": True,
                        "error": None
                    }
        except Exception as e:
            return {"alive": False, "error": str(e)}

    async def get_text(self, url: str, params: Optional[Dict] = None) -> Dict[str, Any]:
        """Retrieves raw text response using GET."""
        await self._jitter()
        start_time = time.time()
        session_kwargs, request_kwargs = self._get_session_args()
        if params:
            request_kwargs["params"] = params

        try:
            async with aiohttp.ClientSession(**session_kwargs) as session:
                async with session.get(url, **request_kwargs) as response:
                    text = await response.text()
                    elapsed = time.time() - start_time
                    return {
                        "status": response.status,
                        "text": text,
                        "size": len(text),
                        "elapsed": elapsed,
                        "url": str(response.url),
                        "success": True
                    }
        except Exception as e:
            return {"success": False, "error": str(e)}

    async def post_data(self, url: str, data: Dict) -> Dict[str, Any]:
        """Sends a POST request with data."""
        await self._jitter()
        start_time = time.time()
        session_kwargs, request_kwargs = self._get_session_args()
        request_kwargs["data"] = data

        try:
            async with aiohttp.ClientSession(**session_kwargs) as session:
                async with session.post(url, **request_kwargs) as response:
                    text = await response.text()
                    elapsed = time.time() - start_time
                    return {
                        "status": response.status,
                        "text": text,
                        "size": len(text),
                        "elapsed": elapsed,
                        "url": str(response.url),
                        "success": True
                    }
        except Exception as e:
            return {"success": False, "error": str(e)}
