import aiohttp
import asyncio
from typing import Optional, Dict, Any
import time

class Requester:
    """
    Async request wrapper for handling HTTP connections.
    """
    def __init__(self):
        self.headers = {
            "User-Agent": "KIZAGAN-Security-Scanner/1.0"
        }

    async def check_connection(self, url: str) -> Dict[str, Any]:
        """
        Checks if the target URL is reachable.
        Returns a dictionary with status, headers, and time elapsed.
        """
        start_time = time.time()
        try:
            async with aiohttp.ClientSession(headers=self.headers) as session:
                async with session.get(url, timeout=10) as response:
                    elapsed = time.time() - start_time
                    return {
                        "status": response.status,
                        "server": response.headers.get("Server", "Unknown"),
                        "elapsed": f"{elapsed:.2f}s",
                        "alive": True,
                        "error": None
                    }
        except asyncio.TimeoutError:
            return {
                "alive": False,
                "error": "Connection Timed Out"
            }
        except aiohttp.ClientError as e:
            return {
                "alive": False,
                "error": f"Connection Error: {str(e)}"
            }
        except Exception as e:
            return {
                "alive": False,
                "error": f"Unexpected Error: {str(e)}"
            }
