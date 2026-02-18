import aiohttp
import asyncio
from typing import Set
from rich.console import Console

console = Console()

async def get_subdomains(domain: str) -> Set[str]:
    """
    Passive Subdomain Enumeration using crt.sh
    """
    console.print(f"\n[cyan]🌍 [Phase 1] Passive OSINT: Scanning subdomains for {domain}...[/cyan]")
    
    url = f"https://crt.sh/?q=%.{domain}&output=json"
    subdomains = set()
    
    try:
        async with aiohttp.ClientSession() as session:
            async with session.get(url, timeout=20) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    for entry in data:
                        name_value = entry.get('name_value', '')
                        # Handle multi-line names
                        for sub in name_value.splitlines():
                            sub = sub.strip().lower()
                            # remove wildcards like *.example.com - cleanup
                            sub = sub.replace("*.","")
                            if domain in sub:
                                subdomains.add(sub)
                else:
                    console.print(f"[red]   Failed to contact crt.sh (Status: {resp.status})[/red]")

    except Exception as e:
        console.print(f"[red]   OSINT Error:[/red] {e}")

    if subdomains:
        console.print(f"   [green]Found {len(subdomains)} subdomains:[/green]")
        # Print top 10 to avoid spamming
        for sub in list(subdomains)[:10]:
            console.print(f"    - {sub}")
        if len(subdomains) > 10:
             console.print(f"    - ... and {len(subdomains)-10} more.")
    else:
        console.print("   [dim]No subdomains found via passive sources.[/dim]")
    
    return subdomains
