import asyncio
import socket
from typing import List, Dict
from rich.console import Console

console = Console()

class PortScanner:
    """
    Async Port Scanner (Nmap-Lite).
    """
    def __init__(self):
        self.ports = {
            21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP', 
            53: 'DNS', 80: 'HTTP', 110: 'POP3', 135: 'RPC', 
            139: 'NetBIOS', 143: 'IMAP', 443: 'HTTPS', 445: 'SMB', 
            1433: 'MSSQL', 3306: 'MySQL', 3389: 'RDP', 5432: 'PostgreSQL', 
            5900: 'VNC', 6379: 'Redis', 8080: 'HTTP-Proxy', 27017: 'MongoDB'
        }

    async def scan_port(self, host: str, port: int) -> Dict:
        """Checks if a single port is open."""
        try:
            conn = asyncio.open_connection(host, port)
            reader, writer = await asyncio.wait_for(conn, timeout=1.5)
            writer.close()
            await writer.wait_closed()
            return {'port': port, 'service': self.ports.get(port, 'Unknown'), 'state': 'OPEN'}
        except:
            return None

    async def scan_ports(self, host: str) -> List[Dict]:
        """Scans common ports asynchronously."""
        console.print(f"[cyan]🛡️ [Phase 1.2] Infrastructure Analysis: Scanning Top {len(self.ports)} Ports...[/cyan]")
        
        tasks = [self.scan_port(host, port) for port in self.ports]
        results = await asyncio.gather(*tasks)
        
        open_ports = [r for r in results if r]
        
        if open_ports:
            console.print(f"   [green]Open Ports Found:[/green]")
            for p in open_ports:
                console.print(f"    - {p['port']}/tcp ({p['service']}) [OPEN]")
        else:
             console.print("   [dim]No common open ports detected (or blocked by firewall).[/dim]")
             
        return open_ports
