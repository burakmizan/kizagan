import asyncio
import socket
from typing import List, Dict
from rich.console import Console

console = Console()

class PortScanner:
    """
    Async Port Scanner (Nmap-Lite) with Banner Grabbing & CVE Mapping.
    """
    def __init__(self):
        self.ports = {
            21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP', 
            53: 'DNS', 80: 'HTTP', 110: 'POP3', 135: 'RPC', 
            139: 'NetBIOS', 143: 'IMAP', 443: 'HTTPS', 445: 'SMB', 
            1433: 'MSSQL', 3306: 'MySQL', 3389: 'RDP', 5432: 'PostgreSQL', 
            5900: 'VNC', 6379: 'Redis', 8080: 'HTTP-Proxy', 27017: 'MongoDB'
        }
        
        # Simple CVE Database (Proof of Concept)
        self.cve_db = {
            'OpenSSH 8.2p1': ['CVE-2020-15778 (SCP Command Injection)'],
            'vsftpd 2.3.4': ['CVE-2011-2523 (Backdoor Command Execution)'],
            'Apache 2.4.49': ['CVE-2021-41773 (Path Traversal)'],
            'nginx 1.18.0': ['CVE-2021-23017 (DNS Resolver Poisoning)']
        }

    async def scan_port(self, host: str, port: int) -> Dict:
        """Checks if a single port is open and grabs banner."""
        try:
            conn = asyncio.open_connection(host, port)
            reader, writer = await asyncio.wait_for(conn, timeout=2.0)
            
            # Banner Grabbing
            banner = ""
            try:
                # Send a byte to trigger response for some protocols?
                # For now just read. Some services send banner immediately (SSH, FTP, SMTP).
                # HTTP/databases might wait.
                if port in [80, 443, 8080]:
                    writer.write(b"HEAD / HTTP/1.0\r\n\r\n")
                    await writer.drain()
                
                data = await asyncio.wait_for(reader.read(1024), timeout=1.0)
                banner = data.decode('utf-8', errors='ignore').strip()
            except:
                banner = "No Banner"

            writer.close()
            await writer.wait_closed()
            
            # CVE Lookup
            cves = []
            for sw, cve_list in self.cve_db.items():
                if sw.lower() in banner.lower():
                    cves.extend(cve_list)

            return {
                'port': port, 
                'service': self.ports.get(port, 'Unknown'), 
                'state': 'OPEN',
                'banner': banner,
                'cves': cves
            }
        except:
            return None

    async def scan_ports(self, host: str) -> List[Dict]:
        """Scans common ports asynchronously."""
        console.print(f"[cyan]🛡️ [Phase 1.2] Infrastructure: Scanning & Banner Grabbing Top {len(self.ports)} Ports...[/cyan]")
        
        tasks = [self.scan_port(host, port) for port in self.ports]
        results = await asyncio.gather(*tasks)
        
        open_ports = [r for r in results if r]
        
        if open_ports:
            console.print(f"   [green]Open Ports Found:[/green]")
            for p in open_ports:
                banner_info = f" | Banner: {p['banner'][:30]}..." if p['banner'] and p['banner'] != "No Banner" else ""
                cve_info = f" | [bold red]⚠️ {', '.join(p['cves'])}[/bold red]" if p.get('cves') else ""
                console.print(f"    - {p['port']}/tcp ({p['service']}) [OPEN]{banner_info}{cve_info}")
        else:
             console.print("   [dim]No common open ports detected.[/dim]")
             
        return open_ports
