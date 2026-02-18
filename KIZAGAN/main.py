print("DEBUG: STARTING KIZAGAN...", flush=True)
import sys
import os
import typer
import asyncio
from typing import Optional
from rich.console import Console
from rich.table import Table

# Add current directory to path to ensure imports work
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from core.utils import print_banner, print_disclaimer
from core.requester import Requester

app = typer.Typer()
console = Console()

async def run_connectivity_check(url: str):
    """Runs the connectivity check async."""
    requester = Requester()
    with console.status(f"[bold green]Checking connection to {url}...[/bold green]", spinner="dots"):
        result = await requester.check_connection(url)
    
    if result.get("alive"):
        table = Table(title=f"Target Analysis: {url}", border_style="green", header_style="bold green")
        table.add_column("Metric", style="cyan")
        table.add_column("Value", style="bold white")
        
        table.add_row("Status Code", str(result.get("status")))
        table.add_row("Server", str(result.get("server")))
        table.add_row("Response Time", str(result.get("elapsed")))
        
        console.print(table)
        console.print(f"\n[bold green]✔ Target is live! Ready to scan.[/bold green]")
    else:
        console.print(f"[bold red]✖ Connection Failed:[/bold red] {result.get('error')}")

@app.command()
def main(
    target: Optional[str] = typer.Argument(None, help="Target URL to scan (e.g., http://example.com)"),
):
    """
    KIZAGAN - API Security Testing Tool Entry Point
    """
    # Always print banner first
    print_banner()
    print_disclaimer()
    
    if target:
        # Validate URL
        if not target.startswith(("http://", "https://")):
            console.print("[bold red]Error: Target URL must start with http:// or https://[/bold red]")
            raise typer.Exit(code=1)
            
        # Run async connectivity check
        asyncio.run(run_connectivity_check(target))
    else:
        # If no target, print wait message
        typer.secho(">>> Waiting for commands...", fg=typer.colors.BRIGHT_GREEN)
        console.print("[dim]Tip: Run 'python main.py <URL>' to start a scan.[/dim]")

if __name__ == "__main__":
    try:
        app()
    except Exception as e:
        print(f"CRITICAL ERROR: {e}")