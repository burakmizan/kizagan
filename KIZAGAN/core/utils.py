from rich.console import Console
from rich.panel import Panel
from rich.text import Text
from rich.align import Align

console = Console()

def print_banner():
    # CUSTOM ASCII ART - GREEN STYLE
    ascii_art = r"""
 ██ ▄█▀ ██▓ ▒███████▒ ▄▄▄        ▄████  ▄▄▄       ███▄    █ 
 ██▄█▒ ▓██▒ ▒ ▒ ▒ ▄▀░▒████▄     ██▒ ▀█▒▒████▄     ██ ▀█   █ 
▓███▄░ ▒██▒ ░ ▒ ▄▀▒░ ▒██  ▀█▄  ▒██░▄▄▄░▒██  ▀█▄  ▓██  ▀█ ██▒
▓██ █▄ ░██░   ▄▀▒   ░░██▄▄▄▄██ ░▓█  ██▓░██▄▄▄▄██ ▓██▒  ▐▌██▒
▒██▒ █▄░██░ ▒███████▒ ▓█   ▓██▒░▒▓███▀▒ ▓█   ▓██▒▒██░   ▓██░
▒ ▒▒ ▓▒░▓   ░▒▒ ▓░▒░▒ ▒▒   ▓▒█░ ░▒   ▒  ▒▒   ▓▒█░░ ▒░   ▒ ▒ 
░ ░▒ ▒░ ▒ ░ ░░▒ ▒ ░ ▒  ▒   ▒▒ ░  ░   ░   ▒   ▒▒ ░░ ░░   ░ ▒░
░ ░░ ░  ▒ ░ ░ ░ ░ ░ ░  ░   ▒   ░ ░   ░   ░   ▒      ░   ░ ░ 
░  ░    ░     ░ ░          ░  ░      ░       ░  ░         ░ 
            ░                                               
    """
    
    # Title in GREEN as requested
    title = Text(ascii_art, style="bold green")
    
    # Subtitle with updated text
    subtitle = Text("TURKISH GOD OF WAR - ADVANCED SYSTEM SECURITY ARSENAL", style="bold white on green")
    
    # Print elements
    console.print(Align.center(title))
    console.print(Align.center(subtitle))
    console.print("\n")

def print_disclaimer():
    warning_text = (
        "[bold yellow]⚠️  LEGAL DISCLAIMER ⚠️[/bold yellow]\n"
        "This tool is developed for [bold green]EDUCATIONAL PURPOSES[/bold green] only.\n"
        "The developer assumes [bold red]NO LIABILITY[/bold red] for system security testing misuse."
    )
    console.print(Panel(warning_text, border_style="green", expand=False))
    console.print("\n")
