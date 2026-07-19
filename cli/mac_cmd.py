from typing import Optional
import typer
from rich.table import Table
from utils import console
from mac_spoof import list_interfaces, get_current_mac, spoof_mac, restore_mac
from ui.views import DIM, NEON_GREEN, NEON_CYAN, NEON_MAGENTA, NEON_YELLOW


def mac_degistir(
    interface: Optional[str] = typer.Argument(None, help="Ag arayuzu adi (ornek: wlan0, Ethernet0)"),
    new_mac: Optional[str] = typer.Option(None, "--mac", help="Yeni MAC adresi (verilmezse rastgele)"),
    restore: bool = typer.Option(False, "--restore", help="MAC adresini orijinal haline dondur"),
    list_only: bool = typer.Option(False, "--list", "-l", help="Arayuzleri listele"),
):
    if list_only:
        ifaces = list_interfaces()
        if not ifaces:
            console.print("[bright_red]Arayuz bulunamadi.[/]")
            return
        console.print(f"\n[bold bright_magenta]Ag Arayuzleri ({len(ifaces)})[/]\n")
        table = Table(border_style=DIM, header_style="bold bright_magenta")
        table.add_column("Arayuz", style=NEON_GREEN, width=20)
        table.add_column("Durum", style=NEON_CYAN, width=14)
        table.add_column("MAC", style=NEON_YELLOW, width=18)
        for iface in ifaces:
            mac = get_current_mac(iface["name"]) or "---"
            table.add_row(iface["name"], iface.get("status", "---"), mac)
        console.print(table)
        console.print()
        return
    if not interface:
        console.print("[bright_red]Arayuz adi belirtilmelidir. Listeleme icin: --list[/]")
        raise typer.Exit(code=1)
    if restore:
        ok, msg = restore_mac(interface)
    else:
        ok, msg = spoof_mac(interface, new_mac)
    if ok:
        console.print(f"[bold bright_green][+] {msg}[/]")
    else:
        console.print(f"[bright_red][!] {msg}[/]")
