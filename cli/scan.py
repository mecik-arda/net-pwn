import time
from pathlib import Path
from typing import Optional
import typer
from rich.table import Table

from utils import load_wordlist, format_duration, save_results, console
from protocols import list_protocols, PROTOCOL_MAP
from scanner import scan_ports_sync, PORT_SERVICE_MAP, expand_cidr, discover_hosts_sync
from storage import ResultStore
from config import get_default
from ui.views import DIM, NEON_GREEN, NEON_CYAN, NEON_MAGENTA, NEON_YELLOW, NEON_RED


def port_tara(
    target: str = typer.Argument(..., help="Hedef IP, CIDR blogu (192.168.1.0/24) veya sunucu adi"),
    ports: Optional[str] = typer.Option(None, "--ports", help="Port listesi (ornek: 22,80,443 veya 1-1000)"),
    timeout: float = typer.Option(get_default("port_scan_timeout", 2.0), "--timeout", help="Port basina timeout (saniye)"),
    concurrency: int = typer.Option(get_default("port_scan_threads", 200), "-t", "--threads", help="Eszamanli tarama sayisi"),
    top: int = typer.Option(0, "--top", help="En yaygin N portu tara (0 = hepsi)"),
    db_path: Optional[Path] = typer.Option(None, "--db", help="Tarama sonuclarini SQLite'a kaydet"),
    no_ping: bool = typer.Option(False, "--no-ping", help="Host discovery atla, dogrudan port tara"),
    debug: bool = typer.Option(False, "--debug", help="Detayli hata loglamasi (netw_pwn_debug.log)"),
):
    if debug:
        from utils import setup_debug_log, debug_log
        setup_debug_log()
        debug_log(f"port-tara baslatildi: target={target} ports={ports}")

    raw_target = target
    if ":" in raw_target and "/" not in raw_target:
        raw_target = raw_target.rsplit(":", 1)[0]

    hosts = expand_cidr(raw_target)
    is_subnet = len(hosts) > 1

    if is_subnet:
        console.print(f"\n[bold bright_magenta]Subnet Taramasi[/] [bright_cyan]{raw_target}[/] [dim]({len(hosts)} IP)[/]")
        if not no_ping:
            console.print(f"[dim]Host discovery yapiliyor...[/]")
            t0 = time.monotonic()
            hosts = discover_hosts_sync(hosts, min(timeout, 1.0), concurrency)
            console.print(f"[bright_green]{len(hosts)} aktif host bulundu[/] [dim]({format_duration(time.monotonic() - t0)})[/]\n")
        else:
            console.print()
    else:
        console.print(f"\n[bold bright_magenta]Port Taramasi Baslatiliyor[/]")
        console.print(f"  [cyan]Hedef:[/] [bright_green]{hosts[0]}[/]")

    port_list = []
    if ports:
        for part in ports.split(","):
            part = part.strip()
            if "-" in part:
                try:
                    lo, hi = part.split("-", 1)
                    port_list.extend(range(max(1, int(lo)), int(hi) + 1))
                except ValueError:
                    continue
            else:
                try:
                    port_list.append(int(part))
                except ValueError:
                    continue
    elif top > 0:
        port_list = list(sorted(PORT_SERVICE_MAP.keys()))[:top]
    else:
        port_list = list(sorted(PORT_SERVICE_MAP.keys()))

    if len(hosts) == 1:
        console.print(f"  [cyan]Port sayisi:[/] [bright_green]{len(port_list)}[/]  [cyan]Thread:[/] [bright_green]{concurrency}[/]\n")
    else:
        console.print(f"  [cyan]Port:[/] [bright_green]{len(port_list)}[/]  [cyan]Thread:[/] [bright_green]{concurrency}[/]  [cyan]Host:[/] [bright_green]{len(hosts)}[/]\n")

    store = ResultStore(str(db_path)) if db_path else None
    all_results = {}
    total_open = 0

    for hi, host in enumerate(hosts, 1):
        if len(hosts) > 1:
            console.print(f"[dim][{hi}/{len(hosts)}] Taranıyor: {host}...[/]")
        t0 = time.monotonic()
        open_ports = scan_ports_sync(host, port_list, timeout, concurrency)
        elapsed = time.monotonic() - t0
        all_results[host] = open_ports
        total_open += len(open_ports)
        if store and open_ports:
            store.save_scan(host, open_ports)
        if open_ports:
            console.print(f"  [bright_green]{host}: {len(open_ports)} acik port[/] [dim]({format_duration(elapsed)})[/]")
        elif len(hosts) <= 5:
            console.print(f"  [dim]{host}: port kapali ({format_duration(elapsed)})[/]")

    if store:
        store.close()

    if total_open == 0:
        console.print(f"\n[bright_red]Acik port bulunamadi.[/]")
        return

    brute_protos = {v: k for k, v in PORT_SERVICE_MAP.items()}
    supported = set(PROTOCOL_MAP.keys())

    for host, open_ports in all_results.items():
        if not open_ports:
            continue
        console.print(f"\n[bold bright_magenta]{host}[/] [bright_green]({len(open_ports)} port)[/]")
        table = Table(border_style=DIM, header_style="bold bright_magenta")
        table.add_column("#", style=DIM, width=4)
        table.add_column("Port", style=NEON_GREEN, width=8)
        table.add_column("Servis", style=NEON_CYAN, width=16)
        table.add_column("Komut", style=NEON_YELLOW, width=24)
        for i, (port, service) in enumerate(open_ports, 1):
            detected = service or "bilinmiyor"
            brute_cmd = ""
            if service in supported:
                brute_cmd = f"saldir -p {service}"
            elif port in brute_protos and brute_protos[port] in supported:
                brute_cmd = f"saldir -p {brute_protos[port]}"
            table.add_row(str(i), str(port), detected, brute_cmd or "---")
        console.print(table)
    console.print()


def gecmis(
    host: Optional[str] = typer.Option(None, "--host", "-h", help="Hedef IP'ye gore filtrele"),
    db_path: Optional[Path] = typer.Option(None, "--db", help="SQLite veritabani yolu (varsayilan: netw_pwn_results.db)"),
):
    store = ResultStore(str(db_path) if db_path else "netw_pwn_results.db")
    console.print(f"\n[bold bright_magenta]Tarama Gecmisi[/] [dim]({store.db_path})[/]\n")
    if host:
        scans = store.get_scans(host)
        if not scans:
            console.print(f"[yellow]'{host}' icin kayit bulunamadi.[/]")
            store.close()
            return
        console.print(f"[bold bright_cyan]{host}[/] [dim]({len(scans)} port)[/]")
        table = Table(border_style=DIM, header_style="bold bright_magenta")
        table.add_column("Port", style=NEON_GREEN, width=8)
        table.add_column("Servis", style=NEON_CYAN, width=18)
        table.add_column("Tarih", style=DIM, width=22)
        for s in scans:
            table.add_row(str(s["port"]), s["service"] or "---", s["scanned_at"])
        console.print(table)
    else:
        hosts = store.get_scanned_hosts()
        if not hosts:
            console.print("[yellow]Henuz kayitli tarama yok.[/]")
            store.close()
            return
        results = store.get_results()
        table = Table(border_style=DIM, header_style="bold bright_magenta")
        table.add_column("#", style=DIM, width=4)
        table.add_column("Host", style=NEON_GREEN, width=18)
        table.add_column("Acik Port", style=NEON_CYAN, width=10)
        table.add_column("Son Tarama", style=DIM, width=22)
        for i, h in enumerate(hosts, 1):
            hs = store.get_scans(h["host"])
            ports_str = ", ".join(f"{s['port']}" for s in hs[:8])
            if len(hs) > 8:
                ports_str += f" +{len(hs) - 8}"
            table.add_row(str(i), h["host"], ports_str, h["last_scanned"])
        console.print(table)
        if results:
            console.print(f"\n[bold bright_magenta]Bulunan Kimlikler ({len(results)})[/]")
            ct = Table(border_style=DIM, header_style="bold bright_magenta")
            ct.add_column("Host", style=NEON_GREEN, width=18)
            ct.add_column("Protokol", style=NEON_CYAN, width=10)
            ct.add_column("Kullanici", style=NEON_GREEN, width=16)
            ct.add_column("Parola", style=NEON_GREEN, width=20)
            for r in results:
                ct.add_row(r["host"], r["protocol"], r["username"], r["password"])
            console.print(ct)
    store.close()
    console.print()
