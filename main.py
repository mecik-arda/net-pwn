import sys
import signal
import asyncio
import time
from pathlib import Path
from typing import List, Optional

if sys.platform == "win32":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

import typer
from rich.console import Console
from rich.theme import Theme
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from rich.layout import Layout
from rich.live import Live
from rich.progress import Progress, BarColumn, TextColumn, SpinnerColumn
from rich.style import Style
from rich.align import Align
from rich.columns import Columns

from utils import (
    load_wordlist, load_combo_file, generate_combos,
    format_duration, format_rate, parse_target,
    save_results, console, render_banner,
    protocol_default_port, setup_debug_log, debug_log,
)
from protocols import get_protocol_handlers, list_protocols, PROTOCOL_MAP, check_dependencies
from engine import BruteEngine, Result, AttackStats
from wifi import scan_wifi, wifi_brute_force, WifiNetwork
from storage import ResultStore
from scanner import scan_ports_sync, PORT_SERVICE_MAP, expand_cidr, discover_hosts_sync
from mac_spoof import list_interfaces, get_current_mac, spoof_mac, restore_mac
import wifi_deauth
from report import generate_report
from config import load_config, save_config, get_default


app = typer.Typer(
    name="netw-pwn",
    help="[bright_cyan]Cyberpunk Ag Saldiri Araci[/]",
    rich_markup_mode="rich",
    add_completion=False,
)


CYBER = Style(color="bright_green")
CYAN = Style(color="bright_cyan")
MAGENTA = Style(color="bright_magenta")
YELLOW = Style(color="bright_yellow")
RED = Style(color="bright_red")
DIM = Style(color="white", dim=True)

NEON_GREEN = "bright_green"
NEON_CYAN = "bright_cyan"
NEON_MAGENTA = "bright_magenta"
NEON_YELLOW = "bright_yellow"
NEON_RED = "bright_red"


def build_info_panel(host: str, port: int, protocol_names: list, concurrency: int, timeout: float, total_creds: int) -> Panel:
    info_table = Table.grid(padding=(0, 3))
    info_table.add_column(style=NEON_CYAN, justify="left")
    info_table.add_column(style=NEON_GREEN, justify="left")
    info_table.add_column(style=NEON_CYAN, justify="left")
    info_table.add_column(style=NEON_GREEN, justify="left")

    protocols_str = ", ".join(protocol_names[:4])
    if len(protocol_names) > 4:
        protocols_str += f" +{len(protocol_names) - 4}"

    info_table.add_row(
        f"[bright_magenta]HEDEF[/] [bright_green]{host}:{port}[/]",
        f"[bright_magenta]PROTOKOL[/] [bright_green]{protocols_str}[/]",
        "", "",
    )
    info_table.add_row(
        f"[bright_magenta]THREAD[/] [bright_green]{concurrency}[/]",
        f"[bright_magenta]TIMEOUT[/] [bright_green]{timeout}s[/]",
        "", "",
    )
    info_table.add_row(
        f"[bright_magenta]KIMLIK[/] [bright_green]{total_creds}[/]",
        "", "", "",
    )

    return Panel(
        info_table,
        border_style=NEON_CYAN,
        padding=(1, 2),
        title="[bold bright_magenta]# HEDEF BILGISI #[/]",
        title_align="center",
    )


def build_stats_panel(stats: AttackStats) -> Panel:
    pct = min(stats.progress_pct, 100.0)
    bar_width = 40
    filled = int(bar_width * pct / 100)
    empty = bar_width - filled
    filled_bar = f"[bright_green]{'=' * filled}[/]" if filled > 0 else ""
    empty_bar = f"[bright_black]{'-' * empty}[/]" if empty > 0 else ""
    bar = filled_bar + empty_bar

    stats_table = Table.grid(padding=(0, 2))
    stats_table.add_column(justify="left")
    stats_table.add_column(justify="left")
    stats_table.add_column(justify="left")

    stats_table.add_row(
        f"[neon.cyan]Ilerleme:[/] {bar} [neon.green]{pct:.1f}%[/]",
        "",
        "",
    )
    stats_table.add_row(
        f"[neon.cyan][+] Bulunan:[/] [bold bright_green]{stats.successes}[/]  "
        f"[neon.cyan][-] Basarisiz:[/] [bright_red]{stats.failures}[/]  "
        f"[neon.cyan][!] Hata:[/] [bright_yellow]{stats.errors}[/]",
        f"[neon.cyan]Deneme:[/] [neon.green]{stats.attempts}/{stats.total}[/]",
        f"[neon.cyan]Kalan:[/] [neon.yellow]{stats.remaining}[/]",
    )
    stats_table.add_row(
        f"[neon.cyan]Sure:[/] [neon.green]{format_duration(stats.elapsed)}[/]  "
        f"[neon.cyan]Hiz:[/] [neon.green]{format_rate(stats.attempts, stats.elapsed)}[/]  "
        f"[neon.cyan]Tahmini:[/] [neon.yellow]{format_duration(stats.eta) if stats.eta != float('inf') else '---'}[/]",
        "",
        "",
    )

    return Panel(
        stats_table,
        border_style=NEON_CYAN,
        padding=(1, 2),
        title="[bold bright_magenta]# SALDIRI ISTATISTIKLERI #[/]",
        title_align="center",
    )


def build_results_table(results: List[Result]) -> Panel:
    table = Table(
        border_style=DIM,
        header_style="bold bright_magenta",
        show_header=True,
        box=None,
        padding=(0, 1),
    )
    table.add_column("#", style="dim white", width=4)
    table.add_column("Protokol", style=NEON_CYAN, width=10)
    table.add_column("Kullanici", style=NEON_GREEN, width=16)
    table.add_column("Parola", style=NEON_GREEN, width=24)
    table.add_column("Sure", style=DIM, width=8)

    found = [r for r in results if r.success]
    for i, r in enumerate(found[-20:], 1):
        table.add_row(
            str(i),
            r.protocol.upper(),
            r.username,
            r.password,
            f"{r.elapsed:.1f}s",
        )

    if not found:
        table.add_row("---", "henuz bulunamadi", "", "", "")

    return Panel(
        table,
        border_style=NEON_CYAN,
        padding=(1, 2),
        title=f"[bold bright_magenta]# BULUNANLAR [{len(found)}] #[/]",
        title_align="center",
    )


def build_status_line(latest: Optional[Result]) -> Text:
    if latest is None:
        return Text("Saldiri baslatiliyor...", style=NEON_CYAN)
    status = "[+]" if latest.success else "[-]"
    color = NEON_GREEN if latest.success else NEON_RED
    msg = (
        f" {status} [{latest.protocol.upper()}] "
        f"{latest.username} / {latest.password} "
        f"({latest.elapsed:.2f}s)"
    )
    if latest.error and not latest.success:
        msg += f" | {latest.error[:60]}"
    return Text(msg.strip(), style=color)


def build_layout(
    host: str, port: int, protocol_names: list,
    concurrency: int, timeout: float, total_creds: int,
    stats: AttackStats, results: List[Result], latest: Optional[Result],
) -> Layout:
    layout = Layout()
    layout.split(
        Layout(name="info", size=5),
        Layout(name="stats", size=5),
        Layout(name="finds"),
        Layout(name="status", size=1),
    )
    layout["info"].update(build_info_panel(host, port, protocol_names, concurrency, timeout, total_creds))
    layout["stats"].update(build_stats_panel(stats))
    layout["finds"].update(build_results_table(results))
    layout["status"].update(
        Panel(
            build_status_line(latest),
            border_style=NEON_CYAN,
            padding=(0, 2),
        )
    )
    return layout


@app.command()
def saldir(
    target: Optional[str] = typer.Argument(None, help="Hedef IP veya sunucu adi (ornek: 192.168.1.1:22)"),
    protocol: str = typer.Option("all", "-p", "--protocol", help="Protokol adi veya 'all'"),
    port: Optional[int] = typer.Option(None, "--port", help="Ozel port (varsayilan: protokolun kendi portu)"),
    username: Optional[str] = typer.Option(None, "-u", "--username", help="Tekil kullanici adi"),
    password: Optional[str] = typer.Option(None, "-w", "--password", help="Tekil parola (test icin)"),
    userlist: Optional[Path] = typer.Option(None, "-U", "--userlist", help="Kullanici adi wordlist dosyasi"),
    passlist: Optional[Path] = typer.Option(None, "-P", "--passlist", help="Parola wordlist dosyasi"),
    combo_file: Optional[Path] = typer.Option(None, "-C", "--combo", help="kullanici:parola combo dosyasi"),
    threads: int = typer.Option(get_default("threads", 50), "-t", "--threads", help="Maksimum eszamanli baglanti sayisi"),
    timeout: float = typer.Option(get_default("timeout", 10.0), "--timeout", help="Baglanti timeout suresi (saniye)"),
    retries: int = typer.Option(get_default("retries", 2), "-r", "--retries", help="Kimlik basina maksimum tekrar"),
    rate_limit: float = typer.Option(get_default("rate_limit", 0.0), "--rate-limit", help="Denemeler arasi bekleme suresi (saniye)"),
    target_file: Optional[Path] = typer.Option(None, "-T", "--target-file", help="Coklu hedef dosyasi (host:port satir bazli)"),
    output: Optional[Path] = typer.Option(None, "-o", "--output", help="Bulunan kimlikler icin cikti dosyasi"),
    output_format: str = typer.Option("json", "-f", "--format", help="Cikti formati: txt, json, csv"),
    no_banner: bool = typer.Option(False, "--no-banner", help="Banner'i gosterme"),
    list_protos: bool = typer.Option(False, "--list", help="Kullanilabilir protokolleri listele"),
    resume: bool = typer.Option(False, "--resume", help="Kaldigi yerden devam et"),
    db_path: Optional[Path] = typer.Option(None, "--db", help="SQLite veritabani yolu (varsayilan: netw_pwn_results.db)"),
    debug: bool = typer.Option(False, "--debug", help="Detayli hata loglamasi (netw_pwn_debug.log)"),
    config_file: Optional[Path] = typer.Option(None, "--config", help="Yapilandirma dosyasi yolu"),
):
    cfg = load_config(str(config_file) if config_file else None)
    defs = cfg.get("defaults", {})
    if not db_path:
        db_path = Path(defs.get("db_path", "netw_pwn_results.db"))

    if list_protos:
        console.print("\n[bold bright_magenta]Kullanilabilir Protokoller:[/]")
        for p in list_protocols():
            default_port = protocol_default_port(p)
            console.print(f"  [bright_cyan]{p:14}[/] [dim]varsayilan port: {default_port}[/]")
        console.print()
        raise typer.Exit()

    if debug:
        setup_debug_log()
        debug_log(f"saldir baslatildi: target={target} protocol={protocol} threads={threads}")

    if not target:
        console.print("[bright_red]Hata: saldiri modu icin HEDEF belirtilmelidir[/]")
        raise typer.Exit(code=1)

    host, resolved_port = parse_target(target, protocol_default_port(protocol))
    if port is not None:
        resolved_port = port

    selected_protocols = protocol.replace(",", " ").split()
    protocol_handlers = get_protocol_handlers(selected_protocols)
    if not protocol_handlers:
        console.print(f"\n[bright_red]Gecerli protokol secilmedi! Mevcut: {', '.join(list_protocols())}[/]")
        raise typer.Exit(code=1)

    protocol_names = list(protocol_handlers.keys())

    missing_deps = check_dependencies(protocol_names)
    if missing_deps:
        console.print("\n[bold bright_red]Eksik Bagimliliklar:[/]")
        for msg in missing_deps:
            console.print(f"  [bright_red][!][/] [yellow]{msg}[/]")
        console.print(f"\n[dim]Eksik paketleri kurun: pip install <paket_adi>[/]")
        raise typer.Exit(code=1)

    credentials = []
    if username and password:
        credentials = [(username, password)]
    elif combo_file:
        credentials = load_combo_file(str(combo_file))
    elif username and passlist:
        pwds = load_wordlist(str(passlist))
        credentials = [(username, p) for p in pwds]
    elif userlist and password:
        users = load_wordlist(str(userlist))
        credentials = [(u, password) for u in users]
    elif userlist and passlist:
        users = load_wordlist(str(userlist))
        pwds = load_wordlist(str(passlist))
        credentials = generate_combos(users, pwds)
    else:
        console.print("[bright_red]Kimlik belirtin: -u/-w, -U/-P, -C, veya -u/-P veya -U/-w[/]")
        raise typer.Exit(code=1)

    if not credentials:
        console.print("[bright_red]Kimlik yuklenemedi![/]")
        raise typer.Exit(code=1)

    targets = []
    if target_file:
        for line in load_wordlist(str(target_file)):
            parts = line.strip().split(":")
            if len(parts) >= 2:
                try:
                    t_host = parts[0]
                    t_port = int(parts[1])
                    targets.append((t_host, t_port))
                except ValueError:
                    continue
        if not targets:
            console.print("[bright_red]Hedef dosyasinda gecerli host:port bulunamadi![/]")
            raise typer.Exit(code=1)
    else:
        targets = [(host, resolved_port)]

    all_found = []
    for t_host, t_port in targets:
        current_db = str(db_path) if db_path else f"netw_pwn_{t_host.replace('.', '_')}_{t_port}.db"
        store = ResultStore(current_db)
        resume_index = 0
        if resume:
            for pn in protocol_names:
                idx = store.get_resume_index(t_host, pn)
                if idx is not None and idx > resume_index:
                    resume_index = idx

        if len(targets) > 1:
            console.print(f"\n[bold bright_cyan]=== Hedef: {t_host}:{t_port} ===[/]")

        found = asyncio.run(
            _saldiriyi_baslat(
                t_host, t_port, credentials, protocol_handlers, protocol_names,
                threads, timeout, retries, rate_limit,
                output, output_format, no_banner,
                store, resume_index,
            )
        )
        all_found.extend(found)

    return all_found


async def _saldiriyi_baslat(
    host: str, port: int, credentials, protocol_handlers, protocol_names: list,
    concurrency: int, timeout: float, retries: int, rate_limit: float,
    output: Optional[Path], output_format: str, no_banner: bool,
    store: ResultStore, resume_index: int,
):
    if not no_banner:
        render_banner()
        console.print()

    engine = BruteEngine(
        host=host,
        port=port,
        credentials=credentials,
        protocol_handlers=protocol_handlers,
        concurrency=concurrency,
        timeout=timeout,
        max_retries=retries,
        rate_limit=rate_limit,
        store=store,
        resume_index=resume_index,
    )

    initial_layout = build_layout(
        host, port, protocol_names, concurrency, timeout, len(credentials),
        engine.stats, [], None,
    )

    def _sync_callback(result: Result, stats: AttackStats):
        pass

    engine.progress_callback = _sync_callback

    with Live(initial_layout, console=console, refresh_per_second=8, transient=False) as live:
        def _update_layout(result, stats):
            layout = build_layout(
                host, port, protocol_names, concurrency, timeout, len(credentials),
                stats, engine.results, result,
            )
            live.update(layout)

        engine.progress_callback = _update_layout

        def _signal_handler(sig, frame):
            engine.cancel()

        original_sigint = signal.signal(signal.SIGINT, _signal_handler)

        try:
            results = await engine.run()
        finally:
            signal.signal(signal.SIGINT, original_sigint)

        final_layout = build_layout(
            host, port, protocol_names, concurrency, timeout, len(credentials),
            engine.stats, results, None,
        )
        live.update(final_layout)

    found = [r for r in results if r.success]
    console.print()
    if found:
        console.print(Panel(
            f"[bold bright_green]Saldiri tamamlandi! {len(found)} gecerli kimlik bulundu.[/]",
            border_style=NEON_GREEN,
        ))
        found_table = Table(border_style=DIM, header_style="bold bright_magenta")
        found_table.add_column("#", style="dim white")
        found_table.add_column("Protokol", style=NEON_CYAN)
        found_table.add_column("Kullanici", style=NEON_GREEN)
        found_table.add_column("Parola", style=NEON_GREEN)
        found_table.add_column("Hedef:Port", style=DIM)
        for i, r in enumerate(found, 1):
            found_table.add_row(str(i), r.protocol.upper(), r.username, r.password, f"{r.host}:{r.port}")
        console.print(found_table)
    else:
        console.print(Panel(
            "[bold bright_red]Gecerli kimlik bulunamadi.[/]",
            border_style=NEON_RED,
        ))

    console.print()
    console.print(f"[dim white]Toplam: {engine.stats.total} deneme | "
                  f"[green]{engine.stats.successes} basarili[/] | "
                  f"[red]{engine.stats.failures} basarisiz[/] | "
                  f"[yellow]{engine.stats.errors} hata[/] | "
                  f"Sure: {format_duration(engine.stats.elapsed)}[/]")

    if found:
        for pn in protocol_names:
            store.clear_resume(host, pn)
        console.print(f"\n[dim]SQLite: {store.db_path} ({len(found)} kayit)[/]")

    if output and found:
        results_dicts = store.get_results(host)
        saved_path = save_results(results_dicts, str(output), output_format)
        console.print(f"[bold bright_green][+] Sonuclar kaydedildi: {saved_path}[/]")

    store.close()
    return found


@app.command()
def wifi_tara(
    refresh: int = typer.Option(3, "-r", "--refresh", help="Tarama yenileme araligi (saniye)"),
    count: int = typer.Option(0, "-c", "--count", help="Kac defa taransin (0 = sonsuz)"),
):
    console.print("\n[bold bright_magenta]WiFi Ag Taramasi Baslatiliyor...[/]")
    console.print(f"[dim]Yenileme: {refresh}s | Tekrar: {'sonsuz' if count == 0 else count}[/]\n")

    scan_count = 0
    try:
        while count == 0 or scan_count < count:
            scan_count += 1
            try:
                networks = scan_wifi()
            except RuntimeError as e:
                console.print(f"[bright_red]Hata: {e}[/]")
                break

            if not networks:
                console.print(f"[yellow]WiFi agi bulunamadi. [{scan_count}] Tekrar deneniyor...[/]")
                time.sleep(refresh)
                continue

            networks.sort(key=lambda n: n.signal, reverse=True)

            table = Table(
                border_style=DIM,
                header_style="bold bright_magenta",
                show_header=True,
            )
            table.add_column("#", style=DIM, width=4)
            table.add_column("SSID", style=NEON_GREEN, width=24)
            table.add_column("BSSID", style=NEON_CYAN, width=18)
            table.add_column("Sinyal", style=NEON_YELLOW, width=8)
            table.add_column("Kanal", style=DIM, width=6)
            table.add_column("Guvenlik", style=NEON_RED, width=16)

            for i, nw in enumerate(networks, 1):
                sig_bar = _signal_bar(nw.signal)
                table.add_row(
                    str(i),
                    nw.ssid[:23] if len(nw.ssid) > 23 else nw.ssid,
                    nw.bssid,
                    f"{sig_bar} {nw.signal}%",
                    str(nw.channel) if nw.channel else "-",
                    nw.security[:15] if len(nw.security) > 15 else nw.security,
                )

            console.clear()
            console.print(f"\n[bold bright_magenta]WiFi Aglari [/][bold bright_green]({len(networks)} ag, tarama #{scan_count})[/]")
            console.print(table)
            console.print(f"\n[dim]wifi-saldir komutu ile bu aglara brute force yapabilirsiniz[/]")

            if count == 0 or scan_count < count:
                time.sleep(refresh)

    except KeyboardInterrupt:
        console.print("\n[yellow]Tarama durduruldu.[/]")
        raise typer.Exit()


def _signal_bar(pct: int) -> str:
    if pct >= 80:
        return "[bright_green]....[/]"
    elif pct >= 60:
        return "[green]...[/]"
    elif pct >= 40:
        return "[yellow]..[/]"
    elif pct >= 20:
        return "[red].[/]"
    return "[dim].[/]"


@app.command()
def wifi_saldir(
    ssid: str = typer.Argument(..., help="Hedef WiFi SSID"),
    passlist: Optional[Path] = typer.Option(None, "-P", "--passlist", help="Parola wordlist dosyasi"),
    password: Optional[str] = typer.Option(None, "-w", "--password", help="Tekil parola (test icin)"),
    bssid: Optional[str] = typer.Option(None, "-b", "--bssid", help="Hedef BSSID (MAC adresi)"),
    timeout: float = typer.Option(12.0, "--timeout", help="Baglanti denemesi timeout (saniye)"),
    output: Optional[Path] = typer.Option(None, "-o", "--output", help="Bulunan parola icin cikti dosyasi"),
):
    if password:
        credentials = [(password,)]
    elif passlist:
        pwds = load_wordlist(str(passlist))
        credentials = [(p,) for p in pwds]
    else:
        console.print("[bright_red]Parola belirtin: -w veya -P[/]")
        raise typer.Exit(code=1)

    target_bssid = bssid or ""
    console.print(f"\n[bold bright_magenta]WiFi Brute Force Baslatiliyor[/]")
    console.print(f"  [cyan]SSID:[/] [bright_green]{ssid}[/]  [cyan]BSSID:[/] [bright_green]{target_bssid or '(taranacak)'}[/]")
    console.print(f"  [cyan]Deneme sayisi:[/] [bright_green]{len(credentials)}[/]  [cyan]Timeout:[/] [bright_green]{timeout}s[/]\n")

    found = None
    total = len(credentials)
    start_time = time.monotonic()

    try:
        for idx, (pwd,) in enumerate(credentials, 1):
            elapsed = time.monotonic() - start_time
            rate = idx / elapsed if elapsed > 0 else 0
            pct = (idx / total) * 100
            bar_w = 40
            filled = int(bar_w * idx / total)
            bar = f"[bright_green]{'=' * filled}[/][bright_black]{'-' * (bar_w - filled)}[/]"

            console.print(
                f"\r  {bar} [neon.green]{pct:.1f}%[/]  "
                f"[neon.cyan]{idx}/{total}[/]  "
                f"[dim]{rate:.1f}/s[/]  "
                f"[yellow]{pwd}[/]"
                + (" " * 20),
                end="",
            )

            success, msg = wifi_brute_force(ssid, pwd, target_bssid, timeout)
            if success:
                console.print(f"\n\n[bold bright_green][+] PAROLA BULUNDU: {pwd}[/]")
                console.print(f"[bright_green]   {msg}[/]")
                found = pwd
                break
            else:
                if "Kimlik dogrulama basarisiz" in msg:
                    pass
                elif any(kw in msg.lower() for kw in ["hata", "error", "bulunamadi", "timeout", "refused"]):
                    console.print(f"\n  [bright_red][!] Hata: {msg}[/]")

    except KeyboardInterrupt:
        console.print("\n[yellow]Saldiri durduruldu.[/]")
        raise typer.Exit()

    console.print(f"\n[dim white]Toplam: {idx} deneme | Sure: {format_duration(time.monotonic() - start_time)}[/]")

    if found and output:
        results_dicts = [{
            "protocol": "wifi",
            "host": target_bssid or ssid,
            "port": 0,
            "username": ssid,
            "password": found,
            "success": True,
            "error": "",
            "elapsed": time.monotonic() - start_time,
        }]
        saved_path = save_results(results_dicts, str(output), "json")
        console.print(f"[bold bright_green][+] Sonuc kaydedildi: {saved_path}[/]")

    if not found:
        console.print("[bright_red]Parola bulunamadi.[/]")


@app.command()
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
            ping_elapsed = time.monotonic() - t0
            console.print(f"[bright_green]{len(hosts)} aktif host bulundu[/] [dim]({format_duration(ping_elapsed)})[/]\n")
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


@app.command()
def wifi_menu(
    count: int = typer.Option(1, "-c", "--count", help="Kac defa taransin"),
):
    try:
        networks = scan_wifi()
    except RuntimeError as e:
        console.print(f"[bright_red]Hata: {e}[/]")
        raise typer.Exit(code=1)

    if not networks:
        console.print("[yellow]WiFi agi bulunamadi.[/]")
        raise typer.Exit()

    networks.sort(key=lambda n: n.signal, reverse=True)
    unique = {}
    for nw in networks:
        if nw.ssid not in unique or nw.signal > unique[nw.ssid].signal:
            unique[nw.ssid] = nw
    networks = list(unique.values())[:30]

    console.print(f"\n[bold bright_magenta]WiFi Aglari ({len(networks)} essiz)[/]\n")
    table = Table(border_style=DIM, header_style="bold bright_magenta")
    table.add_column("#", style=DIM, width=4)
    table.add_column("SSID", style=NEON_GREEN, width=28)
    table.add_column("Sinyal", style=NEON_YELLOW, width=8)
    table.add_column("Kanal", style=DIM, width=6)
    table.add_column("Guvenlik", style=NEON_RED, width=16)

    for i, nw in enumerate(networks, 1):
        sig_bar = _signal_bar(nw.signal)
        table.add_row(str(i), nw.ssid[:27], f"{sig_bar} {nw.signal}%", str(nw.channel) if nw.channel else "-", nw.security[:15])

    console.print(table)

    try:
        choice = typer.prompt(f"\n[bold bright_cyan]Saldirilacak agin numarasi (0 = cikis)[/]", default=0, type=int)
    except (KeyboardInterrupt, typer.Abort):
        console.print("\n[yellow]Cikis yapildi.[/]")
        return

    if choice < 1 or choice > len(networks):
        console.print(f"[bright_red][!] Gecerli bir ag numarasi secilmedi (1-{len(networks)} arasi olmali), cikiliyor.[/]")
        return

    selected = networks[choice - 1]
    console.print(f"\n[bold bright_green]Secilen: {selected.ssid}[/] [dim]({selected.bssid}, ch{selected.channel}, {selected.security})[/]")

    passlist_path = typer.prompt("[bold bright_cyan]Wordlist dosya yolu[/]", default="", type=str)
    if not passlist_path:
        console.print("[yellow]Wordlist belirtilmedi, cikiliyor.[/]")
        return

    timeout_val = typer.prompt("[bold bright_cyan]Timeout (saniye)[/]", default=12.0, type=float)

    console.print(f"\n[bold bright_magenta]Brute Force Baslatiliyor...[/]\n")

    try:
        pwds = load_wordlist(passlist_path)
    except FileNotFoundError as e:
        console.print(f"[bright_red]{e}[/]")
        return

    total = len(pwds)
    start_time = time.monotonic()
    found = None

    try:
        for idx, pwd in enumerate(pwds, 1):
            elapsed = time.monotonic() - start_time
            rate = idx / elapsed if elapsed > 0 else 0
            pct = (idx / total) * 100
            bar_w = 40
            filled = int(bar_w * idx / total)
            bar = f"[bright_green]{'=' * filled}[/][bright_black]{'-' * (bar_w - filled)}[/]"
            console.print(f"\r  {bar} [neon.green]{pct:.1f}%[/]  [neon.cyan]{idx}/{total}[/]  [dim]{rate:.1f}/s[/]  [yellow]{pwd}[/]" + " " * 20, end="")
            success, msg = wifi_brute_force(selected.ssid, pwd, selected.bssid, timeout_val)
            if success:
                console.print(f"\n\n[bold bright_green][+] PAROLA BULUNDU: {pwd}[/]")
                found = pwd
                break
    except KeyboardInterrupt:
        console.print("\n[yellow]Durduruldu.[/]")

    console.print(f"\n[dim white]Toplam: {idx} deneme | Sure: {format_duration(time.monotonic() - start_time)}[/]")
    if not found:
        console.print("[bright_red]Parola bulunamadi.[/]")


@app.command()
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


@app.command()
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
            host_scans = store.get_scans(h["host"])
            ports_str = ", ".join(f"{s['port']}" for s in host_scans[:8])
            if len(host_scans) > 8:
                ports_str += f" +{len(host_scans) - 8}"
            table.add_row(str(i), h["host"], ports_str, h["last_scanned"])
        console.print(table)

        if results:
            console.print(f"\n[bold bright_magenta]Bulunan Kimlikler ({len(results)})[/]")
            cred_table = Table(border_style=DIM, header_style="bold bright_magenta")
            cred_table.add_column("Host", style=NEON_GREEN, width=18)
            cred_table.add_column("Protokol", style=NEON_CYAN, width=10)
            cred_table.add_column("Kullanici", style=NEON_GREEN, width=16)
            cred_table.add_column("Parola", style=NEON_GREEN, width=20)
            for r in results:
                cred_table.add_row(r["host"], r["protocol"], r["username"], r["password"])
            console.print(cred_table)

    store.close()
    console.print()


@app.command()
def wifi_deauth(
    interface: str = typer.Argument(..., help="Monitor moddaki arayuz (ornek: wlan0mon)"),
    bssid: str = typer.Option(..., "-b", "--bssid", help="Hedef AP BSSID (MAC)"),
    client: Optional[str] = typer.Option(None, "-c", "--client", help="Hedef client MAC (bos = broadcast)"),
    count: int = typer.Option(30, "-n", "--count", help="Gonderilecek deauth paket sayisi"),
    interval: float = typer.Option(0.1, "-i", "--interval", help="Paketler arasi bekleme (saniye)"),
    capture: bool = typer.Option(False, "--capture", help="Handshake yakala ve .pcap kaydet"),
    capture_file: Optional[Path] = typer.Option(None, "--capture-file", help="Handshake cikti dosyasi (.pcap)"),
    duration: int = typer.Option(45, "-d", "--duration", help="Handshake yakalama suresi (saniye)"),
    channel: int = typer.Option(0, "-ch", "--channel", help="Hedef AP kanali"),
    scan_clients_first: bool = typer.Option(False, "--scan", help="Once bagli client'lari tara"),
    scan_duration: int = typer.Option(15, "--scan-duration", help="Client tarama suresi (saniye)"),
):
    if not wifi_deauth.SCAPY_AVAILABLE:
        console.print("[bright_red]scapy kurulu degil. pip install scapy[/]")
        raise typer.Exit(code=1)

    console.print(f"\n[bold bright_magenta]WiFi Deauth Saldirisi[/]")
    console.print(f"  [cyan]Arayuz:[/] [bright_green]{interface}[/]  [cyan]BSSID:[/] [bright_green]{bssid}[/]")
    if client:
        console.print(f"  [cyan]Client:[/] [bright_green]{client}[/]")
    else:
        console.print(f"  [cyan]Client:[/] [bright_yellow]broadcast (tum client'lar)[/]")
    console.print(f"  [cyan]Paket:[/] [bright_green]{count}[/]  [cyan]Aralik:[/] [bright_green]{interval}s[/]\n")

    if scan_clients_first:
        console.print("[dim]Bagli client'lar taranıyor...[/]")
        clients = wifi_deauth.scan_clients(interface, bssid, scan_duration)
        if clients:
            console.print(f"[bright_green]{len(clients)} client bulundu:[/]")
            for c in clients:
                console.print(f"  [yellow]{c}[/]")
        else:
            console.print("[yellow]Client bulunamadi, broadcast modda devam ediliyor.[/]")
        console.print()

    if capture:
        cap_file = str(capture_file) if capture_file else f"handshake_{bssid.replace(':', '')}_{int(time.time())}.pcap"
        console.print(f"[bold bright_cyan]Handshake yakalaniyor... ({duration}s)[/]")
        console.print(f"[dim]Cikti: {cap_file}[/]")

        import threading
        stop_hop = threading.Event()
        channels = [channel] if channel > 0 else [1, 6, 11]
        if channel == 0:
            hop_thread = threading.Thread(target=wifi_deauth._channel_hopper, args=(interface, channels, stop_hop), daemon=True)
            hop_thread.start()

        eapol_count = 0
        try:
            eapol_count = wifi_deauth.capture_handshake(interface, bssid, cap_file, duration, channel)
        except KeyboardInterrupt:
            pass
        finally:
            stop_hop.set()

        if eapol_count > 0:
            console.print(f"[bold bright_green][+] {eapol_count} EAPOL paketi yakalandi -> {cap_file}[/]")
            console.print("[dim]Handshake kirma: aircrack-ng -w wordlist.txt " + cap_file + "[/]")
        else:
            console.print(f"[bright_red]Handshake yakalanamadi. ({duration}s)[/]")
    else:
        try:
            sent = wifi_deauth.send_deauth(interface, bssid, client, count, interval)
            console.print(f"[bold bright_green][+] {sent} deauth paketi gonderildi[/]")
        except Exception as e:
            console.print(f"[bright_red]Hata: {e}[/]")

    console.print()


@app.command()
def rapor(
    db_path: Optional[Path] = typer.Option(None, "--db", help="SQLite veritabani yolu (varsayilan: netw_pwn_results.db)"),
    output: Path = typer.Option("report.html", "-o", "--output", help="Cikti dosyasi"),
    title: str = typer.Option("NETW-PWN Sizma Testi Raporu", "--title", help="Rapor basligi"),
):
    db = str(db_path) if db_path else "netw_pwn_results.db"
    if not Path(db).exists():
        console.print(f"[bright_red]Veritabani bulunamadi: {db}[/]")
        console.print("[dim]Once bir tarama veya saldiri calistirin: port-tara --db veya saldir --db[/]")
        raise typer.Exit(code=1)

    console.print(f"\n[bold bright_magenta]Rapor Olusturuluyor...[/]")
    console.print(f"  [cyan]Veritabani:[/] [dim]{db}[/]")

    output_path = generate_report(db, str(output), title)
    console.print(f"[bold bright_green][+] Rapor kaydedildi: {output_path}[/]")
    console.print(f"[dim]HTML dosyasini tarayicida acarak goruntuleyebilirsiniz.[/]\n")


def main():
    app()


if __name__ == "__main__":
    main()
