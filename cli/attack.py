import asyncio
import signal
import time
from pathlib import Path
from typing import Optional
import typer
from rich.panel import Panel
from rich.table import Table
from rich.live import Live

from utils import (load_wordlist, load_combo_file, generate_combos, format_duration,
                   format_rate, parse_target, save_results, console, render_banner,
                   protocol_default_port, setup_debug_log, debug_log)
from protocols import get_protocol_handlers, list_protocols, PROTOCOL_MAP, check_dependencies
from engine import BruteEngine, Result, AttackStats
from storage import ResultStore
from config import load_config, get_default
from mutation import mutate_passwords
from proxy import ProxyConfig
from ui.views import (build_layout, build_info_panel, build_stats_panel, build_results_table,
                       NEON_GREEN, NEON_CYAN, NEON_MAGENTA, NEON_YELLOW, NEON_RED, DIM)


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
    proxy_url: Optional[str] = typer.Option(None, "--proxy", help="Proxy URL (socks5://127.0.0.1:9050)"),
    mutate: bool = typer.Option(False, "--mutate", help="Parola mutasyon motorunu aktif et"),
    company: Optional[str] = typer.Option(None, "--company", help="Mutasyon icin firma adi"),
):
    cfg = load_config(str(config_file) if config_file else None)
    defs = cfg.get("defaults", {})
    if not db_path:
        db_path = Path(defs.get("db_path", "netw_pwn_results.db"))

    if list_protos:
        console.print("\n[bold bright_magenta]Kullanilabilir Protokoller:[/]")
        for p in list_protocols():
            console.print(f"  [bright_cyan]{p:14}[/] [dim]varsayilan port: {protocol_default_port(p)}[/]")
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

    if mutate and credentials:
        original_count = len(credentials)
        base_words = [p for _, p in credentials] if credentials else []
        mutated = mutate_passwords(base_words, company=company, leet=True, special=True, capitalize=True)
        if username:
            credentials = [(username, p) for p in mutated]
        else:
            unique_users = list(dict.fromkeys(u for u, _ in credentials))
            credentials = [(u, p) for u in unique_users for p in mutated]
        console.print(f"[bright_magenta][~] Mutasyon:[/] [bright_green]{original_count}[/] -> [bright_yellow]{len(credentials)}[/] parola")

    if not credentials:
        console.print("[bright_red]Kimlik yuklenemedi![/]")
        raise typer.Exit(code=1)

    proxy = ProxyConfig(proxy_url)
    if proxy:
        console.print(f"[bright_magenta][~] Proxy:[/] [bright_cyan]{proxy_url}[/]")

    targets = []
    if target_file:
        for line in load_wordlist(str(target_file)):
            parts = line.strip().split(":")
            if len(parts) >= 2:
                try:
                    targets.append((parts[0], int(parts[1])))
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

        found = asyncio.run(_saldiriyi_baslat(
            t_host, t_port, credentials, protocol_handlers, protocol_names,
            threads, timeout, retries, rate_limit, output, output_format, no_banner, store, resume_index))
        all_found.extend(found)

    return all_found


async def _saldiriyi_baslat(host, port, credentials, protocol_handlers, protocol_names, concurrency, timeout,
                            retries, rate_limit, output, output_format, no_banner, store, resume_index):
    if not no_banner:
        render_banner()
        console.print()

    engine = BruteEngine(host=host, port=port, credentials=credentials, protocol_handlers=protocol_handlers,
                         concurrency=concurrency, timeout=timeout, max_retries=retries, rate_limit=rate_limit,
                         store=store, resume_index=resume_index)

    initial_layout = build_layout(host, port, protocol_names, concurrency, timeout, len(credentials),
                                   engine.stats, [], None)

    engine.progress_callback = lambda r, s: None

    with Live(initial_layout, console=console, refresh_per_second=8, transient=False) as live:
        def _update_layout(result, stats):
            layout = build_layout(host, port, protocol_names, concurrency, timeout, len(credentials),
                                   stats, engine.results, result)
            live.update(layout)

        engine.progress_callback = _update_layout

        def _signal_handler(sig, frame):
            engine.cancel()

        original_sigint = signal.signal(signal.SIGINT, _signal_handler)
        try:
            results = await engine.run()
        finally:
            signal.signal(signal.SIGINT, original_sigint)

        final_layout = build_layout(host, port, protocol_names, concurrency, timeout, len(credentials),
                                     engine.stats, results, None)
        live.update(final_layout)

    found = [r for r in results if r.success]
    console.print()
    if found:
        console.print(Panel(f"[bold bright_green]Saldiri tamamlandi! {len(found)} gecerli kimlik bulundu.[/]",
                            border_style=NEON_GREEN))
        ft = Table(border_style=DIM, header_style="bold bright_magenta")
        ft.add_column("#", style="dim white")
        ft.add_column("Protokol", style=NEON_CYAN)
        ft.add_column("Kullanici", style=NEON_GREEN)
        ft.add_column("Parola", style=NEON_GREEN)
        ft.add_column("Hedef:Port", style=DIM)
        for i, r in enumerate(found, 1):
            ft.add_row(str(i), r.protocol.upper(), r.username, r.password, f"{r.host}:{r.port}")
        console.print(ft)
    else:
        console.print(Panel("[bold bright_red]Gecerli kimlik bulunamadi.[/]", border_style=NEON_RED))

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
