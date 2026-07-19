from typing import List, Optional
from rich.style import Style
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from rich.layout import Layout

from engine import Result, AttackStats
from utils import format_duration, format_rate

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

    return Panel(info_table, border_style=NEON_CYAN, padding=(1, 2),
                 title="[bold bright_magenta]# HEDEF BILGISI #[/]", title_align="center")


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

    stats_table.add_row(f"[neon.cyan]Ilerleme:[/] {bar} [neon.green]{pct:.1f}%[/]", "", "")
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
        "", "",
    )

    return Panel(stats_table, border_style=NEON_CYAN, padding=(1, 2),
                 title="[bold bright_magenta]# SALDIRI ISTATISTIKLERI #[/]", title_align="center")


def build_results_table(results: List[Result]) -> Panel:
    table = Table(border_style=DIM, header_style="bold bright_magenta", show_header=True, box=None, padding=(0, 1))
    table.add_column("#", style="dim white", width=4)
    table.add_column("Protokol", style=NEON_CYAN, width=10)
    table.add_column("Kullanici", style=NEON_GREEN, width=16)
    table.add_column("Parola", style=NEON_GREEN, width=24)
    table.add_column("Sure", style=DIM, width=8)

    found = [r for r in results if r.success]
    for i, r in enumerate(found[-20:], 1):
        table.add_row(str(i), r.protocol.upper(), r.username, r.password, f"{r.elapsed:.1f}s")
    if not found:
        table.add_row("---", "henuz bulunamadi", "", "", "")

    return Panel(table, border_style=NEON_CYAN, padding=(1, 2),
                 title=f"[bold bright_magenta]# BULUNANLAR [{len(found)}] #[/]", title_align="center")


def build_status_line(latest: Optional[Result]) -> Text:
    if latest is None:
        return Text("Saldiri baslatiliyor...", style=NEON_CYAN)
    status = "[+]" if latest.success else "[-]"
    color = NEON_GREEN if latest.success else NEON_RED
    msg = f" {status} [{latest.protocol.upper()}] {latest.username} / {latest.password} ({latest.elapsed:.2f}s)"
    if latest.error and not latest.success:
        msg += f" | {latest.error[:60]}"
    return Text(msg.strip(), style=color)


def build_layout(host: str, port: int, protocol_names: list, concurrency: int, timeout: float,
                 total_creds: int, stats: AttackStats, results: List[Result], latest: Optional[Result]) -> Layout:
    layout = Layout()
    layout.split(Layout(name="info", size=5), Layout(name="stats", size=5), Layout(name="finds"), Layout(name="status", size=1))
    layout["info"].update(build_info_panel(host, port, protocol_names, concurrency, timeout, total_creds))
    layout["stats"].update(build_stats_panel(stats))
    layout["finds"].update(build_results_table(results))
    layout["status"].update(Panel(build_status_line(latest), border_style=NEON_CYAN, padding=(0, 2)))
    return layout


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
