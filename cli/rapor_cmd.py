from pathlib import Path
from typing import Optional
import typer
from utils import console
from report import generate_report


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
