import asyncio
from pathlib import Path
from typing import Optional
import typer
from utils import load_wordlist, console
from cluster import MasterNode, WorkerNode


def cluster_master(
    port: int = typer.Option(9000, "--port", "-p", help="Master portu"),
    host: str = typer.Option("0.0.0.0", "--host", "-h", help="Master bind adresi"),
    passlist: Optional[Path] = typer.Option(None, "-P", "--passlist", help="Paylastirilacak parola listesi"),
):
    master = MasterNode(host, port)
    if passlist:
        pwds = load_wordlist(str(passlist))
        master.load_credentials([("", p) for p in pwds])
        console.print(f"[bright_green]{len(pwds)} parola yuklendi, worker bekleniyor...[/]")
    console.print(f"\n[bold bright_magenta]Cluster Master[/] [bright_cyan]{host}:{port}[/]")
    console.print("[dim]Worker baglama: python main.py cluster-worker --connect {host}:{port}[/]\n")
    try:
        asyncio.run(master.start())
    except KeyboardInterrupt:
        console.print("\n[yellow]Master durduruldu.[/]")


def cluster_worker(
    connect: str = typer.Option(..., "--connect", "-c", help="Master adresi (ornek: 192.168.1.5:9000)"),
    target: str = typer.Option(..., "--target", "-t", help="Saldiri hedefi (host:port)"),
    protocol: str = typer.Option("ssh", "-p", "--protocol", help="Protokol"),
    timeout: float = typer.Option(10.0, "--timeout", help="Timeout (saniye)"),
):
    from protocols import get_protocol_handlers
    host_str, port_str = target.rsplit(":", 1) if ":" in target else (target, "22")
    target_host = host_str
    target_port = int(port_str)
    handlers = get_protocol_handlers([protocol])
    if not handlers:
        console.print("[bright_red]Protokol bulunamadi.[/]")
        raise typer.Exit(code=1)
    master_host, master_port_str = connect.rsplit(":", 1) if ":" in connect else (connect, "9000")
    master_port = int(master_port_str)
    worker = WorkerNode(master_host, master_port)
    worker.protocol_handlers = handlers
    console.print(f"[bold bright_magenta]Worker[/] -> [cyan]{connect}[/] | Hedef: [green]{target_host}:{target_port}[/] | Proto: [yellow]{protocol}[/]")
    try:
        asyncio.run(worker.connect_and_work(target_host, target_port, timeout))
    except KeyboardInterrupt:
        console.print("\n[yellow]Worker durduruldu.[/]")
