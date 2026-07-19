import typer
from rich.console import Console

from utils import console
from cli.attack import saldir
from cli.wifi_cmd import wifi_tara, wifi_saldir, wifi_menu
from cli.scan import port_tara, gecmis
from cli.mac_cmd import mac_degistir
from cli.deauth import wifi_deauth
from cli.rapor_cmd import rapor
from cli.cluster_cmd import cluster_master, cluster_worker

app = typer.Typer(name="netw-pwn", help="[bright_cyan]Cyberpunk Ag Saldiri Araci[/]",
                  rich_markup_mode="rich", add_completion=False)

app.command()(saldir)
app.command()(wifi_tara)
app.command()(wifi_saldir)
app.command()(wifi_menu)
app.command()(port_tara)
app.command()(mac_degistir)
app.command()(gecmis)
app.command()(wifi_deauth)
app.command()(rapor)
app.command()(cluster_master)
app.command()(cluster_worker)


def main():
    app()


if __name__ == "__main__":
    main()
