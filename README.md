# PortHub

PortHub is a self-hosted dashboard for connecting to and managing your machines. Use it to reach services on your private network, open an SSH terminal in your browser, or publish a specific service when someone needs access.

![PortHub dashboard showing machine status and network traffic with sample data](docs/screenshots/dashboard-workspace.jpg)

## What you can do

- **Connect privately.** Give machines names such as `luna.phub` and decide which machines or groups can reach them.
- **Publish a service.** Expose a web app or forward a port when you need public access.
- **Work remotely.** Open SSH terminals in your browser and share a session with a revocable link. Use [VKeyboard](docs/vkeyboard.md) to control the keyboard and mouse on supported machines.
- **See what’s happening.** Check which machines are online, review resource usage and network traffic, and share files or screenshots.

## Get started

1. On your server, install Docker with Compose. In this repository, copy [`env.example`](env.example) to `.env`, then set your gateway URL and credentials.
2. Run `./deploy.sh` and open the dashboard at your configured address.
3. Go to **Machines → Create machine**. Run the setup command PortHub gives you on the machine you want to connect.

![PortHub Machines page showing a searchable list of sample machines, their connection details, and traffic](docs/screenshots/machines-workspace.jpg)

The screenshots show the signed-in workspace with fictional machine and account details.

For more detail, see the [operations guide](docs/operations-guide.md), [supported agent platforms](docs/agent-platforms.md), and [deployment notes](docs/deployment-isolation.md).
