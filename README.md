# WireGuard Manager v1.0.3

A private, dual-stack WireGuard VPN with AdGuard Home DNS for **fresh Ubuntu Server 26.04 LTS** VPS installations. Interactive menu, device profiles, QR codes and secure `.conf` export.

## 1. Install

Requirements:

- Fresh dedicated Ubuntu Server 26.04 LTS VM (amd64/arm64), systemd, root SSH, public IPv4 **and** working IPv6. Not a container or an existing VPN server.
- Provider firewall: allow your SSH TCP port and **UDP 443** over IPv4 and IPv6. Keep public TCP/UDP 53 and TCP 3000 closed. No inbound HTTP/HTTPS port is needed for the tunnel.
- Keep your provider's rescue console open. The installer assumes the VPS is fresh; it does not inspect firewall rules or installed software to determine freshness. **It replaces the entire host nftables ruleset and disables competing firewall services, including UFW.** Do not run on an existing or shared server. Compatibility, occupied service ports and manager-owned file checks still apply.

Run as **root**, after publishing this repository to GitHub:

```bash
apt-get update && apt-get install -y git curl ca-certificates
cd /root
git clone https://github.com/coder-dao/wireguard-manager.git
cd /root/wireguard-manager
bash wireguard-manager.sh install
```

Confirm SSH port(s), VPN subnet, and your AdGuard Home username/password. Type `INSTALL` to proceed. The installer uses Ubuntu's maintained kernel WireGuard and `wireguard-tools`, and downloads the latest **stable** AdGuard Home from GitHub with its release SHA-256 digest. It refuses a release without a digest. Before taking over the firewall, the installer saves its prior rules and service state under `/etc/wireguard-manager/firewall-*` (root only). It attempts to restore them if installation fails; restoration is best effort and APT packages may remain. The dedicated firewall replaces the host nftables ruleset each time it starts. No manual UFW disable or nftables cleanup is necessary on a fresh VPS. Inspect the console and rebuild if in doubt; do not install over an old version.

## 2. Cloudflare Tunnel

The AdGuard Home admin interface listens on `127.0.0.1:3000` only. DNS listens only on the two WireGuard addresses.

1. In the [Cloudflare dashboard](https://one.dash.cloudflare.com/), create a **remotely managed Cloudflare Tunnel** (cloudflared connector).
2. Add a published application route: hostname `adguard.8080080.xyz`, service type **HTTP**, URL `127.0.0.1:3000`.
3. Before connecting, create a Cloudflare Access self-hosted application for that hostname and allow only your trusted email/identity. Keep AdGuard's own login enabled.
4. Copy the tunnel token (not the entire command). Paste it into the installer's optional tunnel prompt, or run `wireguard-manager tunnel` later.
5. Check that Cloudflare reports the connector **Healthy**. Open <https://adguard.8080080.xyz> and sign in.

The manager cannot create your Cloudflare account route or Access policy using a connector token alone. The token is stored in a root-only file and read by systemd credentials, not supplied as a command-line secret. Cloudflare proxies the **admin UI only**; VPN and DNS traffic do not go through the tunnel. If your dashboard is unavailable, you can use a local SSH port forward from your computer:

```bash
ssh -L 3000:127.0.0.1:3000 root@YOUR_VPS_IP
```

Then open `http://127.0.0.1:3000` on your computer.

## 3. Manage devices

Run `wireguard-manager` from anywhere (or `bash /root/wireguard-manager/wireguard-manager.sh`).

```text
──────────────────────────────────────────────────
  WireGuard Manager  v1.0.3
  Dual-stack VPN  •  AdGuard Home
──────────────────────────────────────────────────
  CLIENTS
  1  Add client
  2  List clients
  3  Get configuration / QR / export
  4  Remove client

  SERVER
  5  Health and status
  6  Configure Cloudflare Tunnel
  7  Update manager from Git
  8  Reconcile live peers with saved state
  0  Exit
```

| Profile | MTU | Keepalive | Intended use |
| --- | --- | --- | --- |
| Phone/tablet | 1280 | 25s | Conservative roaming/mobile baseline |
| Mac/Windows | Automatic | Off | Desktop path MTU detection, less idle traffic |
| Router | 1380 | 25s | NAT/PPPoE-friendly starting point |

The server MTU is capped to the WAN MTU minus 80 bytes (maximum 1420). Explicit client MTUs are capped at the server value. Desktop gets an explicit cap on smaller WANs. These are starting values, not measured optimizations; use the CLI overrides if your path needs tuning. All profiles use both `0.0.0.0/0` and `::/0`, both private DNS IPs, unique keys and a preshared key. Select an IPv4 or IPv6 **endpoint** depending on how the device can reach the VPS; either transports both address families.

Examples:

```bash
wireguard-manager add iphone phone
wireguard-manager qr iphone
wireguard-manager add macbook desktop
wireguard-manager export macbook
wireguard-manager add home-router router --endpoint 6
wireguard-manager config home-router
wireguard-manager list
wireguard-manager remove iphone
wireguard-manager status
```

Use the official WireGuard app on your phone to scan the QR. Mac/Windows: export then copy from a terminal on your computer:

```bash
scp root@YOUR_VPS_IP:/root/wireguard-clients/macbook.conf .
```

Import the `.conf` file into WireGuard. Router firmware varies; import or copy the fields manually. The router must support a dual-stack full tunnel, policy routing and IPv4/IPv6 masquerading of LAN devices to its assigned tunnel addresses. No routed LAN prefixes or site-to-site VPNs are configured by this manager. Never enable ISP IPv6 passthrough or fallback WAN routing for protected devices.

Advanced: `wireguard-manager add NAME router --mtu 1320 --keepalive 25`. Keep profile names short (1–15 lowercase letters/digits/underscore/hyphen, starting with a letter). Use one profile per device. Removal revokes its server authorization; delete exported copies too. Profiles and QR codes contain secrets; never share them or commit them to Git. Export refuses existing destinations and paths in the repository.

## 4. DNS and leak protection

AdGuard Home defaults applied during installation:

| Setting | Value |
| --- | --- |
| Upstream mode | Parallel |
| DoH upstreams | `https://dns.google/dns-query`<br>`https://doh.sandbox.opendns.com/dns-query`<br>`https://cloudflare-dns.com/dns-query` |
| Fallback | None |
| Bootstrap | `8.8.8.8`, `208.67.222.2`, `1.1.1.1` |
| Rate limit | 0 (unlimited, private clients only) |
| DNS cache | 16,777,216 bytes (16 MiB), enabled |
| Optimistic caching | On |

The VPN uses IPv4 masquerading and NAT66 for IPv6. A dedicated nftables firewall redirects tunneled TCP/UDP 53 to AdGuard Home, blocks forwarded TCP/UDP 853 (standard DoT/DoQ), denies peer-to-peer traffic and common private/metadata destinations, and leaves the host's own DNS resolver unchanged. The three requested bootstrap resolvers use ordinary DNS to resolve DoH server names; this is not the same as client DNS escaping the VPN. Parallel upstream mode sends each cache-miss query to multiple resolvers. AdGuard's query log/statistics can be adjusted in its dashboard.

**No server script can guarantee zero leaks on every client.** Full routes are not a universal kill switch. Enable the following before relying on the VPN:

- Android: Always-on VPN + Block connections without VPN; disable Private DNS overrides.
- iOS/macOS: use WireGuard on-demand where available; check disconnect/sleep/reconnect behavior. On-demand is not a guaranteed fail-closed firewall. For strict policy use an appropriate managed OS/network solution.
- Windows: enable **Block untunneled traffic** in the official WireGuard client; test explicit deactivation separately.
- Router: enable the firmware's VPN kill switch / firewall blocking LAN-to-WAN (both IP families) whenever the tunnel is down. Configure LAN DHCP/DNS to use only the VPN resolver and disable fallback DNS. Verify that the firmware supports IPv6 masquerading and a full IPv6 default route; otherwise do not use it as a protected dual-stack router.

Disable browser/app Secure DNS overrides if you want AdGuard filtering. DoH over HTTPS (443), custom encrypted DNS and application VPNs cannot be universally blocked without breaking normal HTTPS. Such DoH normally still exits through the VPN when the full tunnel is active.

On each connected client, check [IPLeak](https://ipleak.net/), [Test IPv6](https://test-ipv6.com/) and [DNS Leak Test](https://www.dnsleaktest.com/). Both public IPs should be the VPS IPs; your local ISP's DNS should not appear. Disconnect the VPN and verify traffic stops with your chosen kill switch. Repeat on mobile data, Wi-Fi, and after reboot. A VPS-only DNS check is not an end-to-end leak test.

## 5. Update from Git

```bash
cd /root/wireguard-manager
git pull --ff-only
wireguard-manager --version
wireguard-manager
```

The installed command is a symbolic link to the repository launcher. Reopen it after pulling. **No copied manager to replace and no reinstall.** The menu's update action does the same fast-forward pull after confirmation. Review changes before running updated code as root; a Git pull is not a signature verification.

Git updates only manager code, not the VPN/DNS runtime, saved peers, or system packages. Runtime network startup uses a protected installed helper outside Git. This v1 supports schema 1 only; future schema/runtime migrations must be explicitly released. Use normal Ubuntu APT security updates for the kernel and WireGuard, and the signed Cloudflare APT repo for cloudflared. For AdGuard upgrades, back up its data and follow upstream manual upgrade guidance; this initial release does not automate binary upgrades or migrations. Do not run `install` again.

## 6. Status, data and recovery

```bash
wireguard-manager status
systemctl status wgm-firewall wgm-wireguard AdGuardHome wgm-cloudflared
journalctl -u wgm-wireguard -u AdGuardHome -n 80 --no-pager
nft list table inet wgm
wg show wg0
```

Root-only state (keys and profiles): `/etc/wireguard-manager/state.json`. Firewall: `/etc/wireguard-manager/firewall.nft`. AdGuard config/data: `/opt/AdGuardHome/`. Back up these directories securely and outside Git. Do not edit state by hand. If a peer update was interrupted, `wireguard-manager reconcile` reapplies saved state to the running VPN. If firewall rules are removed outside the manager, use the provider console to restore the dedicated firewall and restart the VPN and DNS services. Do not run other firewall managers on this dedicated VPS. If you restart the firewall or WireGuard, explicitly restart dependent services (`systemctl restart wgm-firewall wgm-wireguard AdGuardHome`).

AdGuard Home release archives are SHA-256 checked and the unique regular executable is located independently of its directory prefix. Invalid or ambiguous archives are rejected before firewall takeover. A failed download/extraction may leave APT packages installed; if the installer reports successful rollback, fix the error and retry.

Ubuntu 26.04 AppArmor restricts `wg` configuration-file access to `/etc/wireguard/` (see [Ubuntu bug 2151123](https://bugs.launchpad.net/ubuntu/+source/wireguard/+bug/2151123)). Startup and peer updates create a short-lived root-only configuration there (directory mode 700, file mode 600) and remove it after use, including on command failure. Persistent state remains in `/etc/wireguard-manager/`. AppArmor stays enabled. For `fopen: Permission denied`, inspect `journalctl -k -b --no-pager | grep -E 'apparmor="DENIED".*(profile="wg"|comm="wg")'`.

If v1.0.2 failed and reported a successful rollback, update the existing Git clone to v1.0.3, confirm manager-owned files and `wg0` are absent, and retry installation. APT packages can remain. Existing successful installations should not reinstall; the code-only Git update does not replace their boot helper.

Local checks (no network changes): `bash tests/test-v1.sh`. They exercise config generation, mocked add/remove/rollback/export, and firewall takeover and restoration; real Ubuntu boot, handshake, Cloudflare, NAT, DNS and device leak tests remain required before production use.

Official references: [WireGuard](https://www.wireguard.com/quickstart/) · [Ubuntu WireGuard tools](https://packages.ubuntu.com/resolute/wireguard-tools) · [AdGuard Home releases](https://github.com/AdguardTeam/AdGuardHome/releases/latest) · [AdGuard configuration](https://github.com/AdguardTeam/AdGuardHome/wiki/Configuration) · [Cloudflare Tunnel](https://developers.cloudflare.com/tunnel/get-started/)
