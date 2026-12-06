#!/usr/bin/env python3
"""WireGuard Manager 1.0: dedicated Ubuntu 26.04 dual-stack server."""
import argparse
import contextlib
import copy
import fcntl
import getpass
import hashlib
import ipaddress as ip
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import subprocess as sp
import sys
import tarfile
import tempfile
import time
import urllib.request

VERSION = '1.0.3'
REPO = Path('/root/wireguard-manager')
BASE = Path('/etc/wireguard-manager')
WG_CONFIG_DIR = Path('/etc/wireguard')
STATE = BASE / 'state.json'
RULES = BASE / 'firewall.nft'
AGH = Path('/opt/AdGuardHome')
AGHBIN = AGH / 'AdGuardHome'
AGHCONF = AGH / 'AdGuardHome.yaml'
UNITDIR = Path('/etc/systemd/system')
HELPER = Path('/usr/local/libexec/wgm-network.py')
LAUNCHER = Path('/usr/local/sbin/wireguard-manager')
HOST = 'adguard.8080080.xyz'
WEB = '127.0.0.1:3000'
PORT = 443
FWUNIT, WGUNIT, DNSUNIT, CFUNIT = ('wgm-firewall.service', 'wgm-wireguard.service', 'AdGuardHome.service', 'wgm-cloudflared.service')
PROFILES = {'phone': (1280, 25), 'desktop': (None, 0), 'router': (1380, 25)}
UPSTREAMS = ['https://dns.google/dns-query', 'https://doh.sandbox.opendns.com/dns-query', 'https://cloudflare-dns.com/dns-query']
BOOTSTRAP = ['8.8.8.8', '208.67.222.2', '1.1.1.1']
COLOR = sys.stdout.isatty() and not os.getenv('NO_COLOR') and os.getenv('TERM') != 'dumb'
HTTP = urllib.request.build_opener(urllib.request.ProxyHandler({}))

class Failure(Exception):
    pass


def require(test, message):
    if not test:
        raise Failure(message)


def run(*args, capture=False, data=None, check=True, timeout=120, quiet=False):
    return sp.run([str(a) for a in args], input=data, text=True, check=check,
                  stdout=sp.PIPE if capture else (sp.DEVNULL if quiet else None),
                  stderr=sp.PIPE if capture or quiet else None, timeout=timeout)


def out(*args, **kwargs):
    return run(*args, capture=True, **kwargs).stdout.strip()


def note(message):
    print(('\033[1;36m◆\033[0m ' if COLOR else '==> ') + message, flush=True)


def warn(message):
    print('! ' + message, file=sys.stderr, flush=True)


def active(unit):
    return run('systemctl', 'is-active', '--quiet', unit, check=False, quiet=True).returncode == 0


def exists(path):
    return os.path.lexists(path)


def atomic(path, data, mode=0o600):
    path = Path(path)
    fd, tmp = tempfile.mkstemp(prefix='.' + path.name + '.', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as f:
            os.fchmod(f.fileno(), mode)
            f.write(data.encode() if isinstance(data, str) else data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        dfd = os.open(path.parent, os.O_DIRECTORY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    finally:
        if exists(tmp):
            os.unlink(tmp)


@contextlib.contextmanager
def lock():
    with open('/run/lock/wireguard-manager.lock', 'a') as f:
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def validate_name(name):
    require(re.fullmatch(r'[a-z][a-z0-9_-]{0,14}', name), 'Use 1–15 lowercase letters, digits, _ or -, starting with a letter.')
    return name


def network4(value):
    n = ip.IPv4Network(value)
    require(n.prefixlen == 24 and any(n.subnet_of(ip.IPv4Network(x)) for x in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16')), 'Use a private RFC1918 /24 network.')
    return n


def ula():
    h = secrets.token_hex(5)
    return f'fd{h[:2]}:{h[2:6]}:{h[6:]}::/64'


def addr(s, version, host=1):
    return str(ip.ip_network(s[f'net{version}']).network_address + host)


def endpoint(s, family):
    value = s[f'public{family}']
    return f'[{value}]:{s["port"]}' if family == 6 else f'{value}:{s["port"]}'


def next_host(s):
    used = {p['host'] for p in s['peers'].values()}
    for i in range(2, 255):
        if i not in used:
            return i
    raise Failure('All 253 client addresses are in use.')


def profile(s, p):
    mtu, keep = PROFILES[p['type']]
    mtu = p.get('mtu', mtu)
    keep = p.get('keepalive', keep)
    lines = ['[Interface]', f'PrivateKey = {p["private"]}',
             f'Address = {addr(s,4,p["host"])}/32, {addr(s,6,p["host"])}/128',
             f'DNS = {addr(s,4)}, {addr(s,6)}']
    if mtu:
        lines.append(f'MTU = {mtu}')
    lines += ['', '[Peer]', f'PublicKey = {s["public_key"]}', f'PresharedKey = {p["psk"]}',
              'AllowedIPs = 0.0.0.0/0, ::/0', f'Endpoint = {endpoint(s,p["family"])}']
    if keep:
        lines.append(f'PersistentKeepalive = {keep}')
    return '\n'.join(lines) + '\n'


def server_config(s):
    lines = ['[Interface]', f'PrivateKey = {s["private_key"]}', f'ListenPort = {s["port"]}']
    for name, p in sorted(s['peers'].items()):
        lines += ['', '[Peer]', f'PublicKey = {p["public"]}', f'PresharedKey = {p["psk"]}',
                  f'AllowedIPs = {addr(s,4,p["host"])}/32, {addr(s,6,p["host"])}/128']
    return '\n'.join(lines) + '\n'


def load_state(ready=True):
    require(STATE.is_file() and not STATE.is_symlink(), 'No v1.0 installation found.')
    s = json.loads(STATE.read_text())
    require(s.get('schema') == 1, 'Unsupported state schema; do not reinstall.')
    require(not ready or s.get('ready'), 'Incomplete install; rebuild the VPS or investigate from the console.')
    return s


def save_state(s):
    atomic(STATE, json.dumps(s, indent=2) + '\n')


def sync(s, initial=False):
    # Ubuntu 26.04 confines wg with AppArmor: configuration files must be
    # below /etc/wireguard. Use the approved path for startup AND peer updates.
    # Never relax AppArmor or Unix permissions to work around this restriction.
    WG_CONFIG_DIR.mkdir(mode=0o700, exist_ok=True)
    info = WG_CONFIG_DIR.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
            and not (info.st_mode & 0o022),
            'Unsafe /etc/wireguard directory: expected an owned directory, not a symlink or group/world-writable path.')
    with tempfile.TemporaryDirectory(prefix='wgm-', dir=WG_CONFIG_DIR) as d:
        p = Path(d) / 'wg.conf'
        atomic(p, server_config(s), 0o600)
        try:
            run('wg', 'setconf' if initial else 'syncconf', 'wg0', p)
        except sp.CalledProcessError as e:
            raise Failure('WireGuard configuration failed. Check journalctl -k -b for AppArmor denials and the wgm-wireguard service journal. No security policy was changed.') from e


def commit(old, new):
    require(active(WGUNIT) and active(FWUNIT) and run('nft','list','table','inet','wgm',check=False,quiet=True).returncode == 0, 'VPN/firewall is not running; check status first.')
    save_state(new)
    try:
        sync(new)
    except BaseException:
        try:
            save_state(old)
            sync(old)
        except BaseException:
            warn('Peer rollback failed; stopping VPN to avoid stale authorization. Use provider console.')
            run('systemctl', 'stop', WGUNIT, check=False)
        raise


def firewall(s):
    n4, n6 = s['net4'], s['net6']
    a4, a6 = addr(s,4), addr(s,6)
    w4, w6 = s['wan4'], s['wan6']
    ports = ', '.join(str(p) for p in s['ssh'])
    return f'''# Dedicated firewall. No public DNS or web administration.
table inet wgm {{
  chain input {{
    type filter hook input priority filter; policy drop;
    iifname "lo" accept
    ct state invalid drop
    ct state established,related accept
    ip protocol icmp accept
    meta l4proto ipv6-icmp accept
    iifname "{w4}" udp sport 67 udp dport 68 accept
    iifname "{w6}" udp sport 547 udp dport 546 accept
    iifname "wg0" ip saddr {n4} ip daddr {a4} meta l4proto {{ tcp, udp }} th dport 53 accept
    iifname "wg0" ip6 saddr {n6} ip6 daddr {a6} meta l4proto {{ tcp, udp }} th dport 53 accept
    iifname "wg0" drop
    tcp dport {{ {ports} }} accept
    udp dport {s['port']} accept
  }}
  chain forward {{
    type filter hook forward priority filter; policy drop;
    ct state invalid drop
    iifname "wg0" meta l4proto {{ tcp, udp }} th dport {{ 53, 853 }} drop
    iifname "wg0" ip daddr {{ 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 240.0.0.0/4 }} drop
    iifname "wg0" ip6 daddr {{ ::/128, ::1/128, fc00::/7, fe80::/10, ff00::/8 }} drop
    iifname "{w4}" oifname "wg0" ip daddr {n4} ct state established,related accept
    iifname "{w6}" oifname "wg0" ip6 daddr {n6} ct state established,related accept
    iifname "wg0" oifname "{w4}" ip saddr {n4} accept
    iifname "wg0" oifname "{w6}" ip6 saddr {n6} accept
  }}
  chain prerouting {{
    type nat hook prerouting priority dstnat; policy accept;
    iifname "wg0" ip saddr {n4} meta l4proto {{ tcp, udp }} th dport 53 dnat ip to {a4}
    iifname "wg0" ip6 saddr {n6} meta l4proto {{ tcp, udp }} th dport 53 dnat ip6 to {a6}
  }}
  chain postrouting {{
    type nat hook postrouting priority srcnat; policy accept;
    oifname "{w4}" ip saddr {n4} masquerade
    oifname "{w6}" ip6 saddr {n6} masquerade
  }}
}}
'''


def network_up():
    s = load_state(False)
    require(active(FWUNIT) and run('nft','list','table','inet','wgm',check=False,quiet=True).returncode == 0, 'Firewall must start first.')
    require(not Path('/sys/class/net/wg0').exists(), 'wg0 already exists.')
    # Preserve IPv6 SLAAC/default route when enabling forwarding.
    run('sysctl', '-w', f'net.ipv6.conf.{s["wan6"]}.accept_ra=2')
    run('sysctl', '-w', 'net.ipv4.ip_forward=1', 'net.ipv6.conf.all.forwarding=1')
    run('ip', 'link', 'add', 'wg0', 'type', 'wireguard')
    try:
        sync(s, True)
        run('ip', 'address', 'add', addr(s,4)+'/24', 'dev', 'wg0')
        run('ip', '-6', 'address', 'add', addr(s,6)+'/64', 'dev', 'wg0', 'nodad')
        run('ip', 'link', 'set', 'dev', 'wg0', 'mtu', str(s['mtu']), 'up')
    except BaseException:
        run('ip', 'link', 'delete', 'wg0', check=False)
        raise


def unit(name, content):
    atomic(UNITDIR / name, content.strip() + '\n', 0o644)


def setup_units():
    unit(FWUNIT, f'''[Unit]
Description=WireGuard Manager dual-stack firewall
Before=network-online.target {WGUNIT}
After=local-fs.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f {RULES}
ExecStop=/usr/sbin/nft delete table inet wgm
[Install]
WantedBy=multi-user.target''')
    unit(WGUNIT, f'''[Unit]
Description=WireGuard Manager VPN
Wants=network-online.target
BindsTo={FWUNIT}
After=network-online.target {FWUNIT}
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/bin/python3 {HELPER} network-up
ExecStop=/usr/sbin/ip link delete wg0
[Install]
WantedBy=multi-user.target''')
    unit(DNSUNIT, f'''[Unit]
Description=AdGuard Home private DNS
BindsTo={WGUNIT}
After={WGUNIT}
[Service]
Type=simple
WorkingDirectory={AGH}
ExecStart={AGHBIN} -c {AGHCONF} -w {AGH} --web-addr {WEB} --no-check-update
Restart=on-failure
RestartSec=3
UMask=0077
NoNewPrivileges=true
ProtectHome=true
PrivateTmp=true
[Install]
WantedBy=multi-user.target''')
    run('systemctl', 'daemon-reload')


FIREWALL_SERVICES = ('ufw.service', 'nftables.service', 'firewalld.service', 'netfilter-persistent.service')


def check_platform():
    """Check compatibility and avoid overwriting manager-owned files, not host freshness."""
    osinfo = dict(line.split('=',1) for line in Path('/etc/os-release').read_text().splitlines() if '=' in line)
    require(osinfo.get('ID','').strip('"') == 'ubuntu' and osinfo.get('VERSION_ID','').strip('"') == '26.04', 'Requires Ubuntu Server 26.04 LTS.')
    require(Path('/run/systemd/system').is_dir() and out('ps','-p','1','-o','comm=') == 'systemd', 'Requires a systemd VPS, not a container.')
    require(run('systemd-detect-virt','--container','--quiet',check=False).returncode == 1, 'Containers are unsupported.')
    require(out('dpkg','--print-architecture') in ('amd64','arm64'), 'Supports amd64 and arm64 only.')
    require(not any(exists(p) for p in [BASE,AGH,HELPER,LAUNCHER] + [UNITDIR/u for u in (FWUNIT,WGUNIT,DNSUNIT,CFUNIT)]), 'Installation files already exist. Use the manager menu or rebuild the VPS; do not overwrite keys or data.')
    require(not Path('/sys/class/net/wg0').exists(), 'Cannot create wg0: interface already exists.')
    require(out('sysctl','-n','net.ipv6.conf.all.disable_ipv6') == '0', 'IPv6 must be enabled.')


def firewall_snapshot():
    """Record prior firewall state for rollback, never use it to decide freshness."""
    backup = Path(tempfile.mkdtemp(prefix='firewall-', dir=BASE))
    atomic(backup/'rules.nft', 'flush ruleset\n' + out('nft','list','ruleset') + '\n')
    services = {}
    for name in FIREWALL_SERVICES:
        if out('systemctl','show',name,'-p','LoadState','--value',check=False) != 'loaded':
            continue
        services[name] = {'enabled':out('systemctl','is-enabled',name,check=False), 'active':active(name)}
    ufw = bool(shutil.which('ufw'))
    ufw_active = ufw and out('ufw','status').startswith('Status: active')
    conf = Path('/etc/ufw/ufw.conf')
    if ufw and conf.is_file():
        atomic(backup/'ufw.conf', conf.read_bytes())
    atomic(backup/'services.json', json.dumps({'services':services,'ufw':ufw,'ufw_active':ufw_active},indent=2)+'\n')
    note(f'Previous firewall backed up in {backup}')
    return backup


def retire_firewalls(backup):
    previous = json.loads((backup/'services.json').read_text())
    if previous['ufw']:
        run('ufw','disable')
    for name, state in previous['services'].items():
        if state['enabled'] in ('enabled','enabled-runtime','linked','linked-runtime'):
            run('systemctl','disable',name)
        if active(name):
            run('systemctl','stop',name)


def restore_firewalls(backup):
    """Best-effort restore of captured service state and live nft rules."""
    previous = json.loads((backup/'services.json').read_text())
    ok = True
    def attempt(*args):
        nonlocal ok
        try:
            ok = (run(*args,check=False).returncode == 0) and ok
        except (OSError,sp.SubprocessError):
            ok = False
    for name,state in previous['services'].items():
        if state['enabled'] == 'enabled':
            attempt('systemctl','enable',name)
        elif state['enabled'] == 'enabled-runtime':
            attempt('systemctl','enable','--runtime',name)
        elif state['enabled'] in ('linked','linked-runtime'):
            ok = False  # cannot reconstruct the original link from its state alone
        if state['active']:
            attempt('systemctl','start',name)
    if previous['ufw']:
        if previous['ufw_active']:
            attempt('ufw','--force','enable')
        else:
            attempt('ufw','disable')
        if (backup/'ufw.conf').exists():
            try:
                conf = Path('/etc/ufw/ufw.conf')
                atomic(conf,(backup/'ufw.conf').read_bytes(),conf.stat().st_mode & 0o777)
            except OSError:
                ok = False
    attempt('nft','-f',backup/'rules.nft')
    return ok


def get_route(version):
    target = '1.1.1.1' if version == 4 else '2606:4700:4700::1111'
    r = json.loads(out('ip', '-j', f'-{version}', 'route', 'get', target))[0]
    dev = r['dev']
    require(re.fullmatch(r'[a-zA-Z0-9_.-]{1,15}', dev) and '.' not in dev, 'Unsupported WAN interface name.')
    return dev


def public_ip(version):
    url = 'https://api.ipify.org' if version == 4 else 'https://api6.ipify.org'
    value = ip.ip_address(out('curl', f'-{version}', '--noproxy','*','-fsS','--retry','2','--connect-timeout','8','--max-time','20',url))
    require(value.version == version and value.is_global, f'No working public IPv{version}.')
    return str(value)


def overlap(net):
    n = ip.ip_network(net)
    for r in json.loads(out('ip','-j',f'-{n.version}','route','show','table','all')):
        dest = r.get('dst','default')
        if dest != 'default':
            with contextlib.suppress(ValueError):
                require(not n.overlaps(ip.ip_network(dest, strict=False)), f'{net} overlaps existing route {dest}.')


def ssh_ports():
    ports = set()
    if os.getenv('SSH_CONNECTION'):
        ports.add(int(os.environ['SSH_CONNECTION'].split()[-1]))
    if shutil.which('sshd'):
        result = run('sshd','-T',capture=True,check=False)
        if result.returncode == 0:
            ports.update(int(x) for x in re.findall(r'^port (\d+)$',result.stdout,re.M))
    # Socket-activated ssh may use a different port from sshd_config.
    for line in out('ss','-H','-lntp').splitlines():
        if 'sshd' in line:
            local = line.split()[3]
            ports.add(int(local.rsplit(':',1)[1]))
    # ssh.socket's Listen property is authoritative for systemd-owned sockets.
    socket_info=out('systemctl','show','ssh.socket','-p','Listen','--value',check=False)
    ports.update(int(x) for x in re.findall(r':(\d+)\s+\(Stream\)',socket_info))
    return sorted(ports or {22})


def listeners():
    # Only detect actual service port conflicts; do not infer whether the VPS is fresh.
    for line in out('ss','-H','-lntu').splitlines():
        fields = line.split()
        if len(fields) < 5:
            continue
        proto, local = fields[0], fields[4]
        host, _, port = local.rpartition(':')
        host = host.strip('[]').split('%')[0]
        if not port.isdigit():
            continue
        p = int(port)
        if p == 3000 or (proto == 'udp' and p == PORT):
            raise Failure(f'Port conflict: {local}')
        if p == 53 and host not in ('127.0.0.53','127.0.0.54'):
            raise Failure(f'DNS port conflict: {local}')


def apt(*packages):
    run('apt-get','update',timeout=900)
    run('apt-get','install','-y','--no-install-recommends',*packages,timeout=900)


def latest_asset(repo, asset_name, directory):
    url = f'https://api.github.com/repos/{repo}/releases/latest'
    headers = {'Accept':'application/vnd.github+json','User-Agent':f'wireguard-manager/{VERSION}'}
    with HTTP.open(urllib.request.Request(url,headers=headers),timeout=30) as r:
        release = json.load(r)
    require(not release['prerelease'] and not release['draft'], 'Expected a stable release.')
    matches = [a for a in release['assets'] if a['name'] == asset_name]
    require(len(matches) == 1, f'Latest release has no unique {asset_name}.')
    a = matches[0]
    digest = a.get('digest') or ''
    require(re.fullmatch(r'sha256:[a-f0-9]{64}',digest), 'Release has no SHA256 digest; refusing unverified download.')
    require(a['browser_download_url'].lower().startswith(f'https://github.com/{repo}/releases/download/'.lower()), 'Unexpected release asset URL.')
    dest = Path(directory)/asset_name
    run('curl','--proto','=https','--proto-redir','=https','-fL','--retry','3','--connect-timeout','15','--max-time','240','-o',dest,a['browser_download_url'],timeout=300)
    with dest.open('rb') as f:
        require(hashlib.file_digest(f,'sha256').hexdigest() == digest[7:], 'Release asset SHA256 mismatch.')
    return release['tag_name'], dest


def agh_archive_binary(archive, arch):
    """Read only a unique regular Linux executable; never extract archive paths."""
    require(arch in ('amd64', 'arm64'), 'Unsupported AdGuard Home architecture.')
    try:
        with tarfile.open(archive, 'r:gz') as tar:
            # Tar stores names verbatim (including ./). Directory layout may change.
            candidates = [m for m in tar.getmembers()
                          if m.name.rsplit('/', 1)[-1].lower() == 'adguardhome'
                          and not m.isdir()]
            require(len(candidates) == 1,
                    f'AdGuard Home archive: expected one executable, found {len(candidates)}.')
            member = candidates[0]
            require(not member.name.startswith('/') and '..' not in member.name.split('/')
                    and member.isfile() and 64 <= member.size < 250_000_000,
                    'Unsafe or invalid AdGuard Home archive member.')
            with tar.extractfile(member) as f:
                data = f.read()
            # Both supported Linux architectures use 64-bit little-endian ELF.
            machine = 62 if arch == 'amd64' else 183
            require(len(data) == member.size and data[:6] == b'\x7fELF\x02\x01'
                    and int.from_bytes(data[18:20], 'little') == machine,
                    f'AdGuard Home archive does not contain a Linux {arch} ELF executable.')
            return data
    except (tarfile.TarError, EOFError) as e:
        raise Failure(f'Cannot read AdGuard Home release archive: {e}') from None


def download_agh():
    arch = out('dpkg','--print-architecture')
    with tempfile.TemporaryDirectory(prefix='wgm-download-') as tmp:
        tag, archive = latest_asset('AdguardTeam/AdGuardHome',f'AdGuardHome_linux_{arch}.tar.gz',tmp)
        note(f'AdGuard Home {tag}: SHA256 verified; checking release archive')
        atomic(AGHBIN, agh_archive_binary(archive, arch), 0o755)
    note(f'AdGuard Home {tag} (verified SHA256)')


def request(path, body=None, auth=None):
    headers = {'Content-Type':'application/json'}
    if auth:
        import base64
        headers['Authorization'] = 'Basic ' + base64.b64encode((':'.join(auth)).encode()).decode()
    req = urllib.request.Request('http://'+WEB+path, data=None if body is None else json.dumps(body).encode(), headers=headers)
    with HTTP.open(req,timeout=10) as r:
        return r.read()


def wait_for(fn, message, attempts=30):
    for _ in range(attempts):
        try:
            if fn():
                return
        except (OSError, sp.SubprocessError):
            pass
        time.sleep(2)
    raise Failure(message)


def apply_dns_settings(config, s):
    require(isinstance(config.get('dns'),dict) and isinstance(config.get('http'),dict) and config.get('users'), 'Unexpected AdGuard Home config schema.')
    config['http']['address'] = WEB
    config['auth_attempts'] = 5
    config['block_auth_min'] = 15
    config['dns'].update(bind_hosts=[addr(s,4),addr(s,6)], port=53, upstream_dns=UPSTREAMS[:], upstream_dns_file='',
                         upstream_mode='parallel', fallback_dns=[], bootstrap_dns=BOOTSTRAP[:], ratelimit=0,
                         cache_enabled=True, cache_size=16777216, cache_optimistic=True, aaaa_disabled=False, serve_plain_dns=True, handle_ddr=False,
                         allowed_clients=[s['net4'],s['net6']], disallowed_clients=[], use_private_ptr_resolvers=False,
                         local_ptr_upstreams=[])
    config['dns'].setdefault('edns_client_subnet',{})['enabled'] = False
    config['http'].setdefault('doh',{})['insecure_enabled'] = False
    config.setdefault('filtering',{})['filtering_enabled'] = True
    return config


def dns_health(s):
    if not active(DNSUNIT):
        return False
    for version in (4,6):
        for qtype in ('A','AAAA'):
            for transport in ('+notcp','+tcp'):
                result = out('dig',f'-{version}', '@'+addr(s,version),'example.com',qtype,'+short','+time=2','+tries=1',transport,check=False)
                if not any(_is_ip(x,4 if qtype=='A' else 6) for x in result.splitlines()):
                    return False
    return True


def _is_ip(value, version):
    try:
        return ip.ip_address(value).version == version
    except ValueError:
        return False


def setup_agh(s, username, password):
    import yaml
    run('systemctl','start',DNSUNIT)
    wait_for(lambda: request('/control/install/get_addresses'), 'AdGuard setup interface did not start.')
    try:
        request('/control/install/configure', {'web':{'ip':'127.0.0.1','port':3000},'dns':{'ip':addr(s,4),'port':53},'username':username,'password':password})
    except urllib.error.HTTPError as e:
        raise Failure(f'AdGuard setup API rejected configuration (HTTP {e.code}); password not logged.') from None
    run('systemctl','stop',DNSUNIT)
    cfg = yaml.safe_load(AGHCONF.read_text())
    atomic(AGHCONF,yaml.safe_dump(apply_dns_settings(cfg,s),sort_keys=False))
    run(AGHBIN,'-c',AGHCONF,'-w',AGH,'--check-config')
    run('systemctl','start',DNSUNIT)
    wait_for(lambda: dns_health(s),'AdGuard DNS failed dual-stack TCP/UDP A/AAAA checks.',attempts=12)
    wait_for(lambda: request('/control/status',auth=(username,password)), 'AdGuard administrator authentication failed.')


def install():
    check_platform()
    require(Path(__file__).resolve().parent == REPO, f'Clone this project into {REPO} before installing.')
    require(sys.stdin.isatty(), 'Run installation in an interactive SSH terminal.')
    require(shutil.which('curl'), 'Install prerequisites first: apt-get update && apt-get install -y curl git')
    ssh = ssh_ports()
    extra = input(f'SSH ports to keep open: {", ".join(map(str,ssh))}. Additional port [none]: ').strip()
    if extra:
        require(extra.isdigit() and 1 <= int(extra) <= 65535, 'Invalid SSH port.')
        ssh = sorted(set(ssh + [int(extra)]))
    listeners()
    n4 = str(network4(input('VPN IPv4 subnet [10.66.66.0/24]: ').strip() or '10.66.66.0/24'))
    n6 = ula()
    overlap(n4); overlap(n6)
    w4,w6 = get_route(4),get_route(6)
    p4,p6 = public_ip(4),public_ip(6)
    # Conservative outer packet allowance for both endpoint families.
    mtu = min(1420, *(int((Path('/sys/class/net')/w/'mtu').read_text())-80 for w in {w4,w6}))
    require(mtu >= 1280, 'WAN MTU too small for this dual-stack setup.')
    username = input('AdGuard Home administrator username [admin]: ').strip() or 'admin'
    require(re.fullmatch(r'[A-Za-z0-9_.-]{1,64}',username), 'Invalid administrator username.')
    password = getpass.getpass('AdGuard Home password (12+ characters): ')
    require(12 <= len(password) and len(password.encode()) <= 72, 'Use at least 12 characters and no more than 72 UTF-8 bytes.')
    require(password == getpass.getpass('Confirm password: '), 'Passwords do not match.')
    print(f'\nIPv4: {p4} via {w4} | VPN {n4}\nIPv6: {p6} via {w6} | VPN {n6}\nSSH TCP: {ssh} | WireGuard UDP: {PORT}\nAdGuard: {WEB} → https://{HOST} (optional Cloudflare tunnel)\nFresh dedicated VPS assumed. Existing host firewall rules will be replaced; UFW and competing firewall services will be disabled. Public DNS and admin ports remain closed.\nKeep the provider console open; allow SSH and UDP 443 at the provider firewall.')
    if input('Type INSTALL to proceed: ') != 'INSTALL':
        return
    os.environ['DEBIAN_FRONTEND'] = 'noninteractive'
    note('Installing Ubuntu-maintained packages')
    apt('wireguard-tools','nftables','iproute2','iptables','qrencode','dnsutils','python3-yaml','ca-certificates','curl','git')
    listeners()
    values = {k:out('sysctl','-n',k) for k in ('net.ipv4.ip_forward','net.ipv6.conf.all.forwarding',f'net.ipv6.conf.{w6}.accept_ra')}
    # Manager-owned paths were verified absent. Do not overwrite an earlier install.
    BASE.mkdir(mode=0o700)
    backup = None
    takeover = False
    try:
        AGH.mkdir(mode=0o700)
        HELPER.parent.mkdir(parents=True,exist_ok=True)
        LAUNCHER.parent.mkdir(parents=True,exist_ok=True)
        download_agh()
        private = out('wg','genkey')
        s = {'schema':1,'ready':False,'net4':n4,'net6':n6,'wan4':w4,'wan6':w6,'public4':p4,'public6':p6,'port':PORT,'ssh':ssh,'mtu':mtu,'private_key':private,'public_key':out('wg','pubkey',data=private+'\n'),'peers':{}}
        save_state(s)
        # The dedicated firewall owns the host ruleset on this fresh VPS.
        atomic(RULES,'flush ruleset\n' + firewall(s))
        run('nft','-c','-f',RULES)
        atomic(HELPER,Path(__file__).read_bytes(),0o700)
        setup_units()
        backup = firewall_snapshot()
        takeover = True
        note('Replacing existing host firewall with dedicated dual-stack rules')
        retire_firewalls(backup)
        run('systemctl','start',FWUNIT)
        run('systemctl','start',WGUNIT)
        require(public_ip(4)==p4 and public_ip(6)==p6, 'Public IP changed or uplink failed after forwarding.')
        note('Configuring private AdGuard Home DNS')
        setup_agh(s,username,password)
        s['ready'] = True
        save_state(s)
        LAUNCHER.symlink_to(REPO/'wireguard-manager.sh')
        run('systemctl','enable',FWUNIT,WGUNIT,DNSUNIT)
    except BaseException:
        warn('Install failed. Attempting to undo manager-created services, firewall, forwarding and files.')
        rollback_ok = True
        for u in (DNSUNIT,WGUNIT,FWUNIT):
            if exists(UNITDIR/u):
                if run('systemctl','disable','--now',u,check=False,quiet=True).returncode != 0:
                    rollback_ok = False
        if takeover and Path('/sys/class/net/wg0').exists():
            rollback_ok &= run('ip','link','delete','wg0',check=False).returncode == 0
        if takeover and run('nft','list','table','inet','wgm',check=False,quiet=True).returncode == 0:
            rollback_ok &= run('nft','delete','table','inet','wgm',check=False).returncode == 0
        if takeover:
            try:
                rollback_ok = restore_firewalls(backup) and rollback_ok
            except (OSError,ValueError,sp.SubprocessError) as e:
                warn(f'Firewall restoration failed: {error_message(e)}')
                rollback_ok = False
        if takeover:
            for k,v in values.items():
                rollback_ok &= run('sysctl','-w',f'{k}={v}',check=False).returncode == 0
        if rollback_ok:
            for p in [UNITDIR/u for u in (DNSUNIT,WGUNIT,FWUNIT)]+[HELPER,LAUNCHER]:
                p.unlink(missing_ok=True)
            shutil.rmtree(AGH,ignore_errors=True)
            shutil.rmtree(BASE,ignore_errors=True)
            run('systemctl','daemon-reload',check=False)
        else:
            warn('Rollback incomplete. Do not retry; use VPS console and rebuild if needed.')
        if rollback_ok:
            warn('Manager rollback completed. APT packages may remain. Fix the reported error before retrying.')
        else:
            warn('APT packages may remain. Rebuild if rollback cannot be verified.')
        raise
    note('Installed and local IPv4/IPv6 DNS tests passed.')
    print('Run wireguard-manager to add a client. Configure Cloudflare Tunnel now or from the menu.')
    if input('Configure Cloudflare Tunnel now? [y/N]: ').strip().lower() == 'y':
        tunnel()


def peer(s,name):
    validate_name(name)
    require(name in s['peers'], 'Client not found.')
    return s['peers'][name]


def add(name,kind,family,mtu=None,keepalive=None):
    validate_name(name)
    require(kind in PROFILES and family in (4,6),'Invalid device type or endpoint family.')
    old=load_state(); new=copy.deepcopy(old)
    require(name not in old['peers'],'Client already exists.')
    host=next_host(old)
    key=out('wg','genkey')
    p={'host':host,'type':kind,'family':family,'private':key,'public':out('wg','pubkey',data=key+'\n'),'psk':out('wg','genpsk')}
    default_mtu, default_keep = PROFILES[kind]
    if mtu is not None:
        require(1280 <= mtu <= old['mtu'],f'MTU must be 1280–{old["mtu"]}.')
        p['mtu']=mtu
    elif (default_mtu and default_mtu > old['mtu']) or (default_mtu is None and old['mtu'] < 1420):
        p['mtu']=old['mtu']
    if keepalive is not None:
        require(0 <= keepalive <= 65535,'Keepalive must be 0–65535 seconds.')
        p['keepalive']=keepalive
    new['peers'][name]=p
    commit(old,new)
    note(f'Added {name}: {addr(new,4,host)} and {addr(new,6,host)}')
    print('Enable a device-side kill switch before relying on this full tunnel.')


def remove(name,yes=False):
    old=load_state(); peer(old,name)
    if not yes and input(f'Type REMOVE to revoke {name}: ') != 'REMOVE':
        return
    new=copy.deepcopy(old); del new['peers'][name]
    commit(old,new)
    note(f'Revoked {name}; delete any exported copies from your devices.')


def list_clients():
    s=load_state()
    if not s['peers']:
        print('No clients yet. Choose Add client.')
        return
    times={}
    if active(WGUNIT):
        for line in out('wg','show','wg0','latest-handshakes').splitlines():
            k,t=line.split(); times[k]=int(t)
    print(f'{"NAME":16} {"DEVICE":9} {"IPv4":16} {"ENDPOINT":10} LAST HANDSHAKE')
    for name,p in sorted(s['peers'].items()):
        t=times.get(p['public'],0)
        last=time.strftime('%Y-%m-%d %H:%M UTC',time.gmtime(t)) if t else 'Never / unavailable'
        print(f'{name:16} {p["type"]:9} {addr(s,4,p["host"]):16} IPv{p["family"]:<7} {last}')
        print(f'  IPv6: {addr(s,6,p["host"])}')


def export(name,dest=None):
    s=load_state(); cfg=profile(s,peer(s,name))
    if dest is None:
        directory=Path('/root/wireguard-clients')
        directory.mkdir(mode=0o700,exist_ok=True)
        require(not directory.is_symlink() and directory.stat().st_uid==0 and directory.stat().st_mode & 0o077 == 0,'Unsafe export directory.')
        dest=directory/(name+'.conf')
    dest=Path(dest).absolute()
    require(not dest.resolve().is_relative_to(REPO), 'Never export private keys into the Git repository.')
    fd=os.open(dest,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        with os.fdopen(fd,'w') as f:
            f.write(cfg)
    except BaseException:
        dest.unlink(missing_ok=True)
        raise
    note(f'Saved owner-only profile: {dest}')


def config(name,qr=False):
    s=load_state(); cfg=profile(s,peer(s,name))
    warn('Private key inside. Never share, log, or screenshot this profile.')
    if qr:
        run('qrencode','-t','ANSIUTF8',data=cfg)
    else:
        sys.stdout.write(cfg)


def tunnel():
    load_state()
    print(f'Cloudflare dashboard: create a remotely managed tunnel and a published application route\n  Hostname: {HOST}\n  Service: HTTP://{WEB}\nCreate a Cloudflare Access self-hosted application restricted to your email BEFORE connecting.\nPaste only the tunnel token (not the entire install command).')
    token=getpass.getpass('Cloudflare tunnel token [empty to cancel]: ').strip()
    if not token:
        return
    require(re.fullmatch(r'[A-Za-z0-9_+/=.-]{20,4096}',token),'Invalid tunnel token format.')
    require(not active('cloudflared.service'),'Another cloudflared service is running; refusing to replace it.')
    key=Path('/usr/share/keyrings/cloudflare-main.gpg')
    source=Path('/etc/apt/sources.list.d/cloudflared.list')
    if not shutil.which('cloudflared') and not exists(key) and not exists(source):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'key.gpg'
            run('curl','--proto','=https','--proto-redir','=https','-fsSL','-o',p,'https://pkg.cloudflare.com/cloudflare-main.gpg')
            atomic(key,p.read_bytes(),0o644)
        atomic(source,'deb [signed-by=/usr/share/keyrings/cloudflare-main.gpg] https://pkg.cloudflare.com/cloudflared any main\n',0o644)
    if not shutil.which('cloudflared'):
        require(key.is_file() and source.is_file() and source.read_text() == 'deb [signed-by=/usr/share/keyrings/cloudflare-main.gpg] https://pkg.cloudflare.com/cloudflared any main\n', 'Unexpected Cloudflare package setup; inspect manually.')
        apt('cloudflared')
    binary=shutil.which('cloudflared')
    require(binary,'cloudflared not installed.')
    tokenpath=BASE/'cloudflare.token'
    old_token=tokenpath.read_bytes() if exists(tokenpath) else None
    old_unit=(UNITDIR/CFUNIT).read_bytes() if exists(UNITDIR/CFUNIT) else None
    try:
        atomic(tokenpath,token+'\n')
        unit(CFUNIT,f'''[Unit]
Description=Cloudflare Tunnel for AdGuard Home
Wants=network-online.target
Wants={DNSUNIT}
After=network-online.target {DNSUNIT}
[Service]
Type=simple
DynamicUser=true
LoadCredential=tunnel-token:{tokenpath}
ExecStart={binary} tunnel --no-autoupdate run --token-file %d/tunnel-token
Restart=on-failure
RestartSec=5
NoNewPrivileges=true
ProtectHome=true
PrivateTmp=true
[Install]
WantedBy=multi-user.target''')
        run('systemctl','daemon-reload')
        run('systemctl','enable',CFUNIT)
        run('systemctl','restart',CFUNIT)
        time.sleep(3)
        require(active(CFUNIT),'Tunnel connector did not stay running.')
    except BaseException:
        run('systemctl','stop',CFUNIT,check=False)
        if old_token is not None and old_unit is not None:
            atomic(tokenpath,old_token); atomic(UNITDIR/CFUNIT,old_unit,0o644)
            run('systemctl','daemon-reload'); run('systemctl','restart',CFUNIT,check=False)
        else:
            run('systemctl','disable',CFUNIT,check=False)
            tokenpath.unlink(missing_ok=True); (UNITDIR/CFUNIT).unlink(missing_ok=True)
            run('systemctl','daemon-reload')
        raise
    note(f'Connector started. Verify tunnel Healthy and Access protection at https://{HOST}; not verified by this script.')


def status():
    s=load_state()
    for u in (FWUNIT,WGUNIT,DNSUNIT,CFUNIT):
        print(f'{u:30} {"RUNNING" if active(u) else "STOPPED / NOT CONFIGURED"}')
    print(f'WireGuard: UDP {s["port"]} | {s["public4"]} / {s["public6"]}')
    print(f'VPN DNS: {addr(s,4)} / {addr(s,6)} | {len(s["peers"])} clients')
    print('WireGuard tools:',out('wg','--version'))
    print('AdGuard Home:',out(AGHBIN,'--version'))
    print('DNS A/AAAA TCP/UDP over both IP families:', 'PASS' if dns_health(s) else 'FAIL')
    print('Firewall table:', 'present' if run('nft','list','table','inet','wgm',check=False,quiet=True).returncode==0 else 'MISSING')
    if active(WGUNIT):
        os.environ['WG_HIDE_KEYS']='always'
        run('wg','show','wg0')
    print(f'Admin: https://{HOST} (check Cloudflare dashboard separately)')


def update():
    require((REPO/'.git').exists(),'Repository not found.')
    require(not out('git','-C',REPO,'status','--porcelain'),'Working tree is not clean. Review local changes first.')
    print('Updates the manager code only, not running services, AdGuard or WireGuard packages. Review upstream commits before running as root.')
    if input('Type UPDATE to pull the current branch fast-forward only: ') != 'UPDATE':
        return
    run('git','-C',REPO,'pull','--ff-only',timeout=180)
    note('Pull complete. Exit and reopen the manager to load the new code.')


def choose(prompt,options,default):
    while True:
        v=input(f'{prompt} [{default}]: ').strip() or default
        if v in options:
            return v
        print('Choose one of: '+', '.join(options))


def get_menu(name):
    print('\n1  Show phone QR code\n2  Show plain configuration\n3  Export .conf to /root/wireguard-clients\n0  Back')
    c=choose('Delivery',['1','2','3','0'],'0')
    if c=='1': config(name,True)
    elif c=='2': config(name)
    elif c=='3': export(name)


def menu():
    while True:
        header=f'\n{"─"*50}\n  WireGuard Manager  v{VERSION}\n  Dual-stack VPN  •  AdGuard Home\n{"─"*50}'
        print(('\033[1;36m'+header+'\033[0m') if COLOR else header)
        if not STATE.exists():
            print('  1  Install on a fresh Ubuntu 26.04 VPS\n  0  Exit')
            if choose('Select',['1','0'],'0')=='0': return
            with lock(): install()
            continue
        print('  CLIENTS\n  1  Add client\n  2  List clients\n  3  Get configuration / QR / export\n  4  Remove client\n\n  SERVER\n  5  Health and status\n  6  Configure Cloudflare Tunnel\n  7  Update manager from Git\n  8  Reconcile live peers with saved state\n  0  Exit')
        c=choose('Select',[str(i) for i in range(9)],'0')
        if c=='0': return
        try:
            with lock():
                if c=='1':
                    name=input('Client name (e.g. iphone): ').strip()
                    print('  1  Phone / tablet   (MTU 1280; keepalive 25s)\n  2  Mac / Windows    (automatic MTU; no keepalive)\n  3  Router          (MTU 1380; keepalive 25s)')
                    kind={'1':'phone','2':'desktop','3':'router'}[choose('Device type',['1','2','3'],'1')]
                    print('Both choices tunnel IPv4 + IPv6. Choose how the client reaches the VPS.')
                    family=int(choose('Endpoint IP family',['4','6'],'4'))
                    add(name,kind,family); get_menu(name)
                elif c=='2': list_clients()
                elif c=='3': list_clients(); get_menu(input('Client name: ').strip())
                elif c=='4': list_clients(); remove(input('Client to revoke: ').strip())
                elif c=='5': status()
                elif c=='6': tunnel()
                elif c=='7': update(); return
                elif c=='8':
                    s=load_state(); require(active(WGUNIT) and active(FWUNIT),'VPN/firewall not active.'); sync(s); note('Live peers synchronized.')
        except (Failure,ValueError,OSError,sp.SubprocessError) as e:
            warn(error_message(e))


def error_message(e):
    if isinstance(e,sp.CalledProcessError):
        # Avoid printing arguments or captured output that might include secrets.
        return f'Command failed: {e.cmd[0]} (exit {e.returncode}). Inspect journalctl for the relevant service.'
    if isinstance(e,sp.TimeoutExpired): return 'Command timed out; inspect service status.'
    return str(e)


def main():
    parser=argparse.ArgumentParser(description='WireGuard Manager | Ubuntu 26.04 LTS | dual-stack full tunnel')
    parser.add_argument('--version',action='version',version=VERSION)
    subs=parser.add_subparsers(dest='cmd')
    for cmd in ('install','list','status','tunnel','update','reconcile'):
        subs.add_parser(cmd)
    a=subs.add_parser('add'); a.add_argument('name'); a.add_argument('type',choices=PROFILES); a.add_argument('--endpoint',type=int,choices=(4,6),default=4); a.add_argument('--mtu',type=int); a.add_argument('--keepalive',type=int)
    for cmd in ('remove','qr','config','export'):
        a=subs.add_parser(cmd); a.add_argument('name')
        if cmd=='remove': a.add_argument('--yes',action='store_true')
        if cmd=='export': a.add_argument('destination',nargs='?')
    if sys.argv[1:]==['network-up']:
        require(os.geteuid()==0,'Root only.'); network_up(); return
    args=parser.parse_args()
    require(os.geteuid()==0,'Log in as root; this manager modifies system networking.')
    if args.cmd is None: menu(); return
    with lock():
        if args.cmd=='add': add(args.name,args.type,args.endpoint,args.mtu,args.keepalive)
        elif args.cmd=='remove': remove(args.name,args.yes)
        elif args.cmd in ('qr','config'): config(args.name,args.cmd=='qr')
        elif args.cmd=='export': export(args.name,args.destination)
        elif args.cmd=='list': list_clients()
        elif args.cmd=='install': install()
        elif args.cmd=='status': status()
        elif args.cmd=='tunnel': tunnel()
        elif args.cmd=='update': update()
        elif args.cmd=='reconcile':
            s=load_state(); require(active(WGUNIT) and active(FWUNIT),'VPN/firewall not active.'); sync(s)


if __name__=='__main__':
    os.umask(0o077)
    os.environ['LC_ALL']='C.UTF-8'
    try:
        main()
    except (Failure,ValueError,OSError,sp.SubprocessError) as e:
        warn(error_message(e)); sys.exit(1)
    except (KeyboardInterrupt,EOFError):
        warn('Cancelled.'); sys.exit(130)
