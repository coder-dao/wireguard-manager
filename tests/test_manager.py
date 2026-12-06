import copy
import importlib.util
import ipaddress
import io
import tarfile
import json
import os
from pathlib import Path
import tempfile
import subprocess
import unittest
from unittest.mock import patch
from types import SimpleNamespace

spec=importlib.util.spec_from_file_location('manager',Path(__file__).resolve().parents[1]/'manager.py')
m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m)


def sample():
    return dict(schema=1,ready=True,net4='10.66.66.0/24',net6='fd12:3456:789a::/64',wan4='ens3',wan6='ens4',public4='198.51.100.20',public6='2001:db8::20',port=443,ssh=[22,2222],mtu=1420,private_key='server-secret',public_key='server-public',peers={})


def client(kind='phone',family=4,host=2):
    return dict(host=host,type=kind,family=family,private='private',public='public',psk='psk')


class ManagerTests(unittest.TestCase):
    def test_network_validation(self):
        self.assertEqual(str(m.network4('10.66.66.0/24')),'10.66.66.0/24')
        for n in ('8.8.8.0/24','10.0.0.0/16','10.0.0.1/24'):
            with self.assertRaises((ValueError,m.Failure)): m.network4(n)
        self.assertTrue(ipaddress.ip_network(m.ula()).subnet_of(ipaddress.ip_network('fd00::/8')))
        for n in ('../x','a/b','UPPER','x'*16,''):
            with self.assertRaises(m.Failure): m.validate_name(n)

    def test_profiles(self):
        s=sample()
        for kind,mtu,keep in [('phone','1280','25'),('desktop',None,None),('router','1380','25')]:
            for family in (4,6):
                text=m.profile(s,client(kind,family))
                self.assertIn('AllowedIPs = 0.0.0.0/0, ::/0',text)
                self.assertIn('DNS = 10.66.66.1, fd12:3456:789a::1',text)
                self.assertIn('Address = 10.66.66.2/32, fd12:3456:789a::2/128',text)
                self.assertIn('PresharedKey = psk',text)
                self.assertIn('Endpoint = '+('198.51.100.20:443' if family==4 else '[2001:db8::20]:443'),text)
                self.assertEqual('MTU = ' in text,mtu is not None)
                self.assertEqual('PersistentKeepalive = ' in text,keep is not None)
                if mtu: self.assertIn('MTU = '+mtu,text)
                if keep: self.assertIn('PersistentKeepalive = '+keep,text)

    def test_server_and_addresses(self):
        s=sample(); s['peers']['phone']=client(host=10)
        self.assertEqual(m.addr(s,6,10),'fd12:3456:789a::a')
        self.assertEqual(m.next_host(s),2)
        text=m.server_config(s)
        self.assertIn('AllowedIPs = 10.66.66.10/32, fd12:3456:789a::a/128',text)
        self.assertNotIn('PrivateKey = private',text)
        self.assertNotIn('Address = ',text)
        s['peers']={str(i):client(host=i) for i in range(2,255)}
        with self.assertRaises(m.Failure): m.next_host(s)

    def test_sync_uses_apparmor_allowed_path_and_private_modes(self):
        with tempfile.TemporaryDirectory() as d:
            base=Path(d)/'etc'/'wireguard'
            base.parent.mkdir()
            state=sample(); state['peers']['phone']=client()
            seen=[]
            def apply(*args, **kwargs):
                command, action, interface, path=args
                self.assertEqual((command,interface),('wg','wg0'))
                self.assertEqual(path.parent.parent,base)
                self.assertEqual(path.parent.stat().st_mode & 0o777,0o700)
                self.assertEqual(path.stat().st_mode & 0o777,0o600)
                self.assertEqual(path.read_text(),m.server_config(state))
                seen.append(action)
            with patch.object(m,'WG_CONFIG_DIR',base),patch.object(m,'run',side_effect=apply):
                m.sync(state,True)
                m.sync(state)
            self.assertEqual(seen,['setconf','syncconf'])
            self.assertEqual(list(base.iterdir()),[])
            self.assertEqual(base.stat().st_mode & 0o777,0o700)

    def test_sync_removes_secret_file_on_command_failure(self):
        with tempfile.TemporaryDirectory() as d:
            base=Path(d)/'wireguard'
            with patch.object(m,'WG_CONFIG_DIR',base),patch.object(m,'run',side_effect=subprocess.CalledProcessError(1,['wg','setconf'])):
                with self.assertRaisesRegex(m.Failure,'AppArmor denials'):
                    m.sync(sample(),True)
            self.assertEqual(list(base.iterdir()),[])

    def test_sync_rejects_unsafe_config_directory(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); target=root/'target'; target.mkdir()
            base=root/'wireguard'; base.symlink_to(target, target_is_directory=True)
            with patch.object(m,'WG_CONFIG_DIR',base),patch.object(m,'run') as run:
                with self.assertRaises(m.Failure): m.sync(sample())
                run.assert_not_called()
                base.unlink(); base.mkdir(); base.chmod(0o777)
                with self.assertRaises(m.Failure): m.sync(sample())
                run.assert_not_called()

    def test_agh_archive_layouts(self):
        for arch,machine in [('amd64',62),('arm64',183)]:
            binary=bytearray(64)
            binary[:6]=b'\x7fELF\x02\x01'
            binary[18:20]=machine.to_bytes(2,'little')
            for name in ['AdGuardHome/AdGuardHome','./AdGuardHome/AdGuardHome',
                         'AdGuardHome','./AdGuardHome_linux_'+arch+'/AdGuardHome',
                         'release/adguardhome']:
                with self.subTest(arch=arch,name=name), tempfile.TemporaryDirectory() as d:
                    archive=Path(d)/'release.tar.gz'
                    with tarfile.open(archive,'w:gz') as t:
                        folder=tarfile.TarInfo('./AdGuardHome'); folder.type=tarfile.DIRTYPE
                        t.addfile(folder)
                        entry=tarfile.TarInfo(name); entry.size=len(binary)
                        t.addfile(entry,io.BytesIO(binary))
                    self.assertEqual(m.agh_archive_binary(archive,arch),binary)

    def test_agh_archive_rejects_invalid_members(self):
        binary=bytearray(64); binary[:6]=b'\x7fELF\x02\x01'; binary[18:20]=(62).to_bytes(2,'little')
        cases=[('missing',[('README',bytes(binary))]),
               ('duplicate',[('a/AdGuardHome',bytes(binary)),('b/AdGuardHome',bytes(binary))]),
               ('traversal',[('../AdGuardHome',bytes(binary))]),
               ('absolute',[('/AdGuardHome',bytes(binary))]),
               ('symlink',[('AdGuardHome',None)]),
               ('bad magic',[('AdGuardHome',b'x'*64)])]
        for label,entries in cases:
            with self.subTest(label=label), tempfile.TemporaryDirectory() as d:
                archive=Path(d)/'release.tar.gz'
                with tarfile.open(archive,'w:gz') as t:
                    for name,data in entries:
                        entry=tarfile.TarInfo(name)
                        if data is None:
                            entry.type=tarfile.SYMTYPE; entry.linkname='/etc/passwd'; t.addfile(entry)
                        else:
                            entry.size=len(data); t.addfile(entry,io.BytesIO(data))
                with self.assertRaises(m.Failure): m.agh_archive_binary(archive,'amd64')
        with tempfile.TemporaryDirectory() as d:
            archive=Path(d)/'release.tar.gz'
            with tarfile.open(archive,'w:gz') as t:
                entry=tarfile.TarInfo('AdGuardHome'); entry.size=len(binary)
                t.addfile(entry,io.BytesIO(binary))
            with self.assertRaises(m.Failure): m.agh_archive_binary(archive,'arm64')
            archive.write_bytes(b'not an archive')
            with self.assertRaises(m.Failure): m.agh_archive_binary(archive,'amd64')

    def test_download_agh_uses_verified_asset_and_fixed_destination(self):
        with tempfile.TemporaryDirectory() as d:
            archive=Path(d)/'release.tar.gz'; dest=Path(d)/'AdGuardHome'
            binary=bytearray(64); binary[:6]=b'\x7fELF\x02\x01'; binary[18:20]=(62).to_bytes(2,'little')
            with tarfile.open(archive,'w:gz') as t:
                entry=tarfile.TarInfo('./AdGuardHome/AdGuardHome'); entry.size=len(binary)
                t.addfile(entry,io.BytesIO(binary))
            with patch.object(m,'AGHBIN',dest),patch.object(m,'out',return_value='amd64'),patch.object(m,'latest_asset',return_value=('v-test',archive)) as release:
                m.download_agh()
                self.assertEqual(release.call_args.args[:2],('AdguardTeam/AdGuardHome','AdGuardHome_linux_amd64.tar.gz'))
                self.assertEqual(dest.read_bytes(),binary)
                self.assertEqual(dest.stat().st_mode & 0o777,0o755)

    def test_dns_config(self):
        c={'dns':{'custom_setting':123},'http':{},'users':[{'name':'admin','password':'hash'}]}
        d=m.apply_dns_settings(c,sample())['dns']
        self.assertEqual(d['upstream_dns'],m.UPSTREAMS)
        self.assertEqual(d['bootstrap_dns'],m.BOOTSTRAP)
        self.assertEqual(d['fallback_dns'],[])
        self.assertEqual(d['cache_size'],16777216)
        self.assertTrue(d['cache_optimistic'])
        self.assertEqual(d['upstream_mode'],'parallel')
        self.assertEqual(d['ratelimit'],0)
        self.assertEqual(d['bind_hosts'],['10.66.66.1','fd12:3456:789a::1'])
        self.assertEqual(d['allowed_clients'],['10.66.66.0/24','fd12:3456:789a::/64'])
        self.assertFalse(d['aaaa_disabled']); self.assertEqual(d['custom_setting'],123)
        self.assertEqual(c['http']['address'],'127.0.0.1:3000')
        self.assertEqual(c['users'][0]['password'],'hash')

    def test_firewall_rendering(self):
        rules=m.firewall(sample())
        self.assertIn('dnat ip to 10.66.66.1',rules)
        self.assertIn('dnat ip6 to fd12:3456:789a::1',rules)
        self.assertIn('oifname "ens3" ip saddr 10.66.66.0/24 masquerade',rules)
        self.assertIn('oifname "ens4" ip6 saddr fd12:3456:789a::/64 masquerade',rules)
        self.assertIn('th dport { 53, 853 } drop',rules)
        self.assertIn('tcp dport { 22, 2222 } accept',rules)
        self.assertNotIn('tcp dport 3000 accept',rules)
        self.assertNotIn('flush ruleset',rules)
        self.assertEqual(rules.count('policy drop'),2)

    def test_fresh_vps_firewall_snapshot_and_takeover(self):
        # Match the reported VPS: empty ip/ip6 filter chains and UFW enabled at boot.
        existing = "table ip filter { chain INPUT { type filter hook input priority filter; policy accept; } }\ntable ip6 filter { chain INPUT { type filter hook input priority filter; policy accept; } }"
        def output(*args, **kwargs):
            if args == ('nft','list','ruleset'): return existing
            if args[:2] == ('systemctl','show'):
                return 'loaded' if args[2] in ('ufw.service','nftables.service') else 'not-found'
            if args[:2] == ('systemctl','is-enabled'):
                return 'enabled' if args[2] == 'ufw.service' else 'disabled'
            if args == ('ufw','status'): return 'Status: inactive'
            raise AssertionError(args)
        with tempfile.TemporaryDirectory() as d, patch.object(m,'BASE',Path(d)), patch.object(m,'out',side_effect=output), patch.object(m,'active',return_value=False), patch.object(m.shutil,'which',return_value='/usr/sbin/ufw'), patch.object(m,'run',return_value=SimpleNamespace(returncode=0)) as run:
            backup=m.firewall_snapshot()
            self.assertEqual((backup/'rules.nft').read_text(),'flush ruleset\n'+existing+'\n')
            self.assertEqual(backup.stat().st_mode & 0o777,0o700)
            m.retire_firewalls(backup)
            run.assert_any_call('ufw','disable')
            run.assert_any_call('systemctl','disable','ufw.service')
            self.assertTrue(m.restore_firewalls(backup))
            run.assert_any_call('systemctl','enable','ufw.service',check=False)
            run.assert_any_call('nft','-f',backup/'rules.nft',check=False)

    def test_active_ufw_is_retired_not_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            backup=Path(d)
            (backup/'services.json').write_text(json.dumps({'ufw':True,'ufw_active':True,'services':{'ufw.service':{'active':True,'enabled':'enabled'}}}))
            with patch.object(m,'active',return_value=True), patch.object(m,'run',return_value=SimpleNamespace(returncode=0)) as run:
                m.retire_firewalls(backup)
                run.assert_any_call('systemctl','stop','ufw.service')
                self.assertTrue(m.restore_firewalls(backup))
                run.assert_any_call('ufw','--force','enable',check=False)

    def test_only_required_port_conflicts(self):
        with patch.object(m,'out',return_value='tcp LISTEN 0 128 0.0.0.0:8080 0.0.0.0:*'):
            m.listeners()
        for proto,port in [('tcp',3000),('udp',443),('udp',53)]:
            with patch.object(m,'out',return_value=f'{proto} LISTEN 0 128 0.0.0.0:{port} 0.0.0.0:*'):
                with self.assertRaises(m.Failure): m.listeners()
        with patch.object(m,'out',return_value='udp UNCONN 0 0 127.0.0.53:53 0.0.0.0:*'):
            m.listeners()

    def test_atomic_and_rollback(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'state.json'; old=sample(); new=copy.deepcopy(old); new['peers']['phone']=client()
            with patch.object(m,'STATE',path),patch.object(m,'active',return_value=True),patch.object(m,'run',return_value=SimpleNamespace(returncode=0)):
                m.save_state(old)
                self.assertEqual(path.stat().st_mode & 0o777,0o600)
                with patch.object(m,'sync',side_effect=[m.Failure('mock failure'),None]) as sync:
                    with self.assertRaises(m.Failure): m.commit(old,new)
                    self.assertEqual(m.load_state(),old); self.assertEqual(sync.call_count,2)
                with patch.object(m,'sync'):
                    m.commit(old,new); self.assertEqual(m.load_state(),new)

    def test_add_remove_and_export(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'state.json'; export=Path(d)/'phone.conf'
            with patch.object(m,'STATE',path),patch.object(m,'active',return_value=True),patch.object(m,'run',return_value=SimpleNamespace(returncode=0)),patch.object(m,'sync'),patch.object(m,'out',side_effect=['key','pub','psk']):
                m.save_state(sample()); m.add('phone','phone',4)
                s=m.load_state(); self.assertIn('phone',s['peers'])
                m.export('phone',export); self.assertEqual(export.stat().st_mode & 0o777,0o600)
                self.assertEqual(export.read_text(),m.profile(s,s['peers']['phone']))
                with self.assertRaises(FileExistsError): m.export('phone',export)
                link=Path(d)/'link.conf'; link.symlink_to(export)
                with self.assertRaises(FileExistsError): m.export('phone',link)
                m.remove('phone',True); self.assertEqual(m.load_state()['peers'],{})

    def test_git_update_is_code_only(self):
        with tempfile.TemporaryDirectory() as d:
            repo=Path(d); (repo/'.git').mkdir()
            with patch.object(m,'REPO',repo),patch.object(m,'out',return_value=''),patch.object(m,'run') as run,patch('builtins.input',return_value='UPDATE'):
                m.update()
                run.assert_called_once_with('git','-C',repo,'pull','--ff-only',timeout=180)
            with patch.object(m,'REPO',repo),patch.object(m,'out',return_value=' M manager.py'),patch.object(m,'run') as run:
                with self.assertRaises(m.Failure): m.update()
                run.assert_not_called()

    def test_qr_does_not_write_secrets_to_git(self):
        s=sample(); s['peers']['phone']=client()
        with patch.object(m,'load_state',return_value=s),patch.object(m,'run') as run:
            m.config('phone',True)
            run.assert_called_once_with('qrencode','-t','ANSIUTF8',data=m.profile(s,s['peers']['phone']))

if __name__=='__main__': unittest.main(verbosity=2)
