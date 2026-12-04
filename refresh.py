# -*- coding: utf-8 -*-
import base64, glob, json, os, re, socket, ssl, subprocess, sys, time, urllib.parse, urllib.request
from concurrent.futures import ThreadPoolExecutor

sys.stdout.reconfigure(encoding='utf-8', errors='replace')
WORK = os.environ.get('WORK') or ('D:/dsh-work' if os.path.isdir('D:/dsh-work') else os.path.dirname(os.path.abspath(__file__)))
OUT_SUB = os.path.join(WORK, 'sub.txt')
OUT_PLAIN = os.path.join(WORK, 'nodes-vless.txt')
OUT_REP = os.path.join(WORK, 'report.json')
OUT_CFG = os.path.join(WORK, '_refresh_xray.json')
OUT_SB = os.path.join(WORK, '_refresh_sb.json')

XRAY = os.environ.get('XRAY_BIN') or None
if not XRAY:
    for c in glob.glob(WORK + '/_xray25/xray.exe') + glob.glob(WORK + '/_xray/xray.exe'):
        XRAY = c
        break

def gh_urls(repo, br, path):
    raw = 'https://raw.githubusercontent.com/%s/%s/%s' % (repo, br, path)
    return [raw,
            'https://ghproxy.net/' + raw,
            'https://gh-proxy.com/' + raw,
            'https://fastly.jsdelivr.net/gh/%s@%s/%s' % (repo, br, path)]

SOURCES = [
    ('pawdroid', gh_urls('Pawdroid/Free-servers', 'main', 'sub')),
    ('ripao', gh_urls('ripaojiedian/freenode', 'main', 'sub')),
    ('nomorewalls', gh_urls('peasoft/NoMoreWalls', 'master', 'list.txt')),
    ('ermaozi', gh_urls('ermaozi01/free_clash_vpn', 'main', 'subscribe/v2ray.txt')),
    ('pmsub', ['https://sub.pmsub.me/base64']),
    ('yebekhe', gh_urls('yebekhe/TelegramV2rayCollector', 'main', 'sub/mix')),
    ('epodonios', gh_urls('Epodonios/v2ray-configs', 'main', 'All_Configs_Sub.txt')),
    ('aliilapro', gh_urls('ALIILAPRO/v2rayNG-Config', 'main', 'server.txt')),
    ('mahdibland', gh_urls('mahdibland/V2RayAggregator', 'master', 'Eternity.txt')),
    ('barryfar', gh_urls('barry-far/V2ray-Configs', 'main', 'All_Configs_Sub.txt')),
    ('soroush', gh_urls('soroushmirzaei/telegram-configs-collector', 'main', 'protocols/vless')),
    ('mhditaheri', gh_urls('MhdiTaheri/V2rayCollector', 'main', 'sub/mix')),
    ('vpei', gh_urls('vpei/Free-Node-Merge', 'main', 'node.txt')),
    ('rokate', gh_urls('Rokate/Proxy-Sub', 'main', 'v2ray')),
    ('barabama', gh_urls('Barabama/FreeNodes', 'main', 'nodes/v2ray.txt')),
    ('w177', gh_urls('w1770946466/Auto_proxy', 'main', 'Long_term_subscription_num')),
]
SB = os.environ.get('SB_BIN') or None
if not SB:
    for c in glob.glob(WORK + '/_sb2/**/sing-box.exe', recursive=True) + glob.glob(WORK + '/_sb/**/sing-box.exe', recursive=True):
        SB = c
        break
UA = {'User-Agent': 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) Karing/1.2.26'}

def fetch_any(urls):
    last = ''
    for u in urls:
        try:
            req = urllib.request.Request(u, headers=UA)
            with urllib.request.urlopen(req, timeout=9) as r:
                t = r.read().decode('utf-8', 'replace')
            if t and len(t.strip()) > 20:
                return t, u
            last = 'EMPTY'
        except Exception as e:
            last = e.__class__.__name__
    raise RuntimeError(last or 'FAIL')

def unb64(t):
    s = ''.join(t.split())
    if '://' in s:
        return s
    pad = '=' * (-len(s) % 4)
    try:
        return base64.b64decode(s + pad).decode('utf-8', 'replace')
    except Exception:
        return s

LINK_RE = re.compile(r'(?:vless|vmess|trojan|ss|hysteria2|hy2)://[^\s\'"<>\\]+')

def parse_vless(link):
    try:
        u = urllib.parse.urlsplit(link)
        q = urllib.parse.parse_qs(u.query)
        g = lambda k, d='': (q.get(k) or [d])[0]
        host = u.hostname or ''
        port = u.port or 443
        uid = urllib.parse.unquote(u.username or '')
        if not uid or not host:
            return None
        return {'link': link, 'uuid': uid, 'host': host, 'port': int(port),
                'sni': g('sni') or g('peer') or host, 'fp': g('fp') or 'chrome',
                'net': (g('type') or 'tcp').lower(), 'path': g('path') or '/',
                'host_hdr': g('host') or '', 'flow': g('flow') or '',
                'security': (g('security') or 'tls').lower(),
                'pbk': g('pbk'), 'sid': g('sid'),
                'tag': urllib.parse.unquote(u.fragment or '')}
    except Exception:
        return None

def dedupe_key(n):
    return '%s@%s:%d?%s' % (n['uuid'], n['host'].lower(), n['port'], n['sni'].lower())

def tcp_tls(n, timeout=4.0):
    t0 = time.time()
    try:
        s = socket.create_connection((n['host'], n['port']), timeout=timeout)
    except Exception:
        return None
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        s.settimeout(timeout)
        ss = ctx.wrap_socket(s, server_hostname=n['sni'] or None)
        ss.close()
        return int((time.time() - t0) * 1000)
    except Exception:
        try: s.close()
        except Exception: pass
        return None

def build_cfg(nodes, base=23000):
    inb, outb, rules = [], [], []
    for i, n in enumerate(nodes):
        it, ot = 'in%d' % i, 'out%d' % i
        inb.append({'tag': it, 'listen': '127.0.0.1', 'port': base + i, 'protocol': 'http'})
        st = {'network': n['net'], 'security': 'none'}
        if n['security'] in ('tls', 'reality'):
            st['security'] = n['security']
            if n['security'] == 'tls':
                st['tlsSettings'] = {'serverName': n['sni'], 'fingerprint': n['fp'], 'allowInsecure': True}
            else:
                st['realitySettings'] = {'serverName': n['sni'], 'fingerprint': n['fp'],
                                         'publicKey': n['pbk'], 'shortId': n['sid'], 'spiderX': '/'}
        if n['net'] == 'ws':
            st['wsSettings'] = {'path': n['path'], 'headers': {'Host': n['host_hdr'] or n['sni']}}
        elif n['net'] == 'grpc':
            st['grpcSettings'] = {'serviceName': n['path'].lstrip('/')}
        outb.append({'tag': ot, 'protocol': 'vless', 'settings': {'vnext': [{
            'address': n['host'], 'port': n['port'],
            'users': [{'id': n['uuid'], 'encryption': 'none', 'flow': n['flow']}]}]},
            'streamSettings': st})
        rules.append({'type': 'field', 'inboundTag': [it], 'outboundTag': ot})
    outb.append({'tag': 'block', 'protocol': 'blackhole'})
    return {'log': {'loglevel': 'error'}, 'inbounds': inb, 'outbounds': outb,
            'routing': {'domainStrategy': 'AsIs', 'rules': rules}}

def http204(port, timeout=9.0):
    t0 = time.time()
    op = urllib.request.build_opener(urllib.request.ProxyHandler({'http': 'http://127.0.0.1:%d' % port}))
    try:
        r = op.open('http://cp.cloudflare.com/generate_204', timeout=timeout)
        code = r.getcode()
        r.read(64)
        if code == 204:
            return int((time.time() - t0) * 1000)
        return None
    except Exception:
        return None

def speed(port, timeout=25):
    best = 0
    for _ in range(2):
        cmd = ['curl', '-s', '-o', 'NUL', '-x', 'http://127.0.0.1:%d' % port,
               '-A', 'Mozilla/5.0', '--max-time', str(timeout), '-w', '%{size_download} %{time_total}',
               'https://speed.cloudflare.com/__down?bytes=1048576']
        try:
            out = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 5).stdout.split()
            n, dt = float(out[0]), max(float(out[1]), 0.001)
            if n >= 8000:
                best = max(best, int(n / 1024 / dt))
        except Exception:
            pass
        if best:
            break
    return best

def parse_hy2(link):
    try:
        body = link.split('://', 1)[1]
        tag = ''
        if '#' in body:
            body, tag = body.split('#', 1)
        body = body.split('?', 1)[0]
        auth, hp = body.rsplit('@', 1)
        host, port = hp.rsplit(':', 1)
        q = {}
        if '?' in link:
            for kv in link.split('?', 1)[1].split('#', 1)[0].split('&'):
                if '=' in kv:
                    k, v = kv.split('=', 1)
                    q[k.lower()] = urllib.parse.unquote(v)
        sni = q.get('sni') or q.get('peer') or host
        n = {'host': host, 'port': int(port), 'pw': urllib.parse.unquote(auth),
             'sni': sni, 'insecure': q.get('insecure', '1') not in ('0', 'false'),
             'obfs': q.get('obfs', ''), 'obfs_pw': q.get('obfs-password', ''),
             'tag': urllib.parse.unquote(tag) or ('%s:%s' % (host, port)),
             'link': link, 'security': 'hy2', 'net': 'quic',
             'key': '%s@%s:%s' % (auth, host, port)}
        return n
    except Exception:
        return None

def sb_cfg(nodes, base=25000):
    inb, outb, rules = [], [], []
    for i, n in enumerate(nodes):
        it, ot = 'sin%d' % i, 'sout%d' % i
        inb.append({'type': 'http', 'tag': it, 'listen': '127.0.0.1', 'listen_port': base + i})
        tls = {'enabled': True, 'server_name': n['sni'], 'insecure': True, 'alpn': ['h3']}
        ob = {'type': 'hysteria2', 'tag': ot, 'server': n['host'], 'server_port': n['port'],
              'password': n['pw'], 'tls': tls}
        if n['obfs']:
            ob['obfs'] = {'type': n['obfs'], 'password': n['obfs_pw']}
        outb.append(ob)
        rules.append({'inbound': [it], 'outbound': ot})
    outb.append({'type': 'direct', 'tag': 'direct'})
    return {'log': {'level': 'error'}, 'inbounds': inb, 'outbounds': outb, 'route': {'rules': rules}}

def test_node(proc, n, port):
    ms = http204(port)
    if ms is None:
        return None
    n['ms'] = ms
    n['kbps'] = speed(port)
    return n

def main():
    stats = {'sources': {}, 'mirror': {}, 'total_links': 0, 'vless': 0, 'uniq': 0,
             'tls_alive': 0, 'working': 0}
    pool, seen = [], set()
    pool2, seen2 = [], set()
    def _grab(item):
        name, urls = item
        try:
            txt, used = fetch_any(urls)
            return name, used.split('//')[1].split('/')[0], txt
        except Exception as e:
            return name, 'ERR %s' % str(e)[:30], ''
    with ThreadPoolExecutor(max_workers=10) as ex:
        grabbed = list(ex.map(_grab, SOURCES))
    for name, mir, txt in grabbed:
        stats['mirror'][name] = mir
        if not txt:
            stats['sources'][name] = 0
            continue
        links = LINK_RE.findall(unb64(txt))
        stats['sources'][name] = len(links)
        for l in links:
            stats['total_links'] += 1
            if l.lower().startswith('hysteria2://') or l.lower().startswith('hy2://'):
                h = parse_hy2(l)
                if h and h['key'] not in seen2:
                    seen2.add(h['key'])
                    pool2.append(h)
                continue
            if not l.lower().startswith('vless://'):
                continue
            stats['vless'] += 1
            n = parse_vless(l)
            if not n:
                continue
            k = dedupe_key(n)
            if k in seen:
                continue
            seen.add(k)
            pool.append(n)
    stats['uniq'] = len(pool)
    print('sources', stats['sources'])
    print('mirror', stats['mirror'])
    print('total', stats['total_links'], 'vless', stats['vless'], 'uniq', len(pool))

    with ThreadPoolExecutor(max_workers=40) as ex:
        res = list(ex.map(lambda n: (n, tcp_tls(n)), pool))
    alive = []
    for n, ms in res:
        if ms is None:
            continue
        n['tls_ms'] = ms
        alive.append(n)
    stats['tls_alive'] = len(alive)
    print('tls_alive', len(alive))
    if not alive or not XRAY:
        print('STOP: alive=%d xray=%s' % (len(alive), XRAY)); return

    alive.sort(key=lambda n: n['tls_ms'])
    def _ok(n):
        net = (n['net'] or 'tcp').lower()
        if net in ('tcp', ''):
            net = 'raw'
        if net not in ('raw', 'ws', 'grpc'):
            return False
        if n['security'] == 'reality' and (net != 'raw' or not n['pbk']):
            return False
        n['net'] = net
        return True
    alive = [n for n in alive if _ok(n)]
    print('testable', len(alive))
    alive = alive[:140]
    cfg = build_cfg(alive)
    with open(OUT_CFG, 'w', encoding='utf-8') as f:
        json.dump(cfg, f)
    p = subprocess.Popen([XRAY, 'run', '-c', OUT_CFG],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        ready = False
        for _ in range(200):
            try:
                s = socket.create_connection(('127.0.0.1', 23000), timeout=1); s.close()
                ready = True; break
            except Exception:
                time.sleep(0.25)
        if not ready:
            print('XRAY NOT READY'); return
        time.sleep(0.8)
        with ThreadPoolExecutor(max_workers=40) as ex:
            lat = list(ex.map(lambda i: http204(23000 + i), range(len(alive))))
    finally:
        p.terminate()
        try: p.wait(timeout=5)
        except Exception: p.kill()

    work = []
    for i, (n, ms) in enumerate(zip(alive, lat)):
        if ms is None:
            continue
        n['ms'] = ms
        n['port_in'] = 23000 + i
        work.append(n)
    work.sort(key=lambda n: n['ms'])
    if not work:
        print('NO WORKING'); return
    with ThreadPoolExecutor(max_workers=16) as ex:
        spd = list(ex.map(lambda n: speed(n['port_in']), work))
    for n, kbps in zip(work, spd):
        n['kbps'] = kbps
    work = [n for n in work if n['kbps'] >= 4]
    work.sort(key=lambda n: -n['kbps'])
    stats['working'] = len(work)
    print('working', len(work), 'tested', len(alive), 'speed', [(w['kbps'], w['ms']) for w in work[:6]])
    if not work:
        print('NO WORKING'); return

    stats['hy2'] = len(pool2)
    print('hy2 pool', len(pool2), 'sb', SB)
    if pool2 and SB:
        hc = pool2[:40]
        cfg2 = OUT_SB
        with open(cfg2, 'w', encoding='utf-8') as f:
            json.dump(sb_cfg(hc), f)
        sp = subprocess.Popen([SB, 'run', '-c', cfg2],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            ok = False
            for _ in range(80):
                try:
                    s = socket.create_connection(('127.0.0.1', 25000), timeout=1); s.close()
                    ok = True; break
                except Exception:
                    time.sleep(0.25)
            if ok:
                time.sleep(0.8)
                with ThreadPoolExecutor(max_workers=20) as ex:
                    res = list(ex.map(lambda i: test_node(sp, hc[i], 25000 + i), range(len(hc))))
                got = [r for r in res if r]
                got.sort(key=lambda n: -n['kbps'])
                print('hy2 working', len(got), 'top', [(g['kbps'], g['ms']) for g in got[:5]])
                work = got + work
                work.sort(key=lambda n: -n.get('kbps', 0))
            else:
                print('SB NOT READY')
        finally:
            sp.terminate()
            try:
                sp.wait(timeout=5)
            except Exception:
                sp.kill()

    top = work[:30]
    plain = '\n'.join(n['link'] for n in top) + '\n'
    with open(OUT_PLAIN, 'w', encoding='utf-8', newline='\n') as f:
        f.write(plain)
    with open(OUT_SUB, 'wb') as f:
        f.write(base64.b64encode(plain.encode('utf-8')))
    rep = {'ts': time.strftime('%Y-%m-%d %H:%M:%S'), 'stats': stats,
           'nodes': [{'kbps': n['kbps'], 'ms': n['ms'], 'tls_ms': n['tls_ms'], 'host': n['host'], 'port': n['port'],
                      'sni': n['sni'], 'net': n['net'], 'security': n['security'], 'tag': n['tag']}
                     for n in top]}
    with open(OUT_REP, 'w', encoding='utf-8', newline='\n') as f:
        json.dump(rep, f, ensure_ascii=False, indent=1)
    print('WROTE', OUT_SUB, os.path.getsize(OUT_SUB), '|', OUT_PLAIN, os.path.getsize(OUT_PLAIN), '|', OUT_REP)

main()
