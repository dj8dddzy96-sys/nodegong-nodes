# -*- coding: utf-8 -*-
import base64, datetime, glob, json, os, re, socket, ssl, subprocess, sys, time, urllib.parse, urllib.request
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

_D0 = datetime.date.today()
_DYN = []
for _k in range(3):
    _d = _D0 - datetime.timedelta(days=_k)
    _DYN.append(('flc%d' % _k, ['https://node.freeclashnode.com/uploads/%s/%s/0-%s.txt' % (
        _d.strftime('%Y'), _d.strftime('%m'), _d.strftime('%Y%m%d'))]))

SOURCES = [
    ('pawdroid', gh_urls('Pawdroid/Free-servers', 'main', 'sub')),
    ('ripao', gh_urls('ripaojiedian/freenode', 'main', 'sub')),
    ('nomorewalls', gh_urls('peasoft/NoMoreWalls', 'master', 'list.txt')),
    ('ermaozi', gh_urls('ermaozi01/free_clash_vpn', 'main', 'subscribe/v2ray.txt')),
    ('pmsub', ['https://sub.pmsub.me/base64']),
    ('aliilapro', gh_urls('ALIILAPRO/v2rayNG-Config', 'main', 'server.txt')),
    ('mahdibland', gh_urls('mahdibland/V2RayAggregator', 'master', 'Eternity.txt')),
    ('mhditaheri', gh_urls('MhdiTaheri/V2rayCollector', 'main', 'sub/mix')),
    ('w177', gh_urls('w1770946466/Auto_proxy', 'main', 'Long_term_subscription_num')),
]
SB = os.environ.get('SB_BIN') or None
if not SB:
    for c in glob.glob(WORK + '/_sb2/*/sing-box.exe') + glob.glob(WORK + '/_sb/*/sing-box.exe'):
        SB = c
        break
UA = {'User-Agent': 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) Karing/1.2.26'}
# ponytail: 系统代理注册表里挂着已死的 127.0.0.1:7890，urllib 会自动读它 → 全源 URLError/Timeout；显式清空
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))

SOURCES = _DYN + SOURCES

def fetch_any(urls):
    last = ''
    _t0 = time.time()
    for u in urls:
        for _try in range(2):
            if time.time() - _t0 > 45:
                raise RuntimeError(last or 'DEADLINE')
            try:
                req = urllib.request.Request(u, headers=UA)
                with _OPENER.open(req, timeout=12) as r:
                    t = r.read().decode('utf-8', 'replace')
                if t and len(t.strip()) > 20:
                    return t, u
                last = 'EMPTY'
                break
            except Exception as e:
                last = e.__class__.__name__
                time.sleep(1.2)
    raise RuntimeError(last or 'FAIL')

def unb64(t):
    if '://' in t:
        return t
    s = ''.join(t.split())
    pad = '=' * (-len(s) % 4)
    try:
        return base64.b64decode(s + pad).decode('utf-8', 'replace')
    except Exception:
        return s

LINK_RE = re.compile(r'(?:hysteria2|hy2|vless|vmess|trojan|ss)://[^\s\'"<>\\]+')

def b64d(t):
    s = ''.join(t.split())
    s += '=' * (-len(s) % 4)
    try:
        return base64.urlsafe_b64decode(s).decode('utf-8', 'replace')
    except Exception:
        try:
            return base64.b64decode(s).decode('utf-8', 'replace')
        except Exception:
            return ''

def _stream_params(n, q):
    g = lambda k, d='': (q.get(k) or [d])[0]
    n['sni'] = g('sni') or g('peer') or n['host']
    n['fp'] = g('fp') or 'chrome'
    n['net'] = (g('type') or g('net') or 'tcp').lower()
    n['path'] = g('path') or g('serviceName') or '/'
    n['host_hdr'] = g('host') or ''
    n['pbk'] = g('pbk')
    n['sid'] = g('sid')
    return n

def parse_vmess(link):
    try:
        body = link.split('://', 1)[1]
        tag = ''
        if '#' in body:
            body, tag = body.split('#', 1)
        j = json.loads(unb64(body.split('?', 1)[0]))
        host = (j.get('add') or '').strip()
        uid = (j.get('id') or '').strip()
        if not host or not uid:
            return None
        port = int(str(j.get('port') or 443).strip() or 443)
        net = (j.get('net') or 'tcp').lower()
        tls = (j.get('tls') or '').lower()
        return {'link': link, 'proto': 'vmess', 'uuid': uid,
                'aid': int(str(j.get('aid') or 0).strip() or 0),
                'scy': ((j.get('scy') or 'auto').lower()
                        if (j.get('scy') or 'auto').lower() in VMESS_SCY else 'auto'),
                'host': host, 'port': port,
                'security': 'tls' if tls in ('tls', 'reality') else 'none',
                'net': net, 'sni': (j.get('sni') or j.get('host') or host),
                'fp': (j.get('fp') or 'chrome'), 'path': (j.get('path') or '/'),
                'host_hdr': (j.get('host') or ''), 'flow': '',
                'pbk': '', 'sid': '', 'tag': urllib.parse.unquote(tag)}
    except Exception:
        return None

def parse_trojan(link):
    try:
        u = urllib.parse.urlsplit(link)
        q = urllib.parse.parse_qs(u.query)
        host = u.hostname or ''
        pw = urllib.parse.unquote(u.username or '')
        if not host or not pw:
            return None
        n = {'link': link, 'proto': 'trojan', 'pw': pw, 'uuid': '',
             'host': host, 'port': int(u.port or 443), 'flow': '',
             'security': ((q.get('security') or ['tls'])[0] or 'tls').lower(),
             'tag': urllib.parse.unquote(u.fragment or '')}
        return _stream_params(n, q)
    except Exception:
        return None

SS_METHODS = frozenset(('none', 'plain', 'aes-128-gcm', 'aes-256-gcm',
                         'chacha20-poly1305', 'chacha20-ietf-poly1305'))
VMESS_SCY = frozenset(('auto', 'aes-128-gcm', 'chacha20-poly1305', 'none', 'zero'))

def parse_ss(link):
    try:
        body = link.split('://', 1)[1]
        tag = ''
        if '#' in body:
            body, tag = body.split('#', 1)
        body = body.split('?', 1)[0]
        if '@' in body:
            userinfo, hp = body.rsplit('@', 1)
            ui = userinfo if ':' in urllib.parse.unquote(userinfo) else b64d(userinfo)
            host, port = hp.rsplit(':', 1)
        else:
            dec = b64d(body)
            if '@' not in dec:
                return None
            ui, hp = dec.rsplit('@', 1)
            host, port = hp.rsplit(':', 1)
        ui = urllib.parse.unquote(ui)
        if ':' not in ui:
            return None
        method, pw = ui.split(':', 1)
        method = method.strip().lower()
        if method not in SS_METHODS:
            return None
        return {'link': link, 'proto': 'ss', 'method': method,
                'pw': pw, 'uuid': '', 'host': host, 'port': int(port),
                'security': 'none', 'net': 'raw', 'sni': host, 'fp': '',
                'path': '/', 'host_hdr': '', 'flow': '', 'pbk': '', 'sid': '',
                'tag': urllib.parse.unquote(tag)}
    except Exception:
        return None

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
        return {'link': link, 'proto': 'vless', 'uuid': uid, 'host': host, 'port': int(port),
                'sni': g('sni') or g('peer') or host, 'fp': g('fp') or 'chrome',
                'net': (g('type') or 'tcp').lower(), 'path': g('path') or '/',
                'host_hdr': g('host') or '', 'flow': g('flow') or '',
                'security': (g('security') or 'tls').lower(),
                'pbk': g('pbk'), 'sid': g('sid'),
                'tag': urllib.parse.unquote(u.fragment or '')}
    except Exception:
        return None

def dedupe_key(n):
    ident = n.get('uuid') or n.get('pw') or ''
    return '%s:%s@%s:%d?%s' % (n.get('proto', 'vless'), ident, n['host'].lower(), n['port'],
                               (n.get('sni') or '').lower())

def tcp_tls(n, timeout=4.0):
    t0 = time.time()
    try:
        s = socket.create_connection((n['host'], n['port']), timeout=timeout)
    except Exception:
        return None
    if (n.get('security') or 'tls') not in ('tls', 'reality'):
        try: s.close()
        except Exception: pass
        return int((time.time() - t0) * 1000)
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

def make_out(n, st, tag):
    pr = n.get('proto', 'vless')
    if pr == 'vmess':
        return {'tag': tag, 'protocol': 'vmess', 'settings': {'vnext': [{
            'address': n['host'], 'port': n['port'],
            'users': [{'id': n['uuid'], 'alterId': n.get('aid', 0),
                       'security': n.get('scy') or 'auto'}]}]},
            'streamSettings': st}
    if pr == 'trojan':
        return {'tag': tag, 'protocol': 'trojan', 'settings': {'servers': [{
            'address': n['host'], 'port': n['port'], 'password': n['pw']}]},
            'streamSettings': st}
    if pr == 'ss':
        return {'tag': tag, 'protocol': 'shadowsocks', 'settings': {'servers': [{
            'address': n['host'], 'port': n['port'],
            'method': n['method'], 'password': n['pw']}]}}
    return {'tag': tag, 'protocol': 'vless', 'settings': {'vnext': [{
        'address': n['host'], 'port': n['port'],
        'users': [{'id': n['uuid'], 'encryption': 'none', 'flow': n.get('flow', '')}]}]},
        'streamSettings': st}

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
        if n['net'] == 'httpupgrade':
            st['httpupgradeSettings'] = {'path': n['path'], 'host': n['host_hdr'] or n['sni']}
        if n['net'] == 'ws':
            st['wsSettings'] = {'path': n['path'], 'headers': {'Host': n['host_hdr'] or n['sni']}}
        elif n['net'] == 'grpc':
            st['grpcSettings'] = {'serviceName': n['path'].lstrip('/')}
        outb.append(make_out(n, st, ot))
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
    try:
        sys.stdout = open(WORK + '/_refresh_out.txt', 'w', encoding='utf-8', buffering=1)
    except Exception:
        pass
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
            pr = l.split('://', 1)[0].lower()
            fn = {'vless': parse_vless, 'vmess': parse_vmess,
                  'trojan': parse_trojan, 'ss': parse_ss}.get(pr)
            if not fn:
                continue
            stats[pr] = stats.get(pr, 0) + 1
            n = fn(l)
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
    print('total', stats['total_links'], 'vless', stats.get('vless', 0), 'vmess', stats.get('vmess', 0),
          'trojan', stats.get('trojan', 0), 'ss', stats.get('ss', 0), 'uniq', len(pool))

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

    def _score(n):
        s = 0
        if n['port'] in (443, 8443, 2053, 2083, 2087, 2096):
            s -= 100
        if n.get('security') in ('tls', 'reality'):
            s -= 60
        s += {'vless': 0, 'ss': 10, 'trojan': 15, 'vmess': 25}.get(n.get('proto'), 40)
        return s
    alive = [n for n in alive
             if not (n['port'] == 80 and n.get('security') not in ('tls', 'reality'))]
    alive.sort(key=lambda n: (_score(n), n['tls_ms']))
    print('after-quality', len(alive))
    def _ok(n):
        if n.get('proto') == 'ss':
            n['net'] = 'raw'
            return bool(n.get('method') and n.get('pw'))
        net = (n['net'] or 'tcp').lower()
        if net in ('tcp', ''):
            net = 'raw'
        if net not in ('raw', 'ws', 'grpc', 'httpupgrade'):
            return False
        if n['security'] == 'reality' and (net != 'raw' or not n['pbk']):
            return False
        n['net'] = net
        return True
    alive = [n for n in alive if _ok(n)]
    print('testable', len(alive))
    alive = alive[:1300]
    BATCH = 200
    work = []
    for s0 in range(0, len(alive), BATCH):
        chunk = alive[s0:s0 + BATCH]
        cfg = build_cfg(chunk)
        with open(OUT_CFG, 'w', encoding='utf-8') as f:
            json.dump(cfg, f)
        xlog = open(OUT_CFG + '.err.log', 'w', encoding='utf-8', errors='replace')
        p = subprocess.Popen([XRAY, 'run', '-c', OUT_CFG],
                             stdout=subprocess.DEVNULL, stderr=xlog)
        try:
            ready = False
            for _ in range(200):
                try:
                    s_ = socket.create_connection(('127.0.0.1', 23000), timeout=1)
                    s_.close(); ready = True; break
                except Exception:
                    time.sleep(0.25)
            if not ready:
                xlog.flush()
                print('XRAY NOT READY at', s0)
                continue
            time.sleep(0.8)
            with ThreadPoolExecutor(max_workers=40) as ex:
                lat = list(ex.map(lambda i: http204(23000 + i), range(len(chunk))))
            for i, (n, ms) in enumerate(zip(chunk, lat)):
                if ms is None:
                    continue
                n['ms'] = ms
                n['port_in'] = 23000 + i
                work.append(n)
            print('batch %d/%d hits %d' % (s0, len(alive), len(work)))
        finally:
            p.terminate()
            try: p.wait(timeout=5)
            except Exception: p.kill()
            xlog.close()
    work.sort(key=lambda n: n['ms'])
    if not work:
        print('NO WORKING'); return
    with ThreadPoolExecutor(max_workers=16) as ex:
        spd = list(ex.map(lambda n: speed(n['port_in']), work))
    for n, kbps in zip(work, spd):
        n['kbps'] = kbps
    work = [n for n in work if n['kbps'] >= 1]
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

if __name__ == '__main__':
    main()
