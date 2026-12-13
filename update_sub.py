# -*- coding: utf-8 -*-
"""
Leo hourly cloud updater v2 (GitHub Actions, free).
Real tunnel test: for each config it spawns xray and measures actual latency
and a short download, keeping only configs that genuinely work.
Writes sub.txt (base64 subscription). Standard library only.
Expects the xray binary at ./xray (the workflow downloads it first).
"""
import os, re, json, time, socket, base64, subprocess, urllib.parse, urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed

XRAY = os.environ.get("XRAY", "./xray")
PING = "https://www.google.com/generate_204"
SPEED = "https://cachefly.cachefly.net/50mb.test"

SOURCES = [
    "https://raw.githubusercontent.com/Alirewa/V2ray-Configs/main/config.txt",
    "https://raw.githubusercontent.com/Alirewa/V2ray-Configs/main/sub1.txt",
    "https://raw.githubusercontent.com/freefq/free/master/v2",
]

def _b64(s):
    s = s.strip().replace("-", "+").replace("_", "/")
    return base64.b64decode(s + "=" * (-len(s) % 4))

def parse_vmess(line):
    o = json.loads(_b64(line[8:]))
    add = o.get("add", ""); port = int(o.get("port", 443)); net = o.get("net", "tcp")
    tls = "tls" if o.get("tls") == "tls" else "none"
    ob = {"protocol": "vmess", "settings": {"vnext": [{"address": add, "port": port,
         "users": [{"id": o.get("id", ""), "alterId": int(o.get("aid", 0) or 0), "security": o.get("scy", "auto") or "auto"}]}]}}
    st = {"network": net, "security": tls}
    if tls == "tls": st["tlsSettings"] = {"serverName": o.get("sni") or o.get("host") or "", "fingerprint": o.get("fp") or "chrome"}
    if net == "ws": st["wsSettings"] = {"path": o.get("path", "/") or "/", "headers": ({"Host": o["host"]} if o.get("host") else {})}
    if net == "grpc": st["grpcSettings"] = {"serviceName": o.get("path", "") or ""}
    if net == "tcp": st["tcpSettings"] = {"header": {"type": o.get("type", "none")}}
    ob["streamSettings"] = st
    return ob

def parse_vless(line):
    m = re.match(r"vless://([^@]+)@([^:/?#]+):(\d+)([?#].*)?$", line)
    if not m: return None
    uid, host, port, rest = m.group(1), m.group(2), int(m.group(3)), m.group(4) or ""
    qs, _, _ = rest.partition("#")
    p = urllib.parse.parse_qs(qs.lstrip("?")); g = lambda k, d="": p.get(k, [d])[0]
    users = {"id": uid, "encryption": g("encryption", "none")}
    if g("flow"): users["flow"] = g("flow")
    ob = {"protocol": "vless", "settings": {"vnext": [{"address": host, "port": port, "users": [users]}]}}
    net = g("type", "tcp"); sec = g("security", "none"); st = {"network": net, "security": sec}
    if sec == "tls": st["tlsSettings"] = {"serverName": g("sni"), "fingerprint": g("fp") or "chrome"}
    if sec == "reality": st["realitySettings"] = {"publicKey": g("pbk"), "shortId": g("sid"), "serverName": g("sni"), "fingerprint": g("fp") or "chrome", "spiderX": g("spx", "/")}
    if net == "ws": st["wsSettings"] = {"path": g("path", "/") or "/", "headers": ({"Host": g("host")} if g("host") else {})}
    if net == "grpc": st["grpcSettings"] = {"serviceName": g("serviceName", g("path", ""))}
    if net == "xhttp": st["xhttpSettings"] = {"path": g("path", "/") or "/", "host": g("host"), "mode": g("mode", "auto")}
    ob["streamSettings"] = st
    return ob

def parse_trojan(line):
    m = re.match(r"trojan://([^@]+)@([^:/?#]+):(\d+)([?#].*)?$", line)
    if not m: return None
    pw, host, port, rest = m.group(1), m.group(2), int(m.group(3)), m.group(4) or ""
    qs, _, _ = rest.partition("#")
    p = urllib.parse.parse_qs(qs.lstrip("?")); g = lambda k, d="": p.get(k, [d])[0]
    net = g("type", "tcp")
    st = {"network": net, "security": "tls", "tlsSettings": {"serverName": g("sni") or host, "fingerprint": g("fp") or "chrome"}}
    if net == "ws": st["wsSettings"] = {"path": g("path", "/") or "/", "headers": {}}
    return {"protocol": "trojan", "settings": {"servers": [{"password": pw}]}, "streamSettings": st}

def parse_ss(line):
    body = line[5:]
    if "@" in body:
        l, _, r = body.partition("@")
        try: cred = _b64(l).decode("utf-8", "replace")
        except Exception: cred = l
        meth, _, pw = cred.partition(":"); hp = r.split("#")[0].split("/")[0]
        h, _, pt = hp.rpartition(":")
    else:
        d = _b64(body).decode("utf-8", "replace"); main = d.split("#")[0]
        cred, _, hp = main.rpartition("@"); meth, _, pw = cred.partition(":"); h, _, pt = hp.rpartition(":")
    return {"protocol": "shadowsocks", "settings": {"servers": [{"address": h, "port": int(pt), "method": meth, "password": pw}]}, "streamSettings": {"network": "tcp"}}

def parse_link(line):
    low = line.lower()
    try:
        if low.startswith("vmess://"): return parse_vmess(line)
        if low.startswith("vless://"): return parse_vless(line)
        if low.startswith("trojan://"): return parse_trojan(line)
        if low.startswith("ss://"): return parse_ss(line)
    except Exception:
        return None
    return None

def fetch(u):
    r = urllib.request.Request(u, headers={"User-Agent": "Mozilla/5.0"})
    return urllib.request.urlopen(r, timeout=30).read().decode("utf-8", "replace")

def extract(t):
    s = t.strip()
    if not re.search(r"(vmess|vless|trojan|ss)://", s[:400]):
        try: s = base64.b64decode(re.sub(r"\s", "", s) + "=" * (-len(s) % 4)).decode("utf-8", "replace")
        except Exception: pass
    return [l.strip() for l in s.splitlines() if re.match(r"(vmess|vless|trojan|ss)://", l.strip(), re.I)]

def build_cfg(ob, port):
    return {"log": {"loglevel": "none"},
            "inbounds": [{"tag": "t", "port": port, "listen": "127.0.0.1", "protocol": "mixed", "settings": {"auth": "noauth", "udp": False}}],
            "outbounds": [ob, {"protocol": "freedom"}, {"protocol": "blackhole", "tag": "block"}],
            "dns": {"servers": ["https://8.8.8.8/dns-query", "https://1.1.1.1/dns-query"]}}

def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p

def wait_port(port, proc, t=8):
    d = time.time() + t
    while time.time() < d:
        if proc.poll() is not None: return False
        try: socket.create_connection(("127.0.0.1", port), timeout=0.3).close(); return True
        except OSError: time.sleep(0.15)
    return False

def opener(port):
    ph = urllib.request.ProxyHandler({"http": "http://127.0.0.1:%d" % port, "https": "http://127.0.0.1:%d" % port})
    return urllib.request.build_opener(ph)

def test_one(ob):
    port = free_port(); fn = "/tmp/c_%d.json" % port
    json.dump(build_cfg(ob, port), open(fn, "w"))
    try:
        proc = subprocess.Popen([XRAY, "run", "-c", fn], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except Exception:
        return None, None
    res = (None, None)
    try:
        if not wait_port(port, proc): return None, None
        op = opener(port)
        t0 = time.perf_counter()
        r = op.open(urllib.request.Request(PING, headers={"User-Agent": "Mozilla/5.0"}), timeout=8); r.read()
        delay = (time.perf_counter() - t0) * 1000
        t0 = time.perf_counter(); got = 0
        r = op.open(urllib.request.Request(SPEED, headers={"User-Agent": "Mozilla/5.0"}), timeout=6)
        while time.perf_counter() - t0 < 3:
            c = r.read(65536)
            if not c: break
            got += len(c)
        mbps = got * 8 / max(0.01, time.perf_counter() - t0) / 1e6
        res = (delay, mbps)
    except Exception:
        pass
    finally:
        try: proc.terminate(); proc.wait(2)
        except Exception:
            try: proc.kill()
            except Exception: pass
        try: os.remove(fn)
        except Exception: pass
    return res

def main():
    links = []
    for u in SOURCES:
        try: links += extract(fetch(u))
        except Exception as e: print("src fail", str(e)[:60])
    seen = set(); entries = []
    for ln in links:
        ob = parse_link(ln)
        if not ob: continue
        host = ""
        try:
            v = ob["settings"]
            if "vnext" in v: host = v["vnext"][0]["address"]
            elif "servers" in v: host = v["servers"][0].get("address", "")
        except Exception: pass
        key = (ob["protocol"], host, ln)
        if host in seen and False: continue
        seen.add(ln); entries.append((ln, ob, host))
    print("pool:", len(entries))

    scored = []
    with ThreadPoolExecutor(max_workers=32) as ex:
        futs = {ex.submit(test_one, ob): (ln, host) for ln, ob, host in entries}
        for fu in as_completed(futs):
            delay, mbps = fu.result()
            if delay is not None and mbps is not None and mbps > 0:
                scored.append({"line": futs[fu][0], "lat": delay, "speed": mbps})
    print("working (real tunnel):", len(scored))

    n = len(scored)
    by_speed = sorted(range(n), key=lambda i: -scored[i]["speed"])
    by_delay = sorted(range(n), key=lambda i: scored[i]["lat"])
    rank_s = {}; rank_d = {}
    for pos, i in enumerate(by_speed): rank_s[i] = pos
    for pos, i in enumerate(by_delay): rank_d[i] = pos
    for i, r in enumerate(scored):
        r["score"] = rank_s[i] + rank_d[i]
    scored.sort(key=lambda r: r["score"])
    win = scored[:10]

    raw = "\n".join(r["line"] for r in win) + "\n"
    b64 = base64.b64encode(raw.encode("utf-8")).decode()
    open("sub.txt", "w").write(b64)
    print("=== top 10 (combined speed + delay) ===")
    for i, r in enumerate(win, 1):
        print("%2d. %5.0fms  %6.2f Mbps  %s" % (i, r["lat"], r["speed"], r["line"][:48]))
    print("wrote sub.txt with", len(win), "links")

if __name__ == "__main__":
    main()
