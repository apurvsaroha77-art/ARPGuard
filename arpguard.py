#!/usr/bin/env python3
"""ARPGuard (minimal).  sudo python3 arpguard.py learn | check | watch | serve"""
import json, os, re, subprocess, sys, time
from http.server import BaseHTTPRequestHandler, HTTPServer

D = os.path.dirname(os.path.abspath(__file__))
BASE, LOG = D + "/baseline.json", D + "/incidents.log"


def run(*cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True).stdout
    except OSError:  # tool not installed
        return ""


def neigh():  # current ARP table -> {ip: (mac, interface)}
    return {i: (m.lower(), d) for i, d, m in re.findall(r"^(\S+) dev (\S+) lladdr (\S+)", run("ip", "-4", "neigh"), re.M)}


def learn():  # save the trusted IP->MAC table (do this on a clean network)
    json.dump({ip: mac for ip, (mac, _) in neigh().items()}, open(BASE, "w"), indent=1)
    print("baseline saved")


def check():  # compare with baseline; on mismatch: restore, block attacker, log
    base = json.load(open(BASE))
    for ip, (mac, dev) in neigh().items():
        if ip in base and base[ip] != mac:
            run("ip", "neigh", "replace", ip, "lladdr", base[ip], "dev", dev, "nud", "permanent")  # restore + pin
            run("arptables", "-A", "INPUT", "--source-mac", mac, "-j", "DROP")                      # block attacker
            run("iptables", "-A", "INPUT", "-m", "mac", "--mac-source", mac, "-j", "DROP")
            ev = dict(t=time.time(), time=time.strftime("%H:%M:%S"), ip=ip, trusted=base[ip], attacker=mac,
                      action="restored real MAC + blocked attacker")
            open(LOG, "a").write(json.dumps(ev) + "\n")
            print("ALERT:", ev)


def status():
    try: base = json.load(open(BASE))
    except OSError: base = {}
    try: inc = [json.loads(l) for l in open(LOG)][-20:][::-1]
    except OSError: inc = []
    alert = bool(inc) and time.time() - inc[0]["t"] < 30
    return dict(alert=alert, hosts=[dict(ip=i, mac=m, trusted=base.get(i)) for i, (m, _) in neigh().items()], incidents=inc)


class H(BaseHTTPRequestHandler):
    def do_GET(self):
        api = self.path == "/api/status"
        body = json.dumps(status()).encode() if api else open(D + "/index.html", "rb").read()
        self.send_response(200); self.send_header("Content-Type", "application/json" if api else "text/html")
        self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "learn": learn()
    elif cmd == "check": check()
    elif cmd == "watch":
        while True: check(); time.sleep(5)
    elif cmd == "serve":
        print("dashboard: http://127.0.0.1:8080"); HTTPServer(("127.0.0.1", 8080), H).serve_forever()
    else: print(__doc__)
