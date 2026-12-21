"""CPU dan memori per peran di satu laptop Windows + WSL: versi lama vs baru.

Relay di WSL, satu agent di WSL, satu agent di Windows, klien di Windows. Semua proses
sementara dengan kunci sementara; layanan ssh3 yang terpasang tidak disentuh.

Pemakaian: python laptop_wsl.py DIR
DIR berisi lama/{ssh3,ssh3.exe} dan baru/{ssh3,ssh3.exe}.
"""
import ctypes, json, os, re, shutil, subprocess, sys, time
from ctypes import wintypes

DISTRO, PORT, WSLDIR = "Ubuntu-24.04", 4470, "/tmp/s3lw"
SESSIONS, WINDOW = 10, 20
ROOT = os.path.abspath(sys.argv[1])


def wsl(script, **kw):
    return subprocess.run(["wsl.exe", "-d", DISTRO, "--", "sh"], input=script.encode(),
                          capture_output=True, timeout=120, check=True, **kw).stdout.decode()


def wslpath(p):
    return "/mnt/" + p[0].lower() + p[2:].replace("\\", "/")


def linux_sample(pattern):
    """(CPU detik, memori privat MB) proses WSL yang cocok dengan pattern."""
    out = wsl(f"""P=$(pgrep -o -f '{pattern}')
awk -v t=$(getconf CLK_TCK) '{{printf "%.2f ", ($14+$15)/t}}' /proc/$P/stat
awk '/^RssAnon/{{printf "%.1f\\n", $2/1024}}' /proc/$P/status
""")
    return tuple(float(x) for x in out.split())


class Counters(ctypes.Structure):
    _fields_ = [("cb", wintypes.DWORD), ("faults", wintypes.DWORD)] + [
        (n, ctypes.c_size_t) for n in ("peakws", "ws", "a", "b", "c", "d", "pf", "peakpf")]


def win_cpu_peak(p):
    """(CPU detik, puncak working set MB) dari handle proses, juga setelah proses selesai."""
    h = wintypes.HANDLE(int(p._handle))
    t = [wintypes.FILETIME() for _ in range(4)]
    ctypes.windll.kernel32.GetProcessTimes(h, *[ctypes.byref(x) for x in t])
    sec = sum((x.dwHighDateTime << 32 | x.dwLowDateTime) for x in t[2:]) / 1e7
    c = Counters(cb=ctypes.sizeof(Counters))
    ctypes.windll.psapi.GetProcessMemoryInfo(h, ctypes.byref(c), c.cb)
    return sec, c.peakws / 2**20


def win_private(pids):
    """Rata-rata working set privat (MB) beberapa proses."""
    q = ("Get-CimInstance Win32_PerfFormattedData_PerfProc_Process | "
         f"Where-Object {{ @({','.join(map(str, pids))}) -contains $_.IDProcess }} | "
         "ForEach-Object { $_.WorkingSetPrivate }")
    v = [int(x) for x in subprocess.run(["pwsh", "-NoProfile", "-Command", q], capture_output=True,
                                        text=True, timeout=60).stdout.split()]
    return sum(v) / len(v) / 2**20


def bench(label):
    d = os.path.join(ROOT, label)
    exe = os.path.join(d, "ssh3.exe")
    l = f"{WSLDIR}/{label}"
    wsl(f"""mkdir -p {l} && cp {wslpath(d)}/ssh3 {l}/ssh3 && chmod +x {l}/ssh3
{l}/ssh3 keygen -f {l}/host >/dev/null
""")
    for name in ("user", "host"):
        if not os.path.exists(f"{d}\\{name}"):
            subprocess.run([exe, "keygen", "-f", f"{d}\\{name}"], check=True, capture_output=True)
    wsl(f"cp {wslpath(d)}/user.pub {l}/auth\n")
    ip = wsl("ip -4 -o addr show eth0 | awk '{print $4}' | cut -d/ -f1\n").strip()
    addr = f"{ip}:{PORT}"
    procs = []

    def linux_daemon(args, log):
        p = subprocess.Popen(["wsl.exe", "-d", DISTRO, "--", "sh", "-c",
                              f"exec env HOME={l} {l}/ssh3 {args} > {l}/{log} 2>&1"])
        procs.append(p)
        for _ in range(60):
            time.sleep(0.5)
            out = wsl(f"cat {l}/{log} 2>/dev/null || true\n")
            if "d35-" in out or "relay mendengar" in out:
                return out
        sys.exit(f"{args}: {out}")

    try:
        linux_daemon(f"relay --listen {addr} --cert-out {l}/relay.pem --allow-any-agent", "relay.log")
        cert = f"{d}\\relay.pem"
        wsl(f"cp {l}/relay.pem {wslpath(d)}/relay.pem\n")
        out = linux_daemon(f"agent --relay {addr} --relay-ca {l}/relay.pem --host-key {l}/host "
                           f"--authorized-keys {l}/auth", "agent.log")
        nodes = {"wsl": re.search(r"d35-[a-z2-7]+", out).group()}
        log = open(f"{d}\\agent.log", "w")
        win_agent = subprocess.Popen([exe, "agent", "--relay", addr, "--relay-ca", cert, "--host-key", f"{d}\\host",
                                      "--authorized-keys", f"{d}\\user.pub"], stdout=log, stderr=log)
        procs.append(win_agent)
        for _ in range(60):
            time.sleep(0.5)
            m = re.search(r"d35-[a-z2-7]+", open(f"{d}\\agent.log").read())
            if m:
                break
        nodes["laptop"] = m.group()
        client = [exe, "connect", "--accept-new", "--pins", f"{d}\\pins.json", "-i", f"{d}\\user",
                  "--relay", addr, "--relay-ca", cert]
        for node in nodes.values():
            subprocess.run(client + [node, "echo ok"], check=True, capture_output=True, timeout=60)
        time.sleep(3)

        def sample(role):
            if role == "relay":
                return linux_sample(f"{l}/ssh3 relay")
            if role == "agent wsl":
                return linux_sample(f"{l}/ssh3 agent")
            return win_cpu_peak(win_agent)[0], win_private([win_agent.pid])

        def window(roles, key):
            before = {r: (sample(r)[0], time.time()) for r in roles}
            time.sleep(WINDOW)
            for r in roles:
                cpu, mem = sample(r)
                res[f"{key} {r}: CPU %"] = (cpu - before[r][0]) / (time.time() - before[r][1]) * 100
                res[f"{key} {r}: memori MB"] = mem

        res = {}
        window(["relay", "agent wsl", "agent laptop"], "diam")
        for node, idn in nodes.items():
            cmd = f"ping -n {WINDOW + 30} 127.0.0.1 >nul" if node == "laptop" else f"sleep {WINDOW + 30}"
            sess = [subprocess.Popen(client + [idn, cmd], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                     stderr=subprocess.DEVNULL) for _ in range(SESSIONS)]
            time.sleep(8)
            key = f"10 sesi ke {node}"
            res[f"{key} klien per sesi: memori MB"] = win_private([p.pid for p in sess])
            cpu0, t0 = sum(win_cpu_peak(p)[0] for p in sess), time.time()
            window(["relay", f"agent {node}"], key)
            res[f"{key} klien (total): CPU %"] = (sum(win_cpu_peak(p)[0] for p in sess) - cpu0) / (time.time() - t0) * 100
            res[f"{key} sesi gagal"] = sum(p.wait(timeout=120) != 0 for p in sess)

        big = f"{ROOT}\\big.bin"
        with open(big, "wb") as f:
            f.write(os.urandom(200 << 20))
        for node, idn in nodes.items():
            cmd = f"type {big}" if node == "laptop" else f"head -c {200 << 20} /dev/zero"
            roles = ["relay", f"agent {node}"]
            before = {r: sample(r)[0] for r in roles}
            t = time.time()
            p = subprocess.Popen(client + [idn, cmd], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                 stderr=subprocess.DEVNULL)
            got = 0
            while chunk := p.stdout.read(65536):
                got += len(chunk)
            p.wait()
            secs = time.time() - t
            key = f"unduh dari {node}"
            res[f"{key}: MB/s"] = got / 2**20 / secs
            res[f"{key}: utuh"] = int(got == 200 << 20 and p.returncode == 0)
            cpu, peak = win_cpu_peak(p)
            res[f"{key} klien: CPU detik"], res[f"{key} klien: puncak RAM MB"] = cpu, peak
            for r in roles:
                res[f"{key} {r}: CPU detik"] = sample(r)[0] - before[r]
        os.remove(big)
        return res
    finally:
        for p in procs:
            p.kill()
        wsl(f"pkill -f '{l}/ssh3' || true\n")


try:
    results = {label: bench(label) for label in ("lama", "baru")}
finally:
    wsl(f"rm -rf {WSLDIR}\n")
print(f"{'ukuran':52}{'lama':>10}{'baru':>10}")
for k in results["baru"]:
    print(f"{k:52}{results['lama'][k]:10.2f}{results['baru'][k]:10.2f}")
json.dump(results, open(os.path.join(ROOT, "hasil.json"), "w"), indent=1)
