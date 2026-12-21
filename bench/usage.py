#!/usr/bin/env python3
"""Banding CPU dan memori server+klien: ssh3 vs OpenSSH, di satu mesin lewat loopback.

Pemakaian (root, Linux): python3 usage.py LABEL=/path/ssh3 [LABEL=/path/ssh3 ...]
Semua server berjalan sementara di 127.0.0.1 dengan kunci sementara; layanan yang
sudah terpasang tidak disentuh.
"""
import os, shutil, signal, subprocess, sys, tempfile, time

TICK = os.sysconf("SC_CLK_TCK")
SESSIONS, IDLE_S, BULK = 10, 20, 500 * 1024 * 1024


def stat(pid):
    with open(f"/proc/{pid}/stat") as f:
        s = f.read()
    comm = s[s.index("(") + 1:s.rindex(")")]
    v = s[s.rindex(")") + 2:].split()
    return comm, int(v[1]), int(v[11]) + int(v[12]), int(v[13]) + int(v[14])


def tree(root, comm):
    """root dan turunannya yang nama prosesnya berawalan comm."""
    kids = {}
    for d in os.listdir("/proc"):
        if d.isdigit():
            try:
                c, pp, _, _ = stat(d)
                kids.setdefault(pp, []).append((int(d), c))
            except OSError:
                pass
    out, todo = [root], [root]
    while todo:
        for pid, c in kids.get(todo.pop(), []):
            todo.append(pid)
            if c.startswith(comm):
                out.append(pid)
    return out


def pss_kb(pids, field="Pss:"):
    total = 0
    for p in pids:
        try:
            with open(f"/proc/{p}/smaps_rollup") as f:
                total += sum(int(l.split()[1]) for l in f if l.startswith(field))
        except OSError:
            pass
    return total


def cpu_s(pids, children=False):
    total = 0
    for p in pids:
        try:
            _, _, own, reaped = stat(p)
            total += own + (reaped if children else 0)
        except OSError:
            pass
    return total / TICK


def run(argv, env):
    """Jalankan klien; kembalikan (detik, CPU detik, puncak RSS MB)."""
    t = time.time()
    p = subprocess.Popen(argv, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
    _, status, ru = os.wait4(p.pid, 0)
    p.returncode = status
    if status:
        sys.exit(f"gagal ({status}): {argv}")
    return time.time() - t, ru.ru_utime + ru.ru_stime, ru.ru_maxrss / 1024


def bench(label, server, client, comm, env):
    srv = subprocess.Popen(server, env=env, stdin=subprocess.DEVNULL,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(1.5)
        run(client + ["true"], env)
        time.sleep(1)
        idle = pss_kb(tree(srv.pid, comm))
        idle_anon = pss_kb(tree(srv.pid, comm), "Anonymous:")
        small = [run(client + ["true"], env) for _ in range(10)]

        sess = [subprocess.Popen(client + [f"sleep {IDLE_S + 15}"], env=env,
                                 stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
                for _ in range(SESSIONS)]
        time.sleep(8)
        pids = tree(srv.pid, comm)
        with_sess, cli_pss = pss_kb(pids), pss_kb([s.pid for s in sess])
        sess_anon = pss_kb(pids, "Anonymous:")
        cli_anon = pss_kb([s.pid for s in sess], "Anonymous:")
        a, b = cpu_s(pids), cpu_s([s.pid for s in sess])
        time.sleep(IDLE_S)
        idle_cpu = (cpu_s(pids) - a) / IDLE_S * 100
        idle_ccpu = (cpu_s([s.pid for s in sess]) - b) / IDLE_S * 100
        for s in sess:
            s.wait()

        time.sleep(1)
        before = cpu_s([srv.pid], children=True)
        secs, ccpu, rss = run(client + [f"head -c {BULK} /dev/zero"], env)
        time.sleep(1)
        scpu = cpu_s([srv.pid], children=True) - before

        print(f"== {label}")
        print(f"server diam, PSS MB                  {idle / 1024:8.1f}")
        print(f"server {SESSIONS} sesi diam, PSS MB           {with_sess / 1024:8.1f}")
        print(f"server diam, data (anonim) MB        {idle_anon / 1024:8.1f}")
        print(f"server {SESSIONS} sesi diam, data MB          {sess_anon / 1024:8.1f}")
        print(f"klien per sesi diam, data MB         {cli_anon / 1024 / SESSIONS:8.1f}")
        print(f"server CPU % (10 sesi diam)          {idle_cpu:8.2f}")
        print(f"klien CPU % (10 sesi diam)           {idle_ccpu:8.2f}")
        print(f"klien per sesi diam, PSS MB          {cli_pss / 1024 / SESSIONS:8.1f}")
        print(f"perintah 'true': ms                  {sum(x[0] for x in small) * 100:8.0f}")
        print(f"perintah 'true': CPU klien ms        {sum(x[1] for x in small) * 100:8.0f}")
        print(f"perintah 'true': puncak RSS klien MB {max(x[2] for x in small):8.1f}")
        print(f"unduh {BULK >> 20} MB: MB/s                 {(BULK >> 20) / secs:8.0f}")
        print(f"unduh: CPU server detik              {scpu:8.2f}")
        print(f"unduh: CPU klien detik               {ccpu:8.2f}")
        print(f"unduh: puncak RSS klien MB           {rss:8.1f}", flush=True)
    finally:
        srv.send_signal(signal.SIGTERM)
        srv.wait()


def main():
    d = tempfile.mkdtemp(prefix="ssh3bench")
    env = {"HOME": d, "PATH": os.environ["PATH"]}
    sh = lambda *a: subprocess.run(a, check=True, env=env, stdout=subprocess.DEVNULL)
    try:
        for port, arg in enumerate(sys.argv[1:], 22031):
            label, exe = arg.split("=", 1)
            k = f"{d}/{port}"
            sh(exe, "keygen", "-f", k + "h")
            sh(exe, "keygen", "-f", k + "u")
            bench(label, [exe, "server", "--listen", f"127.0.0.1:{port}", "--host-key", k + "h",
                          "--authorized-keys", k + "u.pub"],
                  [exe, "-3", "--accept-new", "--pins", k + "pins", "-i", k + "u", f"127.0.0.1:{port}"],
                  "ssh3", env)
        sh("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", f"{d}/h")
        sh("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", f"{d}/u")
        os.makedirs("/run/sshd", exist_ok=True)
        with open(f"{d}/sshd_config", "w") as f:
            f.write(f"Port 22030\nListenAddress 127.0.0.1\nHostKey {d}/h\nPidFile {d}/pid\n"
                    f"AuthorizedKeysFile {d}/u.pub\nStrictModes no\nPasswordAuthentication no\n"
                    "MaxStartups 100\nMaxSessions 100\n")
        bench("OpenSSH", ["/usr/sbin/sshd", "-D", "-f", f"{d}/sshd_config"],
              ["ssh", "-F", "/dev/null", "-p", "22030", "-i", f"{d}/u", "-o", "StrictHostKeyChecking=no",
               "-o", f"UserKnownHostsFile={d}/kh", "-o", "LogLevel=ERROR", "-o", "BatchMode=yes",
               "-o", "KexAlgorithms=sntrup761x25519-sha512@openssh.com", "root@127.0.0.1"],
              "sshd", env)
    finally:
        shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    main()
