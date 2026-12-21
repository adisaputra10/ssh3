#!/usr/bin/env python3
"""CPU dan memori per peran pada jalur relay: klien, relay, agent; pembandingnya ssh -J.

Pemakaian (root, Linux, satu folder dengan usage.py): python3 relay_usage.py /path/ssh3
Semua proses sementara di 127.0.0.1; layanan yang sudah terpasang tidak disentuh.
"""
import os, re, shutil, subprocess, sys, tempfile, time

from usage import BULK, IDLE_S, SESSIONS, cpu_s, pss_kb, run, tree


def start(argv, env, log):
    return subprocess.Popen(argv, env=env, stdin=subprocess.DEVNULL, stdout=open(log, "w"),
                            stderr=subprocess.STDOUT)


def wait_for(log, pattern):
    for _ in range(100):
        m = re.search(pattern, open(log).read())
        if m:
            return m.group(1)
        time.sleep(0.1)
    sys.exit(f"tidak muncul '{pattern}': {open(log).read()}")


def bench(label, client, env, hop, target, comm):
    """hop = proses perantara (relay / jump host), target = agent / sshd tujuan."""
    run(client + ["true"], env)
    time.sleep(1)
    print(f"== {label}")
    for name, p in (("relay", hop), ("agent", target)):
        pids = tree(p.pid, comm)
        print(f"{name:6} diam: PSS MB {pss_kb(pids) / 1024:6.1f}, data MB {pss_kb(pids, 'Anonymous:') / 1024:6.1f}")

    sess = [subprocess.Popen(client + [f"sleep {IDLE_S + 15}"], env=env,
                             stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL) for _ in range(SESSIONS)]
    time.sleep(10)
    groups = {"relay": tree(hop.pid, comm), "agent": tree(target.pid, comm)}
    # ssh -J menjalankan proses ssh kedua sebagai anak klien, jadi pohonnya ikut dihitung.
    groups["klien"] = [q for s in sess for q in tree(s.pid, "ssh")]
    before = {n: cpu_s(p) for n, p in groups.items()}
    time.sleep(IDLE_S)
    for n, p in groups.items():
        per = SESSIONS if n == "klien" else 1
        print(f"{n:6} {SESSIONS} sesi diam: data MB {pss_kb(p, 'Anonymous:') / 1024 / per:6.1f}"
              f"{' per sesi' if per > 1 else '         '}, CPU % {(cpu_s(p) - before[n]) / IDLE_S * 100:5.2f}")
    for s in sess:
        s.wait()

    time.sleep(1)
    before = {"relay": cpu_s([hop.pid], True), "agent": cpu_s([target.pid], True)}
    secs, ccpu, rss = run(client + [f"head -c {BULK} /dev/zero"], env)
    time.sleep(1)
    print(f"unduh {BULK >> 20} MB: {(BULK >> 20) / secs:.0f} MB/s")
    for n, p in (("relay", hop), ("agent", target)):
        print(f"{n:6} unduh: CPU detik {cpu_s([p.pid], True) - before[n]:6.2f}")
    print(f"klien  unduh: CPU detik {ccpu:6.2f}, puncak RSS MB {rss:.1f}", flush=True)


def main():
    exe = sys.argv[1]
    d = tempfile.mkdtemp(prefix="ssh3relay")
    env = {"HOME": d, "PATH": os.environ["PATH"]}
    sh = lambda *a: subprocess.run(a, check=True, env=env, stdout=subprocess.DEVNULL)
    procs = []
    try:
        sh(exe, "keygen", "-f", f"{d}/host")
        sh(exe, "keygen", "-f", f"{d}/user")
        cert = f"{d}/relay.pem"
        relay = start([exe, "relay", "--listen", "127.0.0.1:0", "--cert-out", cert, "--allow-any-agent"],
                      env, f"{d}/relay.log")
        procs.append(relay)
        addr = wait_for(f"{d}/relay.log", r"relay mendengar di udp/(\S+)")
        agent = start([exe, "agent", "--relay", addr, "--relay-ca", cert, "--host-key", f"{d}/host",
                       "--authorized-keys", f"{d}/user.pub"], env, f"{d}/agent.log")
        procs.append(agent)
        node = wait_for(f"{d}/agent.log", r"(d35-[a-z2-7]+)")
        time.sleep(1.5)
        bench("ssh3 lewat relay", [exe, "connect", "--accept-new", "--pins", f"{d}/pins", "-i", f"{d}/user",
                                   "--relay", addr, "--relay-ca", cert, node], env, relay, agent, "ssh3")

        sh("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", f"{d}/h")
        sh("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", f"{d}/u")
        os.makedirs("/run/sshd", exist_ok=True)
        daemons = []
        for port in (22040, 22041):
            with open(f"{d}/sshd{port}", "w") as f:
                f.write(f"Port {port}\nListenAddress 127.0.0.1\nHostKey {d}/h\nPidFile {d}/pid{port}\n"
                        f"AuthorizedKeysFile {d}/u.pub\nStrictModes no\nPasswordAuthentication no\n"
                        "MaxStartups 100\nMaxSessions 100\n")
            daemons.append(start(["/usr/sbin/sshd", "-D", "-e", "-f", f"{d}/sshd{port}"], env, f"{d}/log{port}"))
        procs += daemons
        time.sleep(1.5)
        with open(f"{d}/ssh_config", "w") as f:
            f.write(f"Host *\n User root\n IdentityFile {d}/u\n StrictHostKeyChecking no\n"
                    f" UserKnownHostsFile {d}/kh\n LogLevel ERROR\n BatchMode yes\n"
                    " KexAlgorithms sntrup761x25519-sha512@openssh.com\n"
                    "Host hop\n HostName 127.0.0.1\n Port 22040\n"
                    "Host target\n HostName 127.0.0.1\n Port 22041\n ProxyJump hop\n")
        # -J tidak meneruskan -F ke proses anak, jadi ProxyCommand ditulis lengkap.
        with open(f"{d}/ssh_config", "r+") as f:
            s = f.read().replace(" ProxyJump hop\n", f" ProxyCommand ssh -F {d}/ssh_config -W %h:%p hop\n")
            f.seek(0)
            f.write(s)
            f.truncate()
        bench("OpenSSH lewat jump host", ["ssh", "-F", f"{d}/ssh_config", "target"], env,
              daemons[0], daemons[1], "sshd")
    finally:
        for p in procs:
            p.terminate()
        shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    main()
