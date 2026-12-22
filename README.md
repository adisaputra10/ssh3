# ssh3

SSH over QUIC with post-quantum key exchange, a relay, and agents. One Go binary for the client, server, relay, and
agent. Still compatible with SSH2: if a server does not answer SSH3, the connection automatically falls back to SSH2.

> **Status: pre-1.0 (0.1.x).** The composite cryptography (ML-DSA-65 + Ed25519) has not been reviewed by a cryptographer.
> Do not rely on it as your only security boundary before it is audited. See [Limitations](#limitations).

## Simulation: SSH3 vs SSH2

[![ssh3 vs SSH2 simulation: connection, PQC, relay, session resume, benchmark](docs/media/ssh3-vs-ssh2.gif)](docs/media/ssh3-vs-ssh2.mp4)

The 92-second preview above plays automatically without sound. The HD version **with sound** (Indonesian narration and
background music): [ssh3-vs-ssh2.mp4](docs/media/ssh3-vs-ssh2.mp4). It is an illustration, not a screen recording, and it
highlights SSH3's strengths; the full results are in the [benchmark](docs/BENCHMARK-ULANG-2026-12-20.md). Regenerate it with
`python docs/media/make_video.py`.

## Features

| | |
|---|---|
| **SSH2 interoperability** | `ssh3 USER@HOST` uses SSH3 (UDP 22) if the server answers, otherwise SSH2 (TCP 22). An SSH3 server also serves regular SSH2 clients. Only port 22 is opened. |
| **Post-quantum** | TLS 1.3 with X25519MLKEM768; composite ML-DSA-65 + Ed25519 identity; SSH2 offers `mlkem768x25519-sha256`. `ssh3 version` proves it with real operations. |
| **Relay and agent (access by name)** | An agent with no inbound port registers with the relay; clients connect with `ssh3 NAME`. Sessions are end-to-end encrypted, so the relay cannot read them. Similar to Teleport. |
| **Session resume** | Sessions stay alive when the connection drops and resume automatically. |
| **OIDC/SSO** | `ssh3 ca` issues a short-lived certificate after an OIDC login; `ssh3 login` uses the device flow or PKCE. |
| **Resource saving** | Resource profiles, memory limits, and compression adapt to conditions. |
| **Bulk commands** | `ssh3 run web*,db1 uptime` runs one command on many agents at once, with output labeled per node. |
| **Session log** | The relay can record the commands and shell screen of agents, and the client can keep its own record of every connection it makes. One file per day with retention, off by default. |
| **`user@host`** | Like `sshd`: a server running as root switches to the requested OS user (Linux/macOS). |

## Supported platforms

| Platform | Client | Server, relay, agent | Install method | Status |
|---|---|---|---|---|
| **Linux amd64** (Ubuntu/Debian) | yes | yes, with a systemd service | PPA, `.deb`, source | tested (Ubuntu 24.04, Alpine in Docker) |
| **Linux arm64** | yes | yes | `.deb`, source | built, not run yet |
| **Windows 10/11 amd64** | yes | yes (agent: shell without a PTY) | `.exe` installer, source | tested on Windows 11 |
| macOS (Intel/Apple Silicon) | yes | yes | source | builds, not tested |

`user@host` switches OS user only on Linux and macOS. On Windows the server runs as the user who started it.

## Install

### Windows (installer)

Requirements: Windows 10 or 11, 64-bit. **No admin rights needed**: it installs per user into
`%LOCALAPPDATA%\Programs\ssh3`.

1. Get `ssh3-setup-<version>-windows-amd64.exe`. There is no GitHub release yet, so build it yourself
   (needs [Go 1.27](https://go.dev/dl/)); the result is in the `dist\` folder:
   ```powershell
   git clone https://github.com/adisaputra10/ssh3.git
   cd ssh3
   powershell -File installer\build-windows.ps1 -Version 0.1.0
   ```
2. Run the installer by double-clicking it, or from PowerShell:
   ```powershell
   .\dist\ssh3-setup-0.1.0-windows-amd64.exe
   ```
   The installer is not signed, so Windows SmartScreen may show "Windows protected your PC".
   Click **More info**, then **Run anyway**.
3. The installer copies `ssh3.exe` and `ssh3-uninstall.exe`, adds the install folder to the user's PATH,
   and registers `ssh3` under **Settings > Apps**. If `%APPDATA%\ssh3\daemon.yaml` already exists, the installer asks
   whether to run `ssh3 daemon` automatically at login (the `ssh3-daemon` scheduled task, with no window).
4. **Open a new terminal** (so the PATH is picked up), then check:
   ```powershell
   ssh3 version
   ssh3 keygen
   ssh3 user@host
   ```

Installer options:

| Option | Effect |
|---|---|
| `--silent` (`-S`) | no questions |
| `--daemon yes\|no\|ask` | run `ssh3 daemon` at login (default `ask`) |
| `--dir D:\tools\ssh3` | install to another folder |
| `--no-path` | do not change the PATH |
| `--uninstall` | remove ssh3 |

Example of a silent install with an automatic agent:

```powershell
.\ssh3-setup-0.1.0-windows-amd64.exe --silent --daemon yes
```

Reinstalling over an older version is safe, even while `ssh3.exe` is running. **Uninstall**: Settings > Apps > ssh3, or
`ssh3-uninstall.exe --uninstall`. Config and keys in `%APPDATA%\ssh3` are not removed.

### Linux

**Ubuntu 24.04 (PPA)**

```bash
sudo add-apt-repository ppa:adisaputra10/ssh3
sudo apt install ssh3
```

**.deb package** (amd64, arm64):

```bash
sudo apt install ./ssh3_0.1.0_amd64.deb
```

The package installs `/usr/bin/ssh3` and the `ssh3.service` unit. The service is **not enabled automatically** and only
runs if `/etc/ssh3/config.yaml` exists (see [Server](#server)). `apt remove` does not delete `/etc/ssh3`.

### From source (all platforms)

Needs Go 1.27, because it uses `crypto/mldsa`:

```bash
go install github.com/adisaputra10/ssh3/cmd/ssh3@latest
# or from a clone:
go build -trimpath -o ssh3 ./cmd/ssh3                  # Windows: -o ssh3.exe
GOOS=linux GOARCH=arm64 go build -trimpath -o ssh3 ./cmd/ssh3   # cross-compile
```

Details on building the installer and the PPA: [installer/README.md](installer/README.md), [installer/ppa/README.md](installer/ppa/README.md).

## Usage

```bash
ssh3 keygen                      # once per computer: client identity in the config folder
ssh3 user@host                   # SSH3 if available, automatically SSH2 otherwise
ssh3 user@host uptime            # a single command
ssh3 version                     # PQC proof, locally
ssh3 version host                # PQC proof against a server
```

A new SSH3 host is confirmed once (its Device ID is pinned, similar to `known_hosts`). Part of `~/.ssh/config`
is read: `HostName`, `User`, `Port`, `IdentityFile`. OpenSSH keys and passwords still work for SSH2.

### Server

Copy [docs/examples/daemon.yaml](docs/examples/daemon.yaml) to `/etc/ssh3/config.yaml`, adjust it, then:

```bash
sudo ssh3 keygen -f /etc/ssh3/host
sudo systemctl enable --now ssh3        # or: ssh3 daemon --config /etc/ssh3/config.yaml
```

One YAML file selects the roles: `server`, `relay`, `agent` (keys are flag names, `enabled: false` turns a role off).
`authorized_keys` may contain both SSH3 keys and OpenSSH keys.

### Relay and agent

```yaml
# relay.example.com
relay:
  listen: 0.0.0.0:4433
  authority: relay.example.com:4433
  cert-out: relay.pem
  agents: agents        # lines: "d35-... name"
  clients: clients      # Device IDs allowed to run `ssh3 ls`

# machine behind NAT
agent:
  relay: relay.example.com:4433
  relay-ca: relay.pem
  name: web1
  host-key: agent-host
  authorized-keys: authorized_keys
```

```bash
ssh3 ls                  # list nodes, hostnames, and uptime
ssh3 user@web1           # by node name or agent hostname
```

#### Agent registration token

By default the relay only accepts agents whose Device ID is listed in `agents`. Add a token so an agent must also prove a
shared secret when it registers:

```bash
ssh3 token > relay.token     # random 256-bit token; on the relay: chmod 600 relay.token
```

```yaml
relay:
  token-file: relay.token     # one token per line; several tokens = rotation without downtime
agent:
  relay-token-file: relay.token   # copy the same file to the agent machine
```

(or `token: ...` on the relay and `relay-token: ...` on the agent; a token must be at least 16 characters.)

- The token is checked **only** when an agent registers. `ssh3 ls`, `ssh3 NAME`, `ssh3 run`, and the session log are
  unchanged and need no token. A relay without a token behaves as before.
- The token is not sent as is: the agent sends an HMAC over the TLS connection secret, so a fake relay never learns the
  token and the proof cannot be replayed on another connection. Still protect the token like a password; `agents` still applies.
- An agent with no token or a wrong token logs `relay refused: wrong or missing token (relay-token)` and retries.
- Rotation: add the new token to the relay's `token-file` (two lines), change it on every agent, then remove the old token.
  The relay reads the file at start, so restart the relay after changing it.

The agent reconnects by itself if the internet or the relay drops (0.5 to 5 seconds between attempts); no restart is
needed. A long outage is detected within about 15 seconds.

Set `relay` and `relay-ca` once in `client.yaml` ([example](docs/examples/client.yaml)).

### One command on many nodes

```bash
ssh3 run web1,db1 uptime                  # list of nodes
ssh3 run all hostname                     # every node on the relay
ssh3 run -l root 'web*' systemctl is-active nginx     # name pattern, one user
ssh3 run root@web1,deploy@db1 "df -h /"   # per-node user
```

Form: `ssh3 run [options] TARGET COMMAND...`. The command runs on each node over the same path as `ssh3 NODE`
(host-key pin, relay, then SSH2 if needed), so it stays end-to-end encrypted.

**Target** (comma-separated, can be mixed):

| Syntax | Meaning |
|---|---|
| `web1,db1` | list of node names |
| `all` | every node registered on the relay |
| `web*`, `db-?`, `app[12]` | name pattern (glob) matched against the nodes on the relay |
| `root@web1` | a specific user for one node |

`all` and patterns need `relay` in `client.yaml` (or `--relay`) and a key from `ssh3 keygen`. A pattern that matches no
node is treated as a typo and the command is not run.

**Options:**

| Option | Default | Meaning |
|---|---|---|
| `-l USER` | current user | user for nodes written without `user@` |
| `-j N` | 10 | number of nodes handled at the same time |
| `-t DURATION` | 60s | per-node timeout, e.g. `30s`, `5m`; `0` = no limit |
| `--accept-new` | off | trust an unknown node and store its pin |
| `-i`, `--relay`, `--relay-ca`, `--pins` | from config | same as `ssh3 NODE` |

**Example output:**

```
$ ssh3 run -l root 'web*' systemctl is-active nginx
web1 | active
web2 | active
web3 | inactive
web3 | FAILED: exit 3
ssh3: 3 nodes, 2 succeeded, 1 failed (web3)
```

- Every line is labeled with its node, and one node's output block is never mixed with another's (the order between nodes
  follows whichever finishes first).
- A node that fails, times out, or is unreachable does not stop the others; all of them are listed in the summary.
- The exit code is `0` if everything succeeded and `1` if any node failed, so it is safe in scripts and CI.
- There are no prompts and stdin is not read: an unknown node is refused (connect once with `ssh3 NODE`, or use
  `--accept-new` if you trust it). For that reason commands that wait for input do not fit; pass them as arguments.
- Commands with quotes, pipes, or `$` must be quoted so the local shell does not process them first, e.g.
  `ssh3 run all "df -h / | tail -1"`.

### Session log on the relay

Off by default. Enable it on the relay only (agents follow; an agent can refuse with `log-to-relay: false`):

```yaml
relay:
  log-dir: /var/log/ssh3/sessions   # <log-dir>/<node>/sessions-DATE.log
  log-days: 30
  log: true                         # false = turn off without deleting log-dir
```

### Command log on the client

Besides the relay's session log, the machine you type on can keep its own record of every `ssh3` connection it makes
(`ssh3 user@host`, `ssh3 NAME`, and each node of `ssh3 run`). It is off by default. Turn it on in `client.yaml`
([example](docs/examples/client.yaml)):

```yaml
log: true          # false = turn off without deleting what was written
log-dir: logs      # optional; default: a "logs" folder next to client.yaml
log-days: 30       # optional; one file per UTC day, older files are deleted (default 30)
```

Files are written to `<log-dir>/<target>/sessions-YYYY-MM-DD.log` (owner-only permissions), in the same format as the relay log:

```
2026-12-22T03:14:07Z root@web1 host=ssh35/relay session=9f3a1c2e client=adi start: exec systemctl restart nginx
2026-12-22T03:14:08Z root@web1 host=ssh35/relay session=9f3a1c2e client=adi end: exit 0 (812ms)
```

- `host=` shows the protocol and path used (`ssh35` or `ssh2`, `direct` or `relay`); `session` ties a start to its end.
- A command given on the command line is recorded as typed (`start: exec ...`) with its exit code and duration.
  An interactive shell records its screen lines (`screen: ...`), cleaned of escape sequences, as the relay does.
  Output of one-shot commands is not recorded.
- Old files are removed when `ssh3` starts and when the day changes, so no separate cleanup job is needed.
- Treat the files as sensitive: anything shown on the screen of a shell (including a secret you print) is written down,
  while a password typed at a prompt that does not echo is not. Keep them out of backups you do not trust.
- The relay's log and the client's log are independent: use either, both, or neither.

### SSO / OIDC

`ssh3 ca --config ca.yaml` (certificate issuer) and `ssh3 login --config login.yaml` (client). Examples:
[ca.yaml](docs/examples/ca.yaml), [login.yaml](docs/examples/login.yaml).

## File locations

| | Windows | Linux/macOS |
|---|---|---|
| Client config, identity, pins | `%APPDATA%\ssh3` | `~/.config/ssh3` |
| Daemon config | `%APPDATA%\ssh3\daemon.yaml` | `/etc/ssh3/config.yaml` if present |

An `ssh35` folder from an older version is moved to `ssh3` automatically the first time it runs.

## Architecture

A layered architecture: the protocol (SSH2 or SSH3.5), the path (direct or relay), and the identity and policy layer are
kept separate.

![ssh3 layered architecture with PQC](docs/arsitektur-pqc.png)

One binary runs every role: client, server, relay, and agent. The components and how they connect:

![ssh3 architecture: client, server, relay, and agent](docs/arsitektur.png)

Relay and agent: the agent only makes an outbound connection, the relay only forwards packets, and the session stays
encrypted from the client all the way to the agent.

```mermaid
sequenceDiagram
    autonumber
    participant A as Agent (behind NAT)
    participant R as Relay
    participant K as Client

    Note over A,R: 1. Registration (repeats with backoff if the connection drops)
    A->>R: QUIC to the relay, CONNECT :protocol=ssh35-agent<br/>Ssh35-Id + Pop, node name, hostname, uptime,<br/>token proof (if the relay requires it)
    R->>R: check the token proof (agent registration only),<br/>Device ID is in the agents list,<br/>name is not taken by another ID
    R-->>A: 200 (+ Ssh35-Log: 1 if the relay logs sessions)
    Note over A,R: the registration stream stays open:<br/>it carries data packets and the session log

    Note over K,R: 2. Node list
    K->>R: CONNECT :protocol=ssh35-ls (Pop, must be in clients)
    R-->>K: JSON: name, hostname, uptime, Device ID

    Note over K,A: 3. Connection
    K->>R: CONNECT-UDP to the agent's name or Device ID
    R->>A: datagrams forwarded over the registration stream
    K->>A: QUIC + TLS + SSH3.5 handshake (section 4),<br/>nested inside the datagrams, end to end
    Note over R: the relay only sees encrypted UDP packets
```

The components, handshake flow, session resume, SSO, and session log are covered in full in
[docs/ARSITEKTUR.md](docs/ARSITEKTUR.md).

## Agile cryptography

ssh3 does not hard-code its algorithms. A registry ([`internal/crypto/agility`](internal/crypto/agility/agility.go)) takes
a **profile** (what you allow) plus the **capabilities of the peer** (what it offers) and resolves them to one **suite**:
the key exchange, the identity algorithm, and any warning or fallback reason. When no suite satisfies the profile, the
connection is refused with the reason instead of silently using something weaker.

Choose a profile with `--profile` (on `ssh3 connect`, `ssh3 server`, `ssh3 agent`) or `profile:` in the daemon config.
The default is `pq-hybrid`.

| Profile | Key exchange | Identity (SSH3.5) | If the peer has no post-quantum KEX | RSA |
|---|---|---|---|---|
| `pq-strict` | post-quantum only | composite only | **refused** (SSH3.5 and SSH2) | >= 3072 bits |
| `pq-hybrid` (default) | post-quantum preferred | composite only | SSH3.5: **refused**. SSH2: classical fallback **with a warning** | >= 3072 bits |
| `compat` | post-quantum preferred | composite, then Ed25519 / RSA | classical fallback with a warning | 2048 to 3071 accepted with a warning |
| `compat-rsa` | post-quantum preferred | RSA-based first, then the rest | classical fallback with a warning | 2048 to 3071 accepted with a warning |

What each layer uses:

| Layer | SSH3.5 | SSH2 |
|---|---|---|
| Key exchange | TLS 1.3 `X25519MLKEM768` (hybrid X25519 + ML-KEM-768); classical `X25519` only in `compat` profiles | `mlkem768x25519-sha256` first; `curve25519-sha256` as the fallback the profile allows |
| Identity | composite `mldsa65-ed25519` (default), `mldsa65-rsa3072`, `mldsa44-ed25519`; `ed25519` and RSA only in `compat` profiles | `ed25519`, `rsa-sha2` (SSH2 has no post-quantum host key, so `pq-strict` enforces the post-quantum KEX only) |
| Cipher | AES-GCM or ChaCha20-Poly1305 (TLS 1.3; Go picks by hardware AES support) | the resource profile orders them: AES-256-GCM first when the CPU has AES acceleration, otherwise ChaCha20-Poly1305 |

A composite signature must be valid under **both** of its algorithms, so breaking one of them is not enough to forge an identity.

Always refused, in every profile: `ssh-rsa` (SHA-1), `ssh-dss`, `diffie-hellman-group1-sha1`,
`diffie-hellman-group14-sha1`, all CBC ciphers, and RSA keys under 2048 bits.

```mermaid
flowchart TD
    P["Profile (what you allow)"] --> R["Registry.Resolve"]
    C["Peer capabilities<br/>protocol, KEX list, identities, RSA size"] --> R
    R --> K{"Peer offers the<br/>post-quantum KEX?"}
    K -- "yes" --> KPQ["Use the hybrid KEX<br/>(X25519MLKEM768 or mlkem768x25519-sha256)"]
    K -- "no" --> F{"Profile allows<br/>a classical fallback?"}
    F -- "pq-strict, or pq-hybrid on SSH3.5" --> REF["Refuse:<br/>profile not satisfied by the peer"]
    F -- "pq-hybrid on SSH2, compat, compat-rsa" --> KC["Use the classical KEX<br/>+ warning: harvest-now-decrypt-later"]
    KPQ --> I["Pick the first identity both sides support,<br/>in the profile's preference order"]
    KC --> I
    I --> RSA{"RSA identity?"}
    RSA -- "under 2048 bits" --> REF
    RSA -- "2048 to 3071" --> W{"compat or compat-rsa?"}
    W -- "yes" --> OK["Suite: KEX + identity + warnings"]
    W -- "no" --> REF
    RSA -- "3072 or more, or not RSA" --> OK
```

Check what was really used with `ssh3 -v user@host` (protocol, path, and algorithms) and `ssh3 version [host]` (proof of the
post-quantum handshake from real operations).

## Adaptive handshake: SSH3.5 and SSH2

`ssh3 USER@HOST` never asks you which protocol to use. It probes the server and picks the best one that works, and it
refuses to downgrade a server that was SSH3.5 before unless you say so.

```mermaid
flowchart TD
    A["ssh3 [USER@]HOST"] --> B{"Forced with -2 or -3?"}
    B -- "-2" --> S2["SSH2"]
    B -- "-3" --> S35s["SSH3.5 only: fails if the server does not answer"]
    B -- "no" --> C{"SSH3 identity present<br/>and no password given?"}
    C -- "no (password or OpenSSH key)" --> S2
    C -- "yes" --> D["Probe UDP 22:<br/>QUIC + TLS 1.3 post-quantum handshake"]
    D -- "answers" --> E{"Host already pinned?"}
    E -- "new host" --> F["Ask you to confirm the Device ID,<br/>pin it in pins.json"]
    E -- "pinned" --> G{"Device ID matches the pin?"}
    G -- "different" --> X["Refuse: host key changed"]
    G -- "same" --> OK["SSH3.5 session"]
    F --> OK
    D -- "silent" --> H{"Host was SSH3.5 before?"}
    H -- "no" --> S2
    H -- "yes" --> W["Print a warning, then SSH2<br/>(a downgrade is never silent)"]
    W --> S2
    S2 --> K["SSH2 handshake:<br/>mlkem768x25519-sha256 first, then your key or password"]
```

When both transports are possible (for example an OpenSSH key to a direct address), the client **races** them: the QUIC
probe starts at once and the TCP probe starts 600 ms later, and the first one that completes its transport handshake wins.
A host that is pinned as SSH3.5 skips the race: only SSH3.5 is tried, and if it fails the connection is refused with
"downgrade refused" (remove the pin, or connect with `-2`, if the downgrade is intended).

The two handshakes side by side. Both end with the suite chosen by the agility registry:

```mermaid
sequenceDiagram
    autonumber
    participant K as Client
    participant S as Server (UDP 22 and TCP 22)

    rect rgb(30, 90, 60)
    Note over K,S: SSH3.5 path (UDP 22)
    K->>S: QUIC + TLS 1.3, X25519MLKEM768
    K->>S: HTTP/3 CONNECT :protocol=ssh35<br/>Ssh35-Id, Ssh35-Pop = signature(TLS exporter)
    S->>S: check Pop and authorized_keys or CA certificate
    S-->>K: 200 + Ssh35-Host-Id, Ssh35-Host-Sig
    K->>K: match the server Device ID with the pin
    Note over K,S: identity: composite ML-DSA-65 + Ed25519
    end

    rect rgb(30, 70, 130)
    Note over K,S: SSH2 path (TCP 22)
    K->>S: SSH banner, KEXINIT offering mlkem768x25519-sha256 first
    alt the server supports the post-quantum KEX
        S-->>K: KEXINIT, mlkem768x25519-sha256 chosen
    else the server is older and the profile allows it
        S-->>K: curve25519-sha256 chosen, the client prints a warning
    end
    K->>S: host key check against known_hosts, then user auth (key or password)
    end
```

Why this design:

- **Compatibility first, security without surprises.** A server that only speaks SSH2 (any `sshd`) still works, and a
  server that speaks SSH3.5 is never quietly downgraded.
- **The profile is the policy.** The same registry decides for both protocols, so one flag controls how strict the
  client, server, and agent are.
- **Every fallback is visible.** A classical KEX, a weak RSA key, or a downgrade always produces a warning or an error that
  names the reason.

## Testing and benchmarks

```bash
go test ./...                        # unit, e2e (real processes), interop (real OpenSSH in Docker), Teleport
```

SSH2 vs SSH3 benchmark results (internet and a lab with latency/loss): [docs/BENCHMARK-ULANG-2026-12-20.md](docs/BENCHMARK-ULANG-2026-12-20.md)
and [docs/BENCHMARK-SSH2-vs-SSH3.md](docs/BENCHMARK-SSH2-vs-SSH3.md). In short: SSH3 is faster over the internet and on
high-latency networks, SSH2 is faster on a LAN, and a shell with very large output is slower while it is being logged.
Requirements-to-tests map: [docs/COVERAGE.md](docs/COVERAGE.md).

## Limitations

- The relay does not rate-limit and does not authenticate tunnel clients (only `ls` is restricted).
- The composite cryptography has not been audited. Identity keys are stored unencrypted on disk.
- The Windows agent runs its shell without a PTY. Direct connections (not through an agent) are not in the relay log.
- SFTP/scp is limited. There is no ssh-agent forwarding or `ProxyJump` yet.
- Only part of `~/.ssh/config` is read.

## Layout

```
cmd/ssh3          single binary (client, server, relay, agent, ca)
cmd/ssh3-setup    Windows installer
internal/         protocol, relay, sessions, cryptography, CLI
debian/           source package for the Launchpad PPA
installer/        .deb builder, Windows installer, PPA scripts
docs/             example configs, test coverage, benchmarks
test/             e2e, interop (OpenSSH), Teleport
```

The protocol's internal name is "SSH3.5" (`ssh35` in key files, pins, and on the wire); the command and the config folder are named `ssh3`.

## License

Apache-2.0, see [LICENSE](LICENSE).
