# ssh3 architecture and flows

This document explains the parts of ssh3 and the order of events in its main flows. The diagrams use Mermaid,
which GitHub renders automatically. The protocol's internal name is **SSH3.5** (`ssh35` in headers, key files, and pins);
the command is `ssh3`. The map from requirements to tests is in [COVERAGE.md](COVERAGE.md).

## 1. Big picture

One binary (`ssh3`) runs every role. The daemon roles are chosen by a single YAML file (`ssh3 daemon --config ...`);
the client role is chosen by a subcommand or a `[USER@]HOST` argument.

![ssh3 layered architecture with PQC](arsitektur-pqc.png)

The components and how they connect:

![ssh3 architecture](arsitektur.png)

Text version (Mermaid) of the picture above:

```mermaid
flowchart LR
    subgraph Klien["Client machine: ssh3 USER@HOST / ssh3 NAME"]
        C[Client CLI]
        NEG[negotiate<br/>choose protocol]
        RT[router<br/>direct or relay]
        PIN[(pinstore<br/>pins.json)]
        C --> NEG --> RT
        NEG -.-> PIN
    end

    subgraph Server["Server: ssh3 daemon, server role"]
        L35[SSH3.5 listener<br/>QUIC + HTTP/3, UDP 22]
        L2[SSH2 listener<br/>x/crypto/ssh]
        SVC[service<br/>exec, shell, PTY, SFTP<br/>OS user, audit]
        SES[session<br/>replay ring buffer]
        L35 --> SVC
        L2 --> SVC
        L35 --- SES
    end

    subgraph Relay["Public relay: relay role"]
        CTL[control<br/>agent list, names, ls, log]
        DAT[data<br/>forward UDP packets]
        CTL --- DAT
    end

    subgraph Agent["Machine behind NAT: agent role"]
        AG[Agent<br/>registers with the relay]
        L35A[SSH3.5 listener<br/>on top of VConn]
        AG --> L35A --> SVCA[service]
    end

    CA[SSO CA<br/>ssh3 ca]
    IDP[(OIDC IdP)]

    RT -- "UDP 22, QUIC (direct)" --> L35
    NEG -- "TCP 22, SSH2 (fallback)" --> L2
    RT -- "CONNECT-UDP" --> DAT
    DAT -- "whole QUIC packets" --> AG
    AG -- "register + session log" --> CTL
    C -. "ssh3 login" .-> CA
    CA -.- IDP
```

Three design properties to remember:

- **One port.** The server uses UDP 22 for SSH3.5. SSH2 stays on TCP 22 (on the example VM, `sshd` holds it).
  The relay uses UDP 4433 (free to choose).
- **Blind relay.** A session is QUIC end to end between the client and the agent. The relay only forwards UDP packets and
  never holds the session key. The `internal/relay/data` package is forbidden from importing `crypto/identity` (enforced by a test).
- **SSH2 keeps working.** A regular SSH2 client can connect to the server, and `ssh3` can be an SSH2 client to any `sshd`.

## 2. Package map

| Package | Job |
|---|---|
| `cmd/ssh3` | the binary's entry point; `cmd/ssh3-setup` is the Windows installer |
| `internal/cli` | subcommands, `daemon`, YAML config, `client.yaml`, `~/.ssh/config`, `ls`, `login`, `ca`, session log |
| `internal/negotiate` | chooses SSH3.5 or SSH2 (QUIC vs TCP race, pin rules) |
| `internal/router` | chooses the direct path or the relay, remembers networks where the direct path failed |
| `internal/engine/ssh35`, `internal/engine/ssh2` | the client engine for each protocol |
| `internal/listener/ssh35`, `internal/listener/ssh2` | connection acceptors on the server |
| `internal/service` | runs commands, shell, PTY, SFTP; switches OS user; audit and session-log hooks |
| `internal/session` | offset-based replay buffer for session resume |
| `internal/wire` | HTTP/3 header names and frame format |
| `internal/crypto/identity` | composite ML-DSA-65 + Ed25519 keys, `d35-...` Device ID |
| `internal/crypto/agility` | the list of allowed algorithms and their preference order |
| `internal/relay/control` | the relay control plane (agent list, names, `ls`, log) and the agent side |
| `internal/relay/data` | the relay data plane (forward datagrams) |
| `internal/ca`, `internal/sso`, `internal/login` | certificate issuer, OIDC token verification, client login |
| `internal/resource` | device profiles (server, laptop, mobile, edge), memory limits, cipher choice |
| `internal/pinstore` | stores the protocol and Device ID last used for each host |
| `internal/telemetry` | Prometheus metrics |

## 3. How the client chooses a protocol

`ssh3 USER@HOST` does not ask the user to choose. The rules:

```mermaid
flowchart TD
    A["ssh3 [USER@]HOST"] --> B{"Option -2 or -3?"}
    B -- "-3" --> S35["SSH3.5 only (strict)"]
    B -- "-2" --> S2["SSH2 only"]
    B -- "no" --> C{"SSH3 identity present?<br/>config folder/id"}
    C -- "no" --> S2
    C -- "yes" --> D["Try SSH3.5 on UDP 22"]
    D -- "server answers" --> E{"New host?"}
    E -- "yes" --> F["Ask for the Device ID,<br/>store it in pins.json"]
    E -- "no" --> G["Match the Device ID<br/>against the pin"]
    F --> OK["SSH3.5 session"]
    G -- "match" --> OK
    G -- "different" --> X["Refuse: host key changed"]
    D -- "UDP does not answer" --> H{"Host was SSH3.5 before?"}
    H -- "no" --> S2
    H -- "yes" --> W["Warning, then<br/>automatic fallback to SSH2"]
    W --> S2
    S2 --> K["~/.ssh key, then password"]
```

Note: with `-i` or `-3` the client stays strict and does not silently fall back to SSH2. The automatic fallback for a host
that was SSH3.5 before is a product decision (always accompanied by a warning); the original PRD refused downgrades.

## 4. SSH3.5 handshake and authentication

The transport is QUIC with TLS 1.3 (`X25519MLKEM768`). Identity does not use TLS certificates: both sides prove their key
by signing the TLS exporter value, so the proof is bound to that one connection only.

```mermaid
sequenceDiagram
    autonumber
    participant K as Client
    participant S as Server (UDP 22)

    K->>S: QUIC + TLS 1.3 (X25519MLKEM768)
    Note over K,S: both sides derive the exporter<br/>EXPORTER-ssh35-auth from the TLS session
    K->>S: HTTP/3 Extended CONNECT, :protocol=ssh35<br/>Ssh35-Id (client public key)<br/>Ssh35-Pop = signature(exporter)<br/>Ssh35-Cert (optional, from a CA)<br/>Ssh35-User (optional)
    S->>S: check the Pop, check the key is in authorized_keys<br/>or a trusted CA certificate
    S-->>K: 200 + Ssh35-Host-Id, Ssh35-Host-Sig<br/>Ssh35-Session-Id, Ssh35-Resume-Ttl
    K->>K: match the server Device ID against the pin
    Note over K,S: session established
    loop each channel
        K->>S: HTTP/3 request stream :protocol=ssh35-chan
        K->>S: REQUEST frame (exec / shell / subsystem)
        S-->>K: DATA, EXIT, ... frames
    end
```

Frames inside a stream: `Data`, `ExtData`, `Request`, `Exit`, `Close`, `Gap`, `ResumeTicket`, `Goaway`, `Capability`, `Ack`.
A frame is at most 64 KiB. One channel is one HTTP/3 request stream.

The default identity key is `mldsa65-ed25519` (composite: the signature must be valid under **both** algorithms). Alternatives:
`mldsa44-ed25519`, `mldsa65-rsa3072`, `ed25519`, `rsa3072`.

## 5. Relay and agent

The agent opens no inbound port. It opens an outbound connection to the relay and waits. The client names a node; the relay
brings the two together and only forwards packets.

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

Naming rules: the client uses the node name (takes priority) or the agent's hostname; a duplicated hostname produces an
"ambiguous" error. One Device ID may have several registrations (the newest is used); the relay removes a node only when all of them drop.

The client router (`internal/router`) tries the direct path first and uses the relay if the direct path fails. A network
where the direct path failed is remembered so the next connection goes straight through the relay. The relay is still
UDP-based, so networks that block all UDP are not served yet.

## 6. Session resume

The server keeps each session's output in an offset-based ring buffer (`internal/session`). When the connection drops, the
session stays alive for the TTL. A client that reconnects sends the last offset it received.

```mermaid
sequenceDiagram
    participant K as Client
    participant S as Server
    K->>S: session running, output flowing
    Note over K,S: connection drops (network change, laptop sleeps)
    S->>S: session stays alive, output goes into the ring buffer
    K->>S: new CONNECT + Ssh35-Resume, Ssh35-Session-Id<br/>Ssh35-Recv = output bytes already received
    alt the offset is still inside the buffer
        S-->>K: resend from that offset, no duplicates
    else the offset was discarded
        S-->>K: GAP frame (number of lost bytes), continue from the newest data
    else the TTL ran out
        S-->>K: RESUME_EXPIRED
    end
    Note over S: input the server has not received<br/>is coordinated through Ssh35-In-Recv / In-Gap
```

Backpressure: if a slow client fills the buffer, the server holds back the sender (data is not silently dropped).

## 7. SSO (OIDC)

Users do not need to share `authorized_keys`: a CA issues a short-lived certificate after an OIDC login.

```mermaid
sequenceDiagram
    autonumber
    participant U as User
    participant L as ssh3 login
    participant I as OIDC IdP
    participant C as ssh3 ca
    participant S as Server / relay (trusted-ca)

    U->>L: ssh3 login (device flow or PKCE)
    L->>I: request authorization
    I-->>U: login page
    U->>I: log in and consent
    I-->>L: ID token
    L->>C: ID token + client public key
    C->>C: verify the token, check --allow-email / --allow-domain / --allow-group
    C-->>L: short-lived certificate (file KEY.cert)
    L->>L: store it next to the key
    U->>S: ssh3 user@host (sends Ssh35-Cert)
    S->>S: check the CA signature, validity period, claims
```

An SSO certificate is only mapped to the user the server process runs as (not to other OS users yet). The `ca.yaml` and
`login.yaml` configs are in [docs/examples](examples).

## 8. Session log on the relay

The relay cannot read sessions, so **the agent reports**, over its own registration stream.

```mermaid
flowchart LR
    SVC["service (agent)<br/>Trace hook"] --> RT["relayTrace<br/>exec: start/end<br/>shell PTY: screen lines<br/>shell without PTY: input lines"]
    RT --> Q[("queue of 4096")]
    Q -- "connected: block up to 10 s" --> ST["registration stream"]
    Q -- "disconnected: drop and count" --> LOST["'lost' record"]
    ST --> R["relay: log-dir"]
    R --> F["log-dir/NODE/sessions-DATE.log<br/>(UTC, retention log-days)"]
```

Enabling is decided by the relay: the relay sets `Ssh35-Log: 1` on the registration response if `log-dir` is set and
`log` is not `false`. An agent configured with `log-to-relay: false` still refuses. Off by default. Passwords that are
not echoed on screen are not recorded.

## 9. Files and locations

| What | Location |
|---|---|
| Client identity, pins, `client.yaml`, `daemon.yaml` | `%APPDATA%\ssh3` (Windows), `~/.config/ssh3` (Linux/macOS) |
| System daemon config | `/etc/ssh3/config.yaml` (preferred if present) |
| Host key, `authorized_keys`, `agents`, `clients`, `relay.pem` | the daemon's config folder |
| Relay session log | `<log-dir>/<node>/sessions-DATE.log` |
| Server/agent audit | `audit-log` in the config |

## 10. Architectural limitations

- The relay does not rate-limit and does not authenticate CONNECT-UDP tunnel clients (only `ls` is restricted through `clients`);
  the real authentication happens end to end at the agent.
- A channel is carried as an HTTP/3 request stream, not a raw QUIC stream, because `quic-go` has no public hook for
  non-HTTP bidirectional streams alongside HTTP/3. This adds an HTTP header per channel and deviates from the PRD.
- Pin storage is an atomic JSON file, not bbolt as in the PRD.
- Networks that block all UDP are not served by the relay yet (there is no HTTP/2 relay).
- The composite cryptography has not been reviewed by a cryptographer.

The full list is in [COVERAGE.md](COVERAGE.md).
