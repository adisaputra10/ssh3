"""Membuat docs/arsitektur-pqc.png: arsitektur berlapis ssh3 (SSH3.5) dengan PQC, gaya gelap.
Jalankan: python docs/media/make_arsitektur_pqc.py"""
import math
import os

from PIL import Image, ImageDraw, ImageFont

S = 2
W, H = 1240, 1290
OUT = os.path.join(os.path.dirname(__file__), "..", "arsitektur-pqc.png")

BG, PANEL = "#14171c", "#1b2027"
TXT, MUTED = "#f2f5f8", "#a9b4c2"
NAVY, NAVY_E = "#16335b", "#2f6fb5"
GRAY, GRAY_E = "#3b4654", "#66748a"
BLUE, BLUE_E, BLUE_I = "#2a5da6", "#4a8be0", "#1d4580"
GREEN, GREEN_E, GREEN_I = "#1f8a5d", "#35c58a", "#17694a"
AMBER, AMBER_E = "#6b4a12", "#e0a030"
PURPLE, PURPLE_E, PURPLE_I = "#3d2a6b", "#9b7bdc", "#2f2054"


def font(bold, size):
    names = (["segoeuib.ttf", "arialbd.ttf", "DejaVuSans-Bold.ttf"] if bold
             else ["segoeui.ttf", "arial.ttf", "DejaVuSans.ttf"])
    for n in names:
        for d in ("C:/Windows/Fonts/", "/usr/share/fonts/truetype/dejavu/", ""):
            try:
                return ImageFont.truetype(d + n, size * S)
            except OSError:
                pass
    return ImageFont.load_default()


img = Image.new("RGB", (W * S, H * S), BG)
d = ImageDraw.Draw(img)


def sc(*v):
    return [x * S for x in v]


def tw(t, f):
    b = d.textbbox((0, 0), t, font=f)
    return (b[2] - b[0]) / S


def wrap(t, f, width):
    out, cur = [], ""
    for w in t.split():
        trial = (cur + " " + w).strip()
        if tw(trial, f) <= width or not cur:
            cur = trial
        else:
            out.append(cur)
            cur = w
    if cur:
        out.append(cur)
    return out


def box(x, y, w, h, fill, edge, r=12, width=2):
    d.rounded_rectangle(sc(x, y, x + w, y + h), radius=r * S, fill=fill, outline=edge, width=width * S)


def text(x, y, t, f, fill=TXT, anchor="la"):
    d.text((x * S, y * S), t, font=f, fill=fill, anchor=anchor)


def centered(x, y, w, h, title, lines, fill, edge, tsize=17, lsize=13):
    box(x, y, w, h, fill, edge)
    ft, fl = font(True, tsize), font(False, lsize)
    wrapped = []
    for ln in lines:
        wrapped += wrap(ln, fl, w - 28)
    total = 24 + 18 * len(wrapped)
    ty = y + (h - total) / 2
    text(x + w / 2, ty, title, ft, TXT, "ma")
    for i, ln in enumerate(wrapped):
        text(x + w / 2, ty + 26 + 18 * i, ln, fl, MUTED, "ma")


def column(x, y, w, h, title, sub, items, fill, edge, inner):
    box(x, y, w, h, fill, edge, r=14)
    text(x + w / 2, y + 14, title, font(True, 19), TXT, "ma")
    text(x + w / 2, y + 40, sub, font(False, 13), MUTED, "ma")
    iy = y + 68
    fh, fr = font(True, 13), font(False, 12)
    n = len(items)
    ih = (h - 68 - 12 - (n - 1) * 8) / n
    for head, body in items:
        box(x + 14, iy, w - 28, ih, inner, edge, r=8, width=1)
        lines = wrap(body, fr, w - 56) if body else []
        total = 18 + 16 * len(lines)
        ty = iy + (ih - total) / 2
        text(x + w / 2, ty, head, fh, TXT, "ma")
        for i, ln in enumerate(lines):
            text(x + w / 2, ty + 19 + 16 * i, ln, fr, MUTED, "ma")
        iy += ih + 8


def arrow(p, q, color, width=3, dashed=False):
    (x1, y1), (x2, y2) = p, q
    L = math.hypot(x2 - x1, y2 - y1)
    if dashed:
        n = int(L / 10)
        for i in range(0, n, 2):
            a, b = i / n, min((i + 1) / n, 1)
            d.line(sc(x1 + (x2 - x1) * a, y1 + (y2 - y1) * a, x1 + (x2 - x1) * b, y1 + (y2 - y1) * b),
                   fill=color, width=width * S)
    else:
        d.line(sc(x1, y1, x2, y2), fill=color, width=width * S)
    ang = math.atan2(y2 - y1, x2 - x1)
    a = 11
    pts = [(x2, y2), (x2 - a * math.cos(ang - 0.4), y2 - a * math.sin(ang - 0.4)),
           (x2 - a * math.cos(ang + 0.4), y2 - a * math.sin(ang + 0.4))]
    d.polygon([(px * S, py * S) for px, py in pts], fill=color)


# ---- judul ----
text(W / 2, 16, "ssh3 (SSH3.5) Architecture with PQC", font(True, 26), TXT, "ma")
text(W / 2, 52, "protocol, path, and identity layers are kept separate", font(False, 14), MUTED, "ma")

MX, MW = 40, 850  # kolom utama
SX, SW = 920, 280  # kolom samping

# 1 klien
centered(MX, 92, MW, 84, "ssh3 CLIENT: Go, single binary",
         ["ssh3 USER@HOST  ·  ssh3 NAME  ·  ssh3 run (many nodes)  ·  ssh3 ls  ·  SFTP",
          "Windows, Linux, macOS"], NAVY, NAVY_E, tsize=20)
arrow((MX + MW / 2, 176), (MX + MW / 2, 200), MUTED)

# 2 negosiasi
centered(MX, 200, MW, 92, "Adaptive negotiation",
         ["Tries SSH3.5 (UDP 22) first, falls back to SSH2 (TCP 22) if the server does not answer",
          "The host-key pin records the protocol: a node that was SSH3.5 refuses a silent downgrade to SSH2"],
         GRAY, GRAY_E, tsize=18)
arrow((MX + MW / 4, 292), (MX + MW / 4, 318), MUTED)
arrow((MX + 3 * MW / 4, 292), (MX + 3 * MW / 4, 318), MUTED)

# 3 mesin
EW = 415
column(MX, 318, EW, 262, "SSH2 ENGINE", "backward compatible", [
    ("Kex", "X25519 + ML-KEM-768 hybrid, if the server supports it"),
    ("Host key", "Ed25519 / RSA-SHA2"),
    ("Cipher", "AES-GCM / ChaCha20"),
    ("Authentication", "~/.ssh keys, ssh3 keys, password"),
], BLUE, BLUE_E, BLUE_I)
column(MX + MW - EW, 318, EW, 262, "SSH3.5 ENGINE", "post-quantum by default", [
    ("TLS 1.3", "X25519MLKEM768 (hybrid X25519 + ML-KEM-768)"),
    ("Identity", "composite ML-DSA-65 + Ed25519, Device ID = key hash"),
    ("Transport", "QUIC + HTTP/3, UDP"),
    ("Cipher", "AES-GCM / ChaCha20; session resume (replay ring buffer)"),
], GREEN, GREEN_E, GREEN_I)
arrow((MX + EW / 2, 580), (MX + EW / 2, 612), MUTED)
arrow((MX + MW - EW / 2, 580), (MX + MW - EW / 2, 612), MUTED)

# 4 router
centered(MX, 612, MW, 70, "Path router",
         ["SSH3.5: direct first, via relay if that fails (failed networks are remembered)  ·  SSH2: direct only"],
         GRAY, GRAY_E, tsize=18)
arrow((MX + EW / 2, 682), (MX + EW / 2, 710), MUTED)
arrow((MX + MW - EW / 2, 682), (MX + MW - EW / 2, 710), MUTED)

# 5 jalur
column(MX, 710, EW, 172, "DIRECT PATH", "no gateway", [
    ("SSH3.5", "22/UDP"),
    ("SSH2", "22/TCP"),
], BLUE, BLUE_E, BLUE_I)
column(MX + MW - EW, 710, EW, 172, "RELAY PATH", "SSH3.5 only, any UDP port (e.g. 4433)", [
    ("Blind relay", "CONNECT-UDP: only forwards packets, holds no session keys"),
    ("End-to-end QUIC session", "client ↔ agent, nested inside relay datagrams"),
], AMBER, AMBER_E, "#52390d")

# 6 tujuan
centered(MX, 960, EW, 130, "TARGET SERVER",
         ["OpenSSH / sshd (SSH2)", "ssh3 server: SSH3.5 on 22/UDP, SSH2 on 22/TCP, OS users, audit"],
         GRAY, GRAY_E, tsize=17)
centered(MX + MW - EW, 960, EW, 130, "ssh3 AGENT (behind NAT)",
         ["no inbound port, outbound connection to the relay", "registers with Device ID + token, then serves sessions"],
         PURPLE, PURPLE_E, tsize=17)
arrow((MX + EW / 2, 882), (MX + EW / 2, 960), BLUE_E)
# relay <-> agent
ax = MX + MW - EW
arrow((ax + 40, 960), (ax + 40, 882), PURPLE_E)  # agent -> relay (keluar)
text(ax + 54, 898, "outbound from agent", font(True, 12), PURPLE_E)
text(ax + 54, 915, "register + token + log", font(False, 12), PURPLE_E)
arrow((ax + EW - 40, 882), (ax + EW - 40, 960), AMBER_E)  # paket ke agent
text(ax + EW - 54, 898, "QUIC from client", font(True, 12), AMBER_E, "ra")
text(ax + EW - 54, 915, "(relay only forwards)", font(False, 12), AMBER_E, "ra")

# 7 ringkasan jaminan
box(MX, 1120, MW, 134, PANEL, "#2b333d")
text(MX + 18, 1132, "Design guarantees", font(True, 15), TXT)
pts = [
    "The relay cannot read sessions: QUIC and the session keys exist only on the client and the agent.",
    "The server opens only port 22 (UDP for SSH3.5, TCP for SSH2); the agent opens no inbound port.",
    "A downgrade to SSH2 is refused for a node that was SSH3.5. The first connection to a new node uses trust on first use.",
    "The token only guards agent registration; ls, clients, and other features are unchanged.",
]
yy = 1158
for p in pts:
    for i, ln in enumerate(wrap(p, font(False, 13), MW - 56)):
        text(MX + 34 if i == 0 else MX + 34, yy, ("•  " if i == 0 else "    ") + ln, font(False, 13), MUTED)
        yy += 17

# ---- kolom samping: identitas dan kebijakan ----
box(SX, 92, SW, 1162, PANEL, PURPLE_E, r=14)
text(SX + SW / 2, 106, "IDENTITY & POLICY", font(True, 17), TXT, "ma")
text(SX + SW / 2, 132, "applies to every layer", font(False, 13), MUTED, "ma")
side = [
    ("Device ID", "hash of the composite public key; an address that cannot be forged"),
    ("Host-key pin", "pins.json: node key and protocol; a changed key is rejected"),
    ("Server authorization", "authorized_keys, composite keys, or CA certificates"),
    ("SSO / OIDC", "ssh3 ca issues a short-lived certificate after IdP login"),
    ("Agent / client lists", "the relay accepts only registered Device IDs"),
    ("Relay token", "shared secret to register; proven with an HMAC, never sent as is"),
    ("Session log", "agent to relay, off by default, with retention"),
    ("Session resume", "sessions survive network drops and resume automatically"),
    ("Resource saving", "profiles and memory limits; idle CPU near zero"),
]
fh, fr = font(True, 13), font(False, 12)
heights = [20 + 16 * len(wrap(b, fr, SW - 50)) + 12 for _, b in side]
gap = (1254 - 12 - 160 - sum(heights)) / (len(side) - 1)  # sebar rata sampai dasar panel
iy = 160
for (head, body), ih in zip(side, heights):
    lines = wrap(body, fr, SW - 50)
    box(SX + 12, iy, SW - 24, ih, PURPLE_I, PURPLE_E, r=8, width=1)
    text(SX + 24, iy + 8, head, fh, TXT)
    for i, ln in enumerate(lines):
        text(SX + 24, iy + 27 + 16 * i, ln, fr, MUTED)
    iy += ih + gap

img.save(OUT, optimize=True)
print("tersimpan:", os.path.abspath(OUT), img.size, "sisi bawah panel samping:", iy)
