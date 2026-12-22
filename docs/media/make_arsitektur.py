"""Membuat docs/arsitektur.png (gambaran besar ssh3). Jalankan: python docs/media/make_arsitektur.py"""
import math
import os

from PIL import Image, ImageDraw, ImageFont

S = 2  # skala render; semua koordinat di bawah dalam piksel dasar
W, H = 1300, 800
OUT = os.path.join(os.path.dirname(__file__), "..", "arsitektur.png")

INK, MUTED, LINE = "#1f2933", "#52606d", "#9aa5b1"
BG = "#ffffff"
C_KLIEN, C_SERVER, C_RELAY, C_AGENT, C_CA = "#e3f0ff", "#e6f6ec", "#fff1dc", "#f1e8ff", "#f0f2f5"
E_KLIEN, E_SERVER, E_RELAY, E_AGENT, E_CA = "#2f6fb5", "#2e8b57", "#d98200", "#7a4fc2", "#7b8794"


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


def text_w(t, f):
    b = d.textbbox((0, 0), t, font=f)
    return (b[2] - b[0]) / S


def wrap(t, f, width):
    lines, cur = [], ""
    for word in t.split():
        trial = (cur + " " + word).strip()
        if text_w(trial, f) <= width or not cur:
            cur = trial
        else:
            lines.append(cur)
            cur = word
    if cur:
        lines.append(cur)
    return lines


def box(x, y, w, h, fill, edge, r=14, width=2):
    d.rounded_rectangle(sc(x, y, x + w, y + h), radius=r * S, fill=fill, outline=edge, width=width * S)


def label(x, y, t, f, fill=INK, anchor="la"):
    d.text((x * S, y * S), t, font=f, fill=fill, anchor=anchor)


def group(x, y, w, h, title, sub, fill, edge, items):
    if h is None:  # tinggi menyesuaikan isi
        fr = font(False, 13)
        h = (62 if sub else 46) + sum(32 + 18 * len(wrap(b, fr, w - 48)) + 8 for _, b in items) + 6
    box(x, y, w, h, fill, edge)
    label(x + 16, y + 12, title, font(True, 18), edge)
    if sub:
        label(x + 16, y + 38, sub, font(False, 13), MUTED)
    cy = y + (62 if sub else 46)
    for head, body in items:
        fb, fr = font(True, 14), font(False, 13)
        lines = wrap(body, fr, w - 48) if body else []
        ih = 12 + 20 + 18 * len(lines)
        box(x + 14, cy, w - 28, ih, "#ffffff", edge, r=8, width=1)
        label(x + 26, cy + 8, head, fb)
        for i, ln in enumerate(lines):
            label(x + 26, cy + 30 + 18 * i, ln, fr, MUTED)
        cy += ih + 8
    return h


def arrow(p, q, color, text=None, dashed=False, tpos="above", both=False, width=3):
    (x1, y1), (x2, y2) = p, q
    if dashed:
        L = math.hypot(x2 - x1, y2 - y1)
        n = int(L / 12)
        for i in range(0, n, 2):
            a, b = i / n, min((i + 1) / n, 1)
            d.line(sc(x1 + (x2 - x1) * a, y1 + (y2 - y1) * a, x1 + (x2 - x1) * b, y1 + (y2 - y1) * b),
                   fill=color, width=width * S)
    else:
        d.line(sc(x1, y1, x2, y2), fill=color, width=width * S)

    def head(tip, frm):
        ang = math.atan2(tip[1] - frm[1], tip[0] - frm[0])
        a = 11
        pts = [tip,
               (tip[0] - a * math.cos(ang - 0.4), tip[1] - a * math.sin(ang - 0.4)),
               (tip[0] - a * math.cos(ang + 0.4), tip[1] - a * math.sin(ang + 0.4))]
        d.polygon([(px * S, py * S) for px, py in pts], fill=color)

    head(q, p)
    if both:
        head(p, q)
    if text:
        f = font(False, 12)
        mx, my = (x1 + x2) / 2, (y1 + y2) / 2
        off = -9 if tpos == "above" else 9
        for k, ln in enumerate(text.split("\n")):
            ty = my + off + (k * 15 if tpos != "above" else (k - len(text.split("\n")) + 1) * 15) - (8 if tpos == "above" else 0)
            label(mx, ty, ln, f, color, "ma")


def poly(pts, color, width=3):
    for a, b in zip(pts, pts[1:-1] + [pts[-2]]):
        pass
    d.line([(x * S, y * S) for x, y in pts[:-1]], fill=color, width=width * S, joint="curve")
    arrow(pts[-2], pts[-1], color, width=width)


label(W / 2, 14, "ssh3 architecture: one binary, four roles", font(True, 24), INK, "ma")

# --- kotak ---
group(40, 110, 300, None, "Client machine", "ssh3 USER@HOST  /  ssh3 NAME", C_KLIEN, E_KLIEN, [
    ("Client CLI", "ls, run, connect, login"),
    ("negotiate", "choose the protocol: SSH3.5 or SSH2"),
    ("router", "direct path, or via relay if it fails"),
    ("pinstore", "pins.json: trusted host keys"),
])
group(540, 70, 340, None, "Server", "server role, UDP 22 and TCP 22", C_SERVER, E_SERVER, [
    ("Listener SSH3.5", "QUIC + HTTP/3, UDP 22, PQC"),
    ("Listener SSH2", "TCP 22, regular SSH2 clients"),
    ("service", "exec, shell, PTY, SFTP, OS users, audit"),
    ("session", "replay ring buffer for session resume"),
])
group(540, 470, 340, None, "Public relay", "relay role, UDP 4433", C_RELAY, E_RELAY, [
    ("control", "agent registry, names, ls, token, session log"),
    ("data", "forwards UDP packets (blind relay)"),
])
group(1010, 470, 250, None, "Machine behind NAT", "agent role, no inbound port", C_AGENT, E_AGENT, [
    ("Agent", "registers with the relay (outbound)"),
    ("Listener SSH3.5", "on top of VConn, then service"),
])
group(40, 540, 140, 70, "CA SSO", "ssh3 ca", C_CA, E_CA, [])
group(200, 540, 140, 70, "IdP OIDC", "Keycloak, Google", C_CA, E_CA, [])

# --- panah ---
arrow((340, 190), (540, 190), E_SERVER, "UDP 22 · QUIC\n(direct)")
arrow((340, 330), (540, 330), E_SERVER, "TCP 22 · SSH2\n(fallback)")
poly([(340, 395), (440, 395), (440, 560), (540, 560)], E_RELAY)
label(444, 566, "CONNECT-UDP", font(False, 12), E_RELAY)
arrow((880, 520), (1010, 520), E_AGENT, "whole QUIC packets")
arrow((1010, 600), (880, 600), E_RELAY, "register + token\n+ session log", tpos="below")
arrow((110, 410), (110, 540), E_CA, dashed=True)
label(120, 470, "ssh3 login", font(False, 12), E_CA)
arrow((180, 575), (200, 575), E_CA, width=2)

# --- banner ---
box(40, 700, 960, 76, "#fffbea", "#d9b300", r=12)
fb, fr = font(True, 15), font(False, 14)
label(58, 712, "Session encrypted end to end", fb, INK)
for i, ln in enumerate(wrap("QUIC between the client and the agent, nested inside CONNECT-UDP. The relay only forwards encrypted UDP "
                            "packets and never holds the session keys. The token only guards agent registration.", fr, 920)):
    label(58, 736 + 18 * i, ln, fr, MUTED)

img = img.resize((W * 2 // 1, H * 2 // 1)) if S == 1 else img
img.save(OUT, optimize=True)
print("tersimpan:", os.path.abspath(OUT), img.size)
