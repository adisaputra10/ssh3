"""Membuat video simulasi ssh3 vs SSH2: ssh3-vs-ssh2.mp4 dan ssh3-vs-ssh2.gif.

Pemakaian: python docs/media/make_video.py        (perlu Pillow dan ffmpeg)
Suara:     narasi bahasa Indonesia dibuat bila paket `edge-tts` terpasang (pip install edge-tts; teks narasi
           dikirim ke layanan suara Microsoft). Musik latar disintesis skrip ini sendiri. GIF selalu tanpa suara.
Opsi:      --still DETIK FILE.png                  (simpan satu frame untuk diperiksa)
Angka benchmark diambil dari docs/BENCHMARK-ULANG-2026-12-20.md.
"""
import array
import importlib.util
import math
import os
import subprocess
import sys
import tempfile
import time
import wave

from PIL import Image, ImageDraw, ImageFont

W, H, FPS = 1280, 720, 24
HERE = os.path.dirname(os.path.abspath(__file__))

BG, PANEL, LINE = (13, 17, 23), (22, 27, 34), (48, 54, 61)
TXT, DIM = (230, 237, 243), (139, 148, 158)
GREEN, BLUE, ORANGE, RED, PURPLE = (63, 185, 80), (88, 166, 255), (210, 153, 34), (248, 81, 73), (188, 140, 255)


def _font(names, size):
    for n in names:
        for d in ("C:/Windows/Fonts/", "/usr/share/fonts/truetype/dejavu/", ""):
            try:
                return ImageFont.truetype(d + n, size)
            except OSError:
                pass
    raise SystemExit("font tidak ditemukan: " + ", ".join(names))


CACHE = {}


def F(size, style="r"):
    names = {"r": ["segoeui.ttf", "DejaVuSans.ttf"], "b": ["segoeuib.ttf", "DejaVuSans-Bold.ttf"],
             "m": ["consola.ttf", "DejaVuSansMono.ttf"]}[style]
    key = (size, style)
    if key not in CACHE:
        CACHE[key] = _font(names, size)
    return CACHE[key]


def clamp(x):
    return max(0.0, min(1.0, x))


def ease(x):
    x = clamp(x)
    return x * x * (3 - 2 * x)


def mix(a, b, t):
    return tuple(int(a[i] + (b[i] - a[i]) * clamp(t)) for i in range(3))


def text(d, xy, s, size=24, color=TXT, style="r", anchor="la"):
    d.text(xy, s, font=F(size, style), fill=color, anchor=anchor)


def box(d, rect, outline=LINE, fill=PANEL, width=2, r=12):
    d.rounded_rectangle(rect, r, fill=fill, outline=outline, width=width)


def node(d, cx, cy, title, sub="", color=BLUE, w=170, h=76):
    box(d, (cx - w // 2, cy - h // 2, cx + w // 2, cy + h // 2), outline=color)
    text(d, (cx, cy - (12 if sub else 0)), title, 22, TXT, "b", "mm")
    if sub:
        text(d, (cx, cy + 17), sub, 16, DIM, anchor="mm")


def arrow(d, x1, x2, y, label, color, p):
    """Paket bergerak dari x1 ke x2 (p = 0..1); label tinggal setelah sampai."""
    if p <= 0:
        return
    x = x1 + (x2 - x1) * ease(p)
    d.line((x1, y, x, y), fill=color, width=3)
    s = 1 if x2 > x1 else -1
    d.polygon([(x, y), (x - 12 * s, y - 7), (x - 12 * s, y + 7)], fill=color)
    text(d, ((x1 + x2) / 2, y - 6), label, 16, mix(BG, TXT, p * 2), anchor="mb")


def header(d, title, sub=""):
    text(d, (48, 30), title, 38, TXT, "b")
    if sub:
        text(d, (50, 84), sub, 20, DIM)


def columns(d, left="SSH2 (OpenSSH)", right="SSH3 (proyek ini)"):
    box(d, (36, 126, 628, 668), outline=mix(LINE, ORANGE, .5))
    box(d, (652, 126, 1244, 668), outline=mix(LINE, GREEN, .5))
    text(d, (332, 150), left, 26, ORANGE, "b", "mm")
    text(d, (948, 150), right, 26, GREEN, "b", "mm")


# ---------------------------------------------------------------- adegan

def s_title(d, t, dur):
    a = ease(t / .8)
    text(d, (W / 2, 210 + (1 - a) * 30), "ssh3", 130, mix(BG, TXT, a), "b", "mm")
    text(d, (W / 2, 320), "SSH di atas QUIC, siap post-quantum", 36, mix(BG, BLUE, ease((t - .5) / .8)), anchor="mm")
    chips = [("PQC", PURPLE), ("Relay + Agent", GREEN), ("Resume sesi", BLUE), ("OIDC/SSO", ORANGE), ("Fallback SSH2", DIM)]
    x = 160
    for i, (name, c) in enumerate(chips):
        w = int(F(22, "b").getlength(name)) + 40
        if t > 1.2 + i * .25:
            box(d, (x, 400, x + w, 446), outline=c, r=23)
            text(d, (x + w / 2, 423), name, 22, c, "b", "mm")
        x += w + 20
    text(d, (W / 2, 530), "Simulasi dan perbandingan dengan SSH2", 26, mix(BG, DIM, ease((t - 2.4) / .8)), anchor="mm")


def s_connect(d, t, dur):
    header(d, "1. Membuka koneksi", "Laptop ke VM lewat internet (median 15 koneksi). Animasi diperlambat.")
    columns(d)
    for cx, col in ((332, ORANGE), (948, GREEN)):
        node(d, cx - 215, 220, "Klien", color=col, w=120, h=56)
        node(d, cx + 215, 220, "Server", color=col, w=120, h=56)
        for x in (cx - 215, cx + 215):
            d.line((x, 250, x, 560), fill=LINE, width=2)
    l, r = 117, 547
    steps = [(l, r, "TCP SYN"), (r, l, "TCP SYN-ACK"), (l, r, "ACK + versi SSH"), (r, l, "KEXINIT"),
             (l, r, "pertukaran kunci"), (r, l, "kunci host"), (l, r, "autentikasi"), (r, l, "OK")]
    for i, (a, b, s) in enumerate(steps):
        arrow(d, a, b, 285 + i * 36, s, ORANGE, (t - .6 - i * .82) / .8)
    l, r = 733, 1163
    steps = [(l, r, "QUIC + TLS 1.3 (X25519MLKEM768)"), (r, l, "TLS selesai"),
             (l, r, "CONNECT + bukti kunci"), (r, l, "200 OK: sesi siap")]
    for i, (a, b, s) in enumerate(steps):
        arrow(d, a, b, 285 + i * 36, s, GREEN, (t - .6 - i * .82) / .8)
    for cx, ms, col, end in ((332, 491, ORANGE, .6 + 8 * .82), (948, 237, GREEN, .6 + 4 * .82)):
        done = t >= end
        val = int(ms * clamp((t - .6) / (end - .6)))
        text(d, (cx, 612), f"{val} ms", 52, col if done else TXT, "b", "mm")
        if done:
            text(d, (cx, 650), "tersambung", 18, col, anchor="mm")


def s_pqc(d, t, dur):
    header(d, "2. Post-quantum cryptography (PQC)", "Melawan 'rekam sekarang, buka nanti' oleh komputer kuantum")
    columns(d)
    rows = [("Pertukaran kunci", "OpenSSH 10: ML-KEM hybrid", ORANGE, "X25519MLKEM768", GREEN),
            ("", "klien lama / ssh Windows: curve25519", DIM, "selalu hybrid di jalur SSH3", DIM),
            ("Identitas (tanda tangan)", "Ed25519 / RSA / ECDSA (klasik)", RED, "ML-DSA-65 + Ed25519", GREEN),
            ("", "belum ada tanda tangan PQC", DIM, "komposit: dua-duanya harus sah", DIM),
            ("Pembuktian", "ssh -v (lihat baris kex)", ORANGE, "ssh3 version HOST", GREEN)]
    y = 190
    for i, (label, a, ca, b, cb) in enumerate(rows):
        if t < .5 + i * .8:
            break
        if label:
            lw = F(18, "b").getlength(label) / 2 + 14
            box(d, (W / 2 - lw, y - 13, W / 2 + lw, y + 13), outline=BLUE, fill=BG, width=1, r=12)
            text(d, (W / 2, y), label, 18, BLUE, "b", "mm")
            y += 22
        for x, s, c in ((60, a, ca), (676, b, cb)):
            box(d, (x, y, x + 544, y + 50), outline=mix(LINE, c, .6), fill=BG, r=8)
            text(d, (x + 272, y + 25), s, 22, c, "b" if c != DIM else "r", "mm")
        y += 66


def s_relay(d, t, dur):
    header(d, "3. Mesin di balik NAT: relay dan agent", "Akses lewat nama, tanpa membuka port masuk")
    columns(d)
    node(d, 120, 320, "Klien", color=ORANGE, w=120)
    node(d, 332, 320, "Jump host", "port terbuka", ORANGE, 150)
    node(d, 544, 320, "Server", "harus terjangkau", ORANGE, 140)
    arrow(d, 182, 255, 320, "", ORANGE, (t - .5) / .8)
    arrow(d, 409, 472, 320, "", ORANGE, (t - 1.3) / .8)
    if t > 2.3:
        text(d, (332, 440), "ssh -J jump user@server", 24, TXT, "m", "mm")
        text(d, (332, 490), "Server di balik NAT perlu", 20, DIM, anchor="mm")
        text(d, (332, 518), "reverse tunnel atau VPN", 20, DIM, anchor="mm")
    node(d, 736, 320, "Klien", color=GREEN, w=120)
    node(d, 948, 320, "Relay", "buta isi sesi", GREEN, 150)
    node(d, 1160, 320, "Agent", "di balik NAT", GREEN, 140)
    arrow(d, 1088, 1025, 320, "", PURPLE, (t - .5) / .8)
    if t > 1.3:
        text(d, (1057, 268), "daftar (keluar)", 16, PURPLE, anchor="mm")
        d.line((798, 320, 871, 320), fill=GREEN, width=3)
        for x1, x2 in ((798, 871), (1025, 1088)):
            d.line((x1, 320, x2, 320), fill=GREEN, width=3)
            for k in range(2):
                p = ((t * .9 + k / 2) % 1)
                x = x1 + (x2 - x1) * p
                d.ellipse((x - 6, 314, x + 6, 326), fill=GREEN)
    if t > 2.3:
        text(d, (948, 440), "ssh3 ls      ssh3 user@web1", 24, TXT, "m", "mm")
    if t > 3.6:
        box(d, (690, 480, 1206, 590), outline=mix(LINE, PURPLE, .7), fill=BG)
        text(d, (948, 510), "Enkripsi ujung ke ujung klien \u2194 agent", 21, PURPLE, "b", "mm")
        text(d, (948, 542), "Relay hanya meneruskan paket UDP", 19, DIM, anchor="mm")
        text(d, (948, 568), "catatan sesi (opsional) dilaporkan agent", 19, DIM, anchor="mm")


def s_resume(d, t, dur):
    header(d, "4. Koneksi putus (ganti Wi-Fi, laptop tidur)", "Perintah panjang sedang berjalan")
    columns(d)
    cut, back = 3.0, 5.5
    for x0, ssh3 in ((60, False), (676, True)):
        box(d, (x0, 182, x0 + 544, 560), fill=(1, 4, 9), r=8)
        lines = ["$ ./backup.sh"]
        n = int(clamp((t - .4) / (cut - .4)) * 5)
        lines += [f"menyalin berkas {i + 1}/10" for i in range(n)]
        colors = [TXT] * len(lines)
        if t >= cut:
            if ssh3:
                lines.append("... jaringan putus, menunggu"), colors.append(ORANGE)
                if t >= back:
                    lines.append("... tersambung lagi (resume)"), colors.append(GREEN)
                    m = int(clamp((t - back) / 1.6) * 5)
                    lines += [f"menyalin berkas {i + 6}/10" for i in range(m)]
                    colors += [TXT] * m
            else:
                lines.append("client_loop: send disconnect: Broken pipe"), colors.append(RED)
                if t >= back:
                    lines.append("sesi hilang; harus login ulang"), colors.append(RED)
                    lines.append("(kecuali memakai tmux/screen)"), colors.append(DIM)
        for i, (s, c) in enumerate(zip(lines, colors)):
            text(d, (x0 + 18, 196 + i * 25), s, 18, c, "m")
    if cut <= t < back:
        for cx in (332, 948):
            box(d, (cx - 130, 580, cx + 130, 624), outline=RED, r=20)
            text(d, (cx, 602), "JARINGAN PUTUS", 22, RED, "b", "mm")
    elif t >= back + 1:
        text(d, (948, 602), "output diputar ulang tanpa duplikasi", 22, GREEN, "b", "mm")
        text(d, (332, 602), "mulai dari awal", 22, ORANGE, "b", "mm")


def s_compat(d, t, dur):
    header(d, "5. Tetap cocok dengan SSH2, plus SSO dan catatan sesi", "Satu biner, port 22")
    node(d, 180, 260, "ssh3 user@host", "perintah yang sama", BLUE, 250, 90)
    node(d, 1060, 200, "Server ssh3", "UDP 22: SSH3", GREEN, 240, 80)
    node(d, 1060, 340, "Server sshd lama", "TCP 22: SSH2", ORANGE, 240, 80)
    arrow(d, 310, 935, 215, "1) coba SSH3 (UDP 22)", GREEN, (t - .5) / 1.2)
    arrow(d, 310, 935, 340, "2) tidak dijawab: otomatis SSH2", ORANGE, (t - 2.0) / 1.2)
    cards = [("OIDC / SSO", "ssh3 login: sertifikat pendek,", "tanpa sebar authorized_keys", ORANGE),
             ("Catatan sesi", "relay menyimpan perintah per agent", "dengan retensi (bawaan: mati)", PURPLE),
             ("Satu biner", "klien, server, relay, agent", "Linux dan Windows", BLUE)]
    for i, (a, b, c, col) in enumerate(cards):
        if t > 3.4 + i * .6:
            x = 60 + i * 396
            box(d, (x, 450, x + 368, 610), outline=col)
            text(d, (x + 184, 488), a, 28, col, "b", "mm")
            text(d, (x + 184, 538), b, 18, TXT, anchor="mm")
            text(d, (x + 184, 568), c, 18, DIM, anchor="mm")


def bars(d, x, y, title, unit, a, b, p, lower_better=False):
    box(d, (x, y, x + 584, y + 166))
    text(d, (x + 20, y + 12), title, 22, TXT, "b")
    text(d, (x + 564, y + 16), "lebih kecil lebih baik" if lower_better else "lebih besar lebih baik", 15, DIM, anchor="ra")
    win3 = (b < a) if lower_better else (b > a)
    top = max(a, b)
    for i, (name, v, col, win) in enumerate((("SSH2", a, ORANGE, not win3), ("SSH3", b, GREEN, win3))):
        yy = y + 58 + i * 48
        text(d, (x + 20, yy + 14), name, 20, col, "b", "lm")
        w = 340 * v / top * ease(p)
        d.rounded_rectangle((x + 90, yy, x + 90 + max(w, 6), yy + 28), 6, fill=col if win else mix(PANEL, col, .55))
        s = f"{v * ease(p):.1f}".replace(".", ",") if v % 1 else f"{int(v * ease(p))}"
        text(d, (x + 102 + w, yy + 14), f"{s} {unit}", 19, TXT, "b" if win else "r", "lm")


def s_bench(d, t, dur):
    header(d, "6. Keunggulan SSH3 di benchmark", "20 Des 2026, skenario internet, latensi tinggi, dan buka koneksi. Hasil lengkap ada di docs/.")
    items = [(36, 122, "Koneksi lewat internet", "ms", 491, 237, True),
             (660, 122, "Download lewat internet", "MB/s", 5.47, 8.47, False),
             (36, 304, "Upload lewat internet", "MB/s", 6.78, 7.71, False),
             (660, 304, "Koneksi lab, RTT 50 ms", "ms", 746, 266, True),
             (36, 486, "Download lab, RTT 50 ms", "MB/s", 16.6, 30.5, False),
             (660, 486, "Upload lab, RTT 50 ms", "MB/s", 15.6, 28.5, False)]
    for i, (x, y, *rest) in enumerate(items):
        if t > .4 + i * 1.0:
            title, unit, a, b, low = rest
            bars(d, x, y, title, unit, a, b, (t - .4 - i * 1.0) / .9, low)


def s_end(d, t, dur):
    header(d, "Ringkasan")
    rows = [("Fitur", "SSH2 (OpenSSH)", "SSH3"),
            ("Pertukaran kunci PQC", "versi baru", "ya, selalu"), ("Tanda tangan PQC", "belum", "ya"),
            ("Relay akses lewat nama", "perlu alat lain", "bawaan"), ("Sesi pulih setelah putus", "perlu tmux/mosh", "bawaan"),
            ("Login OIDC/SSO", "perlu alat lain", "bawaan"), ("Buka koneksi lewat internet", "491 ms", "237 ms"),
            ("Transfer di latensi tinggi", "16,6 MB/s", "30,5 MB/s"), ("Fallback ke server SSH2", "-", "otomatis")]
    for i, (a, b, c) in enumerate(rows):
        if t < .2 + i * .3:
            break
        y = 104 + i * 54
        box(d, (60, y, 1220, y + 48), fill=PANEL if i else BG, r=8)
        head = i == 0
        text(d, (84, y + 24), a, 22, TXT, "b" if head else "r", "lm")
        text(d, (690, y + 24), b, 22, ORANGE, "b", "mm")
        text(d, (1030, y + 24), c, 22, GREEN, "b", "mm")
    if t > 3.5:
        text(d, (W / 2, 632), "sudo add-apt-repository ppa:adisaputra10/ssh3", 24, TXT, "m", "mm")
        text(d, (W / 2, 674), "github.com/adisaputra10/ssh3", 24, BLUE, "b", "mm")


SCENES = [(s_title, 5), (s_connect, 10), (s_pqc, 9), (s_relay, 9), (s_resume, 10), (s_compat, 8), (s_bench, 12), (s_end, 9)]
TOTAL = sum(d for _, d in SCENES)

VOICE = "id-ID-GadisNeural"
NARRATION = [  # satu kalimat atau lebih per adegan, urutannya sama dengan SCENES
    "Kenalkan, S S H tiga. S S H di atas QUIC, siap menghadapi era post-quantum.",
    "Membuka koneksi lewat internet jadi jauh lebih cepat: dua ratus tiga puluh tujuh milidetik, "
    "dibanding empat ratus sembilan puluh satu pada S S H dua.",
    "Pertukaran kunci selalu memakai hybrid M L KEM, dan identitasnya sudah ditandatangani dengan "
    "algoritma post-quantum M L D S A.",
    "Mesin di balik NAT cukup mendaftar ke relay. Anda masuk lewat nama, tanpa membuka port, "
    "dan relay tidak bisa membaca isi sesi.",
    "Kalau jaringan putus, sesi tidak hilang. Begitu tersambung lagi, pekerjaan dilanjutkan tanpa output ganda.",
    "Tetap cocok dengan S S H dua: bila server belum mendukung, klien otomatis pindah. "
    "Ada juga login S S O dan catatan sesi.",
    "Di benchmark, S S H tiga unggul untuk koneksi dan transfer lewat internet serta jaringan berlatensi tinggi.",
    "Pasang sekarang lewat P P A Ubuntu atau installer Windows. Selengkapnya ada di GitHub.",
]


def narrate(folder):
    """Buat audio tiap adegan; adegan diperpanjang bila narasinya lebih lama. Hasil: [(berkas, mulai)]."""
    global TOTAL
    clips, start = [], 0
    for i, ((fn, dur), line) in enumerate(zip(SCENES, NARRATION)):
        f = os.path.join(folder, f"n{i}.mp3")
        for attempt in range(5):  # layanan kadang menjawab 503 sesaat
            r = subprocess.run([sys.executable, "-m", "edge_tts", "--voice", VOICE, "--text", line, "--write-media", f],
                               capture_output=True)
            if r.returncode == 0:
                break
            time.sleep(3 * (attempt + 1))
        else:
            raise SystemExit("edge-tts gagal: " + r.stderr.decode(errors="replace")[-300:])
        length = float(subprocess.check_output(["ffprobe", "-v", "error", "-show_entries", "format=duration",
                                                "-of", "csv=p=0", f]))
        dur = max(dur, int(length + 1.6))
        SCENES[i] = (fn, dur)
        clips.append((f, start + .4))
        start += dur
    TOTAL = start
    return clips


def make_music(path, seconds, rate=22050):
    """Musik latar asli: pad lembut C - Am - F - G dan arpeggio pelan."""
    def hz(n):  # nomor MIDI ke Hz
        return 440.0 * 2 ** ((n - 69) / 12)

    chords = [(48, 60, 64, 67), (45, 57, 60, 64), (41, 57, 60, 65), (43, 55, 59, 62)]
    bar, tau = 4.0, 2 * math.pi
    out = array.array("h", bytes(2 * int(seconds * rate)))
    for i in range(len(out)):
        t = i / rate
        k, u = int(t // bar), t % bar
        notes = chords[k % len(chords)]
        env = min(1.0, u / .8, (bar - u) / .8)
        v = sum(math.sin(tau * hz(n) * t) + .25 * math.sin(tau * 2 * hz(n) * t) for n in notes) * env * .09
        step = u % .5
        f = hz(notes[1 + int(u / .5) % 3] + 12)
        v += math.sin(tau * f * t) * math.exp(-6 * step) * min(1.0, step / .01) * .16
        fade = min(1.0, t / 2, (seconds - t) / 3)
        out[i] = int(max(-1.0, min(1.0, v * fade)) * 26000)
    if sys.byteorder == "big":
        out.byteswap()
    with wave.open(path, "wb") as w:
        w.setnchannels(1)
        w.setsampwidth(2)
        w.setframerate(rate)
        w.writeframes(out.tobytes())


def add_audio(video, music, clips):
    """Gabungkan musik latar dan narasi; musik mengecil sendiri saat narasi berbunyi."""
    cmd, chains = ["ffmpeg", "-y", "-loglevel", "error", "-i", video, "-i", music], []
    for i, (f, at) in enumerate(clips):
        cmd += ["-i", f]
        chains.append(f"[{i + 2}:a]adelay={int(at * 1000)}:all=1[a{i}]")
    if clips:
        chains.append("".join(f"[a{i}]" for i in range(len(clips)))
                      + f"amix=inputs={len(clips)}:normalize=0,apad,aresample=44100,asplit[voice][key]")
        chains.append("[1:a]aresample=44100,volume=0.45[bg]")
        chains.append("[bg][key]sidechaincompress=threshold=0.02:ratio=6:attack=40:release=600[duck]")
        chains.append("[duck][voice]amix=inputs=2:duration=first:normalize=0,alimiter=limit=0.95[a]")
    else:
        chains.append("[1:a]aresample=44100,volume=0.6[a]")
    out = video + ".audio.mp4"
    cmd += ["-filter_complex", ";".join(chains), "-map", "0:v", "-map", "[a]", "-c:v", "copy", "-c:a", "aac",
            "-b:a", "128k", "-shortest", "-movflags", "+faststart", out]
    subprocess.run(cmd, check=True)
    os.replace(out, video)


def frame(t):
    start = 0
    for fn, dur in SCENES:
        if t < start + dur or (fn, dur) == SCENES[-1]:
            break
        start += dur
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)
    local = t - start
    fn(d, local, dur)
    fade = min(clamp(local / .35), clamp((dur - local) / .35))
    if fade < 1:
        img = Image.blend(Image.new("RGB", (W, H), BG), img, fade)
        d = ImageDraw.Draw(img)
    d.rectangle((0, H - 5, W * t / TOTAL, H), fill=BLUE)
    return img


def main():
    if len(sys.argv) == 4 and sys.argv[1] == "--still":
        frame(float(sys.argv[2])).save(sys.argv[3])
        return
    mp4 = os.path.join(HERE, "ssh3-vs-ssh2.mp4")
    gif = os.path.join(HERE, "ssh3-vs-ssh2.gif")
    tmp = tempfile.TemporaryDirectory()
    clips = narrate(tmp.name) if importlib.util.find_spec("edge_tts") else []
    p = subprocess.Popen(["ffmpeg", "-y", "-loglevel", "error", "-f", "rawvideo", "-pix_fmt", "rgb24",
                          "-s", f"{W}x{H}", "-r", str(FPS), "-i", "-", "-c:v", "libx264", "-pix_fmt", "yuv420p",
                          "-crf", "23", "-movflags", "+faststart", mp4], stdin=subprocess.PIPE)
    for i in range(TOTAL * FPS):
        p.stdin.write(frame(i / FPS).tobytes())
    p.stdin.close()
    if p.wait():
        raise SystemExit("ffmpeg gagal")
    music = os.path.join(tmp.name, "music.wav")
    make_music(music, TOTAL)
    add_audio(mp4, music, clips)
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-i", mp4, "-vf",
                    "fps=8,scale=960:-1:flags=lanczos,split[a][b];[a]palettegen=max_colors=96:stats_mode=diff[p];"
                    "[b][p]paletteuse=dither=none:diff_mode=rectangle", "-loop", "0", gif], check=True)
    for f in (mp4, gif):
        print(f, round(os.path.getsize(f) / 1e6, 2), "MB")


if __name__ == "__main__":
    main()
