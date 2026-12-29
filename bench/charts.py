#!/usr/bin/env python3
"""Draws docs/*.svg from bench/results/milenage.txt."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RED, PINK, GREY, DARK, BLUE = "#c8102e", "#e8828f", "#b9bdc4", "#555b66", "#3b82c4"


def results():
    out, impl = {}, None
    for line in (ROOT / "bench/results/milenage.txt").read_text().splitlines():
        if line.startswith("== "):
            impl = line[3:].split()[0]
        m = re.match(r"bench (tuned |lib +)?(\S+) +(\d+) ns", line)
        if m:
            name = "Go library" if (m[1] or "").startswith("lib") else impl
            out[(name, m[2])] = int(m[3])
    return out


def chart(path, title, groups, series, data):
    """groups: [(label, {series name: mode})]; series: [(name, key, colour)]."""
    width, left, bar, gap = 820, 210, 17, 16
    right = width - 90
    top = 78
    values = [data[(key, modes[name])] for _, modes in groups for name, key, _ in series if name in modes]
    scale = (right - left) / max(values)
    height = top + sum(len(m) * (bar + 3) + gap for _, m in groups) + 6
    s = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" width="{width}" height="{height}" '
         f'font-family="-apple-system, Segoe UI, Helvetica, Arial, sans-serif" role="img" aria-label="{title}">',
         f'<rect width="{width}" height="{height}" rx="8" fill="#ffffff"/>',
         f'<text x="20" y="30" font-size="17" font-weight="600" fill="#1a1a1a">{title}</text>']
    x = 20
    for name, _, colour in series:
        s.append(f'<rect x="{x}" y="44" width="12" height="12" rx="2" fill="{colour}"/>'
                 f'<text x="{x + 18}" y="55" font-size="13" fill="#444">{name}</text>')
        x += 40 + 7.2 * len(name)
    y = top
    for label, modes in groups:
        rows = [(n, k, c) for n, k, c in series if n in modes]
        s.append(f'<text x="{left - 12}" y="{y + len(rows) * (bar + 3) / 2 + 3}" font-size="13" text-anchor="end" fill="#1a1a1a">{label}</text>')
        for name, key, colour in rows:
            v = data[(key, modes[name])]
            s.append(f'<rect x="{left}" y="{y}" width="{max(v * scale, 2):.1f}" height="{bar}" rx="2" fill="{colour}"/>'
                     f'<text x="{left + v * scale + 6:.1f}" y="{y + 13}" font-size="12" fill="#1a1a1a">{v:,} ns</text>')
            y += bar + 3
        y += gap
    s.append("</svg>")
    path.write_text("\n".join(s) + "\n")


def main():
    d = results()
    series = [("Blood, software AES", "Blood", PINK), ("Blood, CPU AES", "Blood", RED),
              ("C, CommonCrypto", "C", GREY), ("C, no library", "C-tuned", DARK), ("Go", "Go", BLUE)]

    def group(label, mode, hw):
        return (label, {"Blood, software AES": mode, "Blood, CPU AES": hw,
                        "C, CommonCrypto": mode, "C, no library": mode, "Go": mode})

    chart(ROOT / "docs/vectors.svg", "ns per LTE vector, including about 70 ns of harness (lower is better)",
          [group("One vector", "one", "hw-one"), group("Four per request", "four", "hw-four"),
           group("Key not cached", "cold", "hw-cold")], series, d)
    chart(ROOT / "docs/parts.svg", "Where the time goes",
          [group("MILENAGE only (AES)", "aka", "hw-aka"),
           ("K_ASME only (HMAC)", {"Blood, CPU AES": "kdf", "C, CommonCrypto": "kdf",
                                   "C, no library": "kdf", "Go": "kdf"})],
          series, d)


if __name__ == "__main__":
    main()
