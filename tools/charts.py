#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Draws the README's charts as SVG files, one for GitHub's light theme and
one for its dark one, from the numbers in docs/benchmarks.md.

    tools/charts.py            write docs/img/charts/*.svg
    tools/charts.py --check    fail if they aren't what this would write"""
import math
import os
import sys

OUT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "docs", "img", "charts")
THEMES = {
    "light": {"ink": "#191919", "soft": "#5c6370", "line": "#d9dde3", "us": "#257de0", "other": "#a4abb6", "page": "#ffffff"},
    "dark": {"ink": "#efefef", "soft": "#9da7b3", "line": "#30363d", "us": "#338ced", "other": "#6b7480", "page": "#0d1117"},
}
FONT = "system-ui, -apple-system, 'Segoe UI', 'Noto Sans', Helvetica, Arial, sans-serif"
W = 860

# docs/benchmarks.md, "Against fail2ban, ...", GitHub's machine, medians
BLOCK_MS = [("xdp-engine", 0.7, "0.7 ms"), ("reaction", 3.9, "3.9 ms"), ("fail2ban-rs", 153, "153 ms"),
            ("fail2ban", 455, "455 ms"), ("CrowdSec", 536, "536 ms", "polling every 1 s"),
            ("CrowdSec", 8680, "8.7 s", "default settings")]
CPU_S = [("xdp-engine", 0.31, "0.31 s"), ("fail2ban-rs", 0.34, "0.34 s"), ("reaction", 0.82, "0.82 s"),
         ("fail2ban", 14.37, "14 s"), ("CrowdSec", 42.81, "43 s")]
MEMORY_MB = [("xdp-engine", 49, "49 MB"), ("fail2ban-rs", 16, "16 MB"), ("reaction", 48, "48 MB"),
             ("fail2ban", 111, "111 MB"), ("CrowdSec", 3875, "3.9 GB")]
# "Drop cost by filter and block-list size", laptop, M packets/s for one core
DROPS = [("1 address blocked", [("xdp-engine", 2.76), ("iptables", 2.81), ("nftables", 0.69)]),
         ("10,000 addresses blocked", [("xdp-engine", 2.70), ("iptables", 0.03), ("nftables", 0.61)])]
# docs/detection.md, "Refusing web attacks inline", virtual machine, µs
WEB_US = [("p50, half of the requests", 82, 136), ("p99, all but 1 in 100", 116, 246)]


class Svg:
    def __init__(self, theme, height, title, desc):
        self.c, self.h = THEMES[theme], height
        self.parts = [f'<title>{title}</title>', f'<desc>{desc}</desc>']

    def text(self, x, y, s, size=14, color="ink", anchor="middle", weight=400, over=False):
        """over: the text can cross a gridline, so it gets a rim of the page's color."""
        rim = f' stroke="{self.c["page"]}" stroke-width="5" stroke-linejoin="round" paint-order="stroke"' if over else ""
        self.parts.append(f'<text x="{x:g}" y="{y:g}" font-size="{size}" fill="{self.c[color]}" text-anchor="{anchor}"'
                          f' font-weight="{weight}"{rim}>{s}</text>')

    def line(self, x1, y1, x2, y2, color="line", width=1):
        self.parts.append(f'<line x1="{x1:g}" y1="{y1:g}" x2="{x2:g}" y2="{y2:g}" stroke="{self.c[color]}" stroke-width="{width:g}"/>')

    def dot(self, x, y, r, color):
        self.parts.append(f'<circle cx="{x:g}" cy="{y:g}" r="{r:g}" fill="{self.c[color]}"/>')

    def column(self, x, base, top, width, color):
        """Square at the baseline, rounded at the data's end."""
        r = min(4, base - top)
        self.parts.append(f'<path d="M{x:g} {base:g}V{top + r:g}q0 {-r:g} {r:g} {-r:g}h{width - 2 * r:g}q{r:g} 0 {r:g} {r:g}V{base:g}z"'
                          f' fill="{self.c[color]}"/>')

    def head(self, title, sub):
        self.text(24, 32, title, 19, anchor="start", weight=600)
        self.text(24, 55, sub, 14, "soft", "start")

    def done(self):
        return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {self.h}" width="{W}" height="{self.h}" role="img"'
                f' font-family="{FONT}">\n' + "\n".join(self.parts) + "\n</svg>\n")


def who(name):
    return "us" if name == "xdp-engine" else "other"


def numbers(theme):
    tiles = [("0.7 ms", "to block an SSH attacker", "median, after the 8th failure"),
             ("25 µs", "to judge a web request", "before your app sees it"),
             ("34–41 ns", "to drop a packet", "with 1 or 10,000 blocked"),
             ("2.7 M/s", "packets one core drops", "10,000 addresses blocked")]
    s = Svg(theme, 124, "xdp-engine in numbers", "; ".join(f"{a} {b}, {c}" for a, b, c in tiles))
    step = W / len(tiles)
    for i, (value, what, how) in enumerate(tiles):
        x = i * step + 24
        if i:
            s.line(i * step, 16, i * step, 108)
        s.text(x, 50, value, 34, "ink", "start", 650)
        s.text(x, 78, what, 14, "ink", "start", 500)
        s.text(x, 99, how, 13, "soft", "start")
    return s.done()


def block(theme):
    s = Svg(theme, 430, "Time to block an SSH password guesser", "Medians: " + "; ".join(
        f"{r[0]}{f' ({r[3]})' if len(r) > 3 else ''} {r[2]}" for r in BLOCK_MS))
    s.head("Time to block an SSH password guesser", "Median of 20 attacks on the same machine. Each step up is 10 times slower.")
    left, right, top, base = 84, W - 24, 104, 350
    lo, hi = math.log10(0.1), 4

    def y(ms):
        return base - (math.log10(ms) - lo) / (hi - lo) * (base - top)
    for v, label in ((0.1, "0.1 ms"), (1, "1 ms"), (10, "10 ms"), (100, "100 ms"), (1000, "1 s"), (10000, "10 s")):
        s.line(left, y(v), right, y(v))
        s.text(left - 12, y(v) + 5, label, 13, "soft", "end")
    step = (right - left) / len(BLOCK_MS)
    for i, r in enumerate(BLOCK_MS):
        x, c = left + step * (i + 0.5), who(r[0])
        s.line(x, base, x, y(r[1]), c, 3)
        s.dot(x, y(r[1]), 8, c)
        s.text(x, y(r[1]) - 17, r[2], 17 if c == "us" else 15, weight=650 if c == "us" else 500, over=True)
        s.text(x, base + 25, r[0], 14, weight=650 if c == "us" else 400)
        if len(r) > 3:
            s.text(x, base + 44, r[3], 12, "soft")
    s.text(24, 416, "Log scale. SSH attacks read from a log file; GitHub runner, December 2026.", 12, "soft", "start")
    return s.done()


def panel(s, x0, width, title, rows, ticks, unit, base, top):
    s.text(x0, 90, title, 15, anchor="start", weight=600)
    hi = ticks[-1]
    for v in ticks:
        y = base - v / hi * (base - top)
        s.line(x0 + 46, y, x0 + width, y)
        s.text(x0 + 38, y + 4, unit(v), 12, "soft", "end")
    step = (width - 46) / len(rows)
    for i, (name, v, label) in enumerate(rows):
        x, y = x0 + 46 + step * (i + 0.5), base - max(v / hi * (base - top), 1.5)
        s.column(x - 12, base, y, 24, who(name))
        us = who(name) == "us"
        s.text(x, y - 9, label, 14, weight=650 if us else 500, over=True)
        s.text(x, base + 22, name, 11, weight=650 if us else 400)


def cost(theme):
    s = Svg(theme, 390, "Cost of reading a 100,000-line SSH log", "CPU time: " + ", ".join(f"{n} {t}" for n, _, t in CPU_S)
            + ". Peak memory: " + ", ".join(f"{n} {t}" for n, _, t in MEMORY_MB))
    s.head("Cost of reading a 100,000-line SSH log", "Lower is better. All of each tool's processes together.")
    panel(s, 24, 392, "CPU time", CPU_S, [0, 10, 20, 30, 40, 50], lambda v: f"{v} s", 326, 122)
    panel(s, 444, 392, "Peak memory", MEMORY_MB, [0, 1000, 2000, 3000, 4000], lambda v: f"{v // 1000} GB" if v else "0", 326, 122)
    s.text(24, 376, "Default settings; GitHub runner, December 2026.", 12, "soft", "start")
    return s.done()


def drops(theme):
    s = Svg(theme, 390, "Packets one core can drop", "; ".join(
        f"{g}: " + ", ".join(f"{n} {v} million a second" for n, v in rows) for g, rows in DROPS))
    s.head("Packets one core can drop", "Millions a second, higher is better. iptables checks its rules one by one.")
    left, right, top, base = 64, W - 24, 96, 306
    for v in range(4):
        y = base - v / 3 * (base - top)
        s.line(left, y, right, y)
        s.text(left - 12, y + 4, f"{v} M" if v else "0", 13, "soft", "end")
    half = (right - left) / 2
    for g, (group, rows) in enumerate(DROPS):
        mid = left + half * (g + 0.5)
        for i, (name, v) in enumerate(rows):
            x, y = mid + (i - 1) * 104, base - max(v / 3 * (base - top), 1.5)
            us = who(name) == "us"
            s.column(x - 12, base, y, 24, who(name))
            s.text(x, y - 9, f"{v:g} M" if v < 0.1 else f"{v:.1f} M", 15, weight=650 if us else 500, over=True)
            s.text(x, base + 21, name, 13, weight=650 if us else 400)
        s.text(mid, base + 46, group, 14, "soft")
    s.text(24, 376, "Laptop (i7-13650HX), virtual link, not yet a physical card with native XDP.", 12, "soft", "start")
    return s.done()


def web(theme):
    s = Svg(theme, 240, "What the web check adds to a request", "; ".join(
        f"{n}: {a} µs without, {b} µs with xdp-engine" for n, a, b in WEB_US))
    s.head("What the web check adds to a request", "Time for one small request through nginx, in microseconds (1,000 µs = 1 ms).")
    left, right, base = 210, W - 40, 196

    def x(v):
        return left + v / 300 * (right - left)
    for v in (0, 100, 200, 300):
        s.line(x(v), 84, x(v), base)
        s.text(x(v), base + 19, f"{v} µs" if v else "0", 12, "soft")
    for i, (name, a, b) in enumerate(WEB_US):
        y = 116 + i * 52
        head, _, rest = name.partition(", ")
        s.text(24, y, head, 15, anchor="start", weight=600)
        s.text(24, y + 18, rest, 12, "soft", "start")
        s.line(x(a), y, x(b), y, "line", 3)
        s.dot(x(a), y, 7, "other")
        s.dot(x(b), y, 7, "us")
        s.text(x(a) - 14, y + 5, str(a), 14, anchor="end", over=True)
        s.text(x(b) + 14, y + 5, str(b), 14, anchor="start", weight=650, over=True)
    s.dot(W - 330, 28, 6, "other")
    s.text(W - 318, 33, "nginx alone", 13, "ink", "start")
    s.dot(W - 210, 28, 6, "us")
    s.text(W - 198, 33, "with xdp-engine", 13, "ink", "start")
    s.text(24, 234, "Virtual machine.", 12, "soft", "start")
    return s.done()


def main():
    check, stale = sys.argv[1:] == ["--check"], []
    if sys.argv[1:] and not check:
        sys.exit("usage: charts.py [--check]")
    os.makedirs(OUT, exist_ok=True)
    for draw in (numbers, block, cost, drops, web):
        for theme in THEMES:
            path, new = os.path.join(OUT, f"{draw.__name__}-{theme}.svg"), draw(theme)
            if check:
                old = open(path, encoding="utf-8").read() if os.path.exists(path) else ""
                if old != new:
                    stale.append(os.path.relpath(path))
            else:
                with open(path, "w", encoding="utf-8") as f:
                    f.write(new)
    if stale:
        sys.exit("out of date, run tools/charts.py: " + " ".join(stale))


if __name__ == "__main__":
    main()
