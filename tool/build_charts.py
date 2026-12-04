"""Renders the charts of the README as HTML with inline SVG.

Every number is typed here once and drawn deterministically. The numbers
come from `tool/benchmark.dart --json`.

    python3 tool/build_charts.py

writes <name>-dark.html into doc/images. Turn each one into a PNG with a
headless browser, 1600 x 900 at scale factor 2, for example:

    chrome --headless=new --hide-scrollbars --force-device-scale-factor=2 \\
        --window-size=1600,900 --screenshot=doc/images/bytes-dark.png \\
        doc/images/bytes-dark.html

The HTML files are intermediate and are not committed.
"""

import os
from html import escape

OUT = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "doc", "images"
)
W, H = 1600, 900
LEFT, RIGHT = 64, 1536

THEMES = {
    "dark": {
        "surface": "#191919",
        "text": "#efefef",
        "muted": "#9c9c9c",
        "grid": "#343434",
        "tile": "#242424",
        "s1": "#338ced",
        "s2": "#e76624",
        "s3": "#00a888",
    },
}

SANS = "Inter, 'SF Pro Text', -apple-system, 'Helvetica Neue', Arial, sans-serif"
MONO = "'JetBrains Mono', 'SF Mono', Menlo, monospace"

MACHINE = "Apple M2 Max · macOS 27.2.1 · Dart 3.12.0, compiled ahead of time · 2026-12-04"

# The code the numbers were measured on. A release sets this to its version.
VERSION = "http_pq main after 0.1.0-dev.1"
SOURCE = "github.com/EduardoYamauchi/http_pq"


def text(x, y, content, size=15, fill="text", weight=400, anchor="start", mono=False):
    family = MONO if mono else SANS
    return (
        f'<text x="{x:.1f}" y="{y:.1f}" font-size="{size}" font-weight="{weight}" '
        f'fill="var(--{fill})" text-anchor="{anchor}" font-family="{family}">'
        f"{escape(content)}</text>"
    )


def frame(title, subtitle, body, footer_left, footer_right=SOURCE):
    parts = [
        text(LEFT, 84, title, 34, weight=700),
        text(LEFT, 120, subtitle, 18, fill="muted"),
        text(RIGHT, 84, VERSION, 16, fill="muted", anchor="end", mono=True),
        body,
        f'<line x1="{LEFT}" y1="846" x2="{RIGHT}" y2="846" stroke="var(--grid)" stroke-width="1"/>',
        text(LEFT, 874, footer_left, 13.5, fill="muted"),
        text(RIGHT, 874, footer_right, 13.5, fill="muted", anchor="end", mono=True),
    ]
    return "\n".join(parts)


def page(theme, svg):
    variables = "".join(f"--{k}:{v};" for k, v in THEMES[theme].items())
    return f"""<!doctype html>
<html><head><meta charset="utf-8"><style>
html,body{{margin:0;background:{THEMES[theme]['surface']};}}
svg{{display:block;{variables}font-variant-numeric:tabular-nums;}}
</style></head><body>
<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}">
<rect width="{W}" height="{H}" fill="var(--surface)"/>
{svg}
</svg></body></html>"""


def legend(items, y=160):
    out, x = [], LEFT
    for color, label in items:
        out.append(f'<circle cx="{x + 7}" cy="{y - 5}" r="7" fill="var(--{color})"/>')
        out.append(text(x + 22, y, label, 15))
        x += 22 + len(label) * 7.9 + 34
    return "\n".join(out)


def linear_axis(x0, x1, hi, ticks, y_top, y_bottom, fmt):
    def scale(value):
        return x0 + value / hi * (x1 - x0)

    out = []
    for tick in ticks:
        x = scale(tick)
        out.append(
            f'<line x1="{x:.1f}" y1="{y_top}" x2="{x:.1f}" y2="{y_bottom}" '
            f'stroke="var(--grid)" stroke-width="1"/>'
        )
        out.append(text(x, y_bottom + 22, fmt(tick), 13.5, fill="muted", anchor="middle"))
    return scale, "\n".join(out)


def segment(xa, xb, cy, half, color, last):
    """One part of a bar. The last part has a rounded end, the others leave
    a gap of two pixels before the next part."""
    if last:
        r = min(4, (xb - xa) / 2)
        return (
            f'<path d="M{xa:.1f} {cy - half} H{xb - r:.1f} '
            f"Q{xb:.1f} {cy - half} {xb:.1f} {cy - half + r} V{cy + half - r} "
            f'Q{xb:.1f} {cy + half} {xb - r:.1f} {cy + half} H{xa:.1f} Z" '
            f'fill="var(--{color})"/>'
        )
    return (
        f'<rect x="{xa:.1f}" y="{cy - half}" width="{max(xb - xa - 2, 1):.1f}" '
        f'height="{2 * half}" fill="var(--{color})"/>'
    )


def stacked_rows(groups, scale, y_top, row_h, gap, label_x, half, total_fmt):
    """groups: [(group name, [(label, [(color, value, caption)], note, range)])].

    A caption is written under its part. The range, when given, is drawn
    as a whisker around the end of the bar.
    """
    out, y = [], y_top
    for name, items in groups:
        middle = y + row_h * len(items) / 2
        out.append(text(LEFT, middle + 5, name, 16, weight=650))
        for label, parts, note, spread in items:
            cy = y + row_h / 2
            out.append(text(label_x, cy + 5, label, 15, fill="muted", anchor="end"))
            position = 0
            for index, (color, value, caption) in enumerate(parts):
                xa, xb = scale(position), scale(position + value)
                out.append(segment(xa, xb, cy, half, color, index == len(parts) - 1))
                if caption:
                    out.append(text((xa + xb) / 2, cy + half + 19, caption, 13, fill="muted", anchor="middle"))
                position += value
            end = scale(position)
            if spread:
                xl, xh = scale(spread[0]), scale(spread[1])
                out.append(
                    f'<line x1="{xl:.1f}" y1="{cy}" x2="{xh:.1f}" y2="{cy}" '
                    f'stroke="var(--text)" stroke-width="2"/>'
                )
                for x in (xl, xh):
                    out.append(
                        f'<line x1="{x:.1f}" y1="{cy - 7}" x2="{x:.1f}" y2="{cy + 7}" '
                        f'stroke="var(--text)" stroke-width="2"/>'
                    )
                end = max(end, xh)
            label_text = total_fmt(position)
            out.append(text(end + 14, cy + 5, label_text, 16, weight=650))
            if note:
                out.append(text(end + 14 + len(label_text) * 9.2 + 12, cy + 5, note, 14, fill="muted"))
            y += row_h
        y += gap
    return "\n".join(out)


# --------------------------------------------------------------------------
# 1. Bytes added to one message. A header field counts as its HTTP/1.1
# line: name, colon, space, value, line end.

SIGNATURE = 6190
BYTES = [
    ("Signed", [
        ("request", [("s1", SIGNATURE, ""), ("s2", 323, "")], "6,190 + 323", None),
        ("response", [("s1", SIGNATURE, ""), ("s2", 362, "")], "6,190 + 362", None),
    ]),
    ("Signed and sealed", [
        ("request", [("s1", SIGNATURE, ""), ("s2", 323, ""), ("s3", 1618, "")], "6,190 + 323 + 1,618", None),
        ("response", [("s1", SIGNATURE, ""), ("s2", 362, ""), ("s3", 75, "")], "6,190 + 362 + 75", None),
    ]),
    ("For scale", [
        ("the content of one message", [("muted", 1024, "")], "", None),
    ]),
]


def added_bytes():
    top, row_h, gap = 208, 96, 52
    bottom = top + 5 * row_h + 2 * gap
    scale, grid = linear_axis(
        460, 1260, 9000, [0, 1500, 3000, 4500, 6000, 7500, 9000], top - 8, bottom + 8,
        lambda t: f"{t:,}",
    )
    body = stacked_rows(BYTES, scale, top, row_h, gap, 440, 13, lambda v: f"{v:,} bytes")
    key = legend([
        ("s1", "Signature field, ML-DSA-87"),
        ("s2", "Signature-Input and Content-Digest fields"),
        ("s3", "sealing: ML-KEM-1024 ciphertext, tag and framing"),
        ("muted", "1,024 bytes of JSON"),
    ])
    return frame(
        "Bytes added to one message",
        "A request and a response that carry 1,024 bytes of JSON. The ML-DSA-87 signature is most of what the protection adds.",
        "\n".join([key, grid, body]),
        "tool/benchmark.dart · a header field counts as its HTTP/1.1 line: name, colon, space, value and line end · linear scale from zero",
    )


# --------------------------------------------------------------------------
# 2. Time of one exchange, in milliseconds. A POST with 1,024 bytes of JSON
# and a response of the same size.

LATENCY = [
    ("Over HTTPS, loopback", [
        ("without http_pq", [("muted", 0.155, "")], "", None),
        ("signed", [("s3", 12.301, "")], "", (10.398, 17.183)),
        ("signed and sealed", [("s3", 13.753, "")], "", (11.905, 17.647)),
    ]),
    ("The four steps, in memory", [
        ("signed", [
            ("s1", 3.358, "client 3.36"), ("s2", 2.166, "server 2.17"),
            ("s1", 3.529, "server 3.53"), ("s2", 2.205, "client 2.21"),
        ], "sum of the medians", None),
        ("signed and sealed", [
            ("s1", 4.050, "client 4.05"), ("s2", 2.888, "server 2.89"),
            ("s1", 3.165, "server 3.17"), ("s2", 2.288, "client 2.29"),
        ], "sum of the medians", None),
    ]),
]


def ms(value):
    if value >= 10:
        return f"{value:.1f} ms"
    # The small offset rounds a half up, so 0.155 reads 0.16.
    return f"{value + 1e-9:.2f} ms"


def latency():
    top, row_h, gap = 208, 100, 60
    bottom = top + 5 * row_h + gap
    scale, grid = linear_axis(
        460, 1260, 18, [0, 3, 6, 9, 12, 15, 18], top - 8, bottom + 8,
        lambda t: f"{t:g} ms",
    )
    body = stacked_rows(LATENCY, scale, top, row_h, gap, 440, 13, ms)
    key = legend([
        ("muted", "plain HTTPS"),
        ("s3", "whole exchange with http_pq"),
        ("s1", "protect a message: seal, sign"),
        ("s2", "accept a message: verify, open"),
    ])
    note = text(RIGHT, 160, "bar: median · whisker: 5th to 95th percentile", 14, fill="muted", anchor="end")
    return frame(
        "Time of one exchange",
        "A POST with 1,024 bytes of JSON and a response of the same size. Two signatures and two verifications are 11.3 of the 12.3 ms.",
        "\n".join([key, note, grid, body]),
        MACHINE + " · tool/benchmark.dart · client and server in one process · linear scale from zero",
    )


# --------------------------------------------------------------------------
# 3. Evidence card.

TILES = [
    ("2,162", "Structured Fields suite records pass"),
    ("44,000", "damaged inputs per fuzzing run, rounded"),
    ("99.9%", "line coverage, CI fails below 99%"),
    ("1", "runtime dependency: cnsa"),
]

CHECKED = [
    "RFC 9421 and RFC 9530 examples, the ml-dsa-87 conformance vector",
    "HPKE vector of draft-ietf-hpke-pq-04 for ML-KEM-1024",
    "HMAC and HKDF with SHA-384: RFC 4231 and 257 Wycheproof cases",
    "Round trips over a socket, over HTTP/2 and from Chrome with fetch",
    "Tampering and replay rejected, in memory and over a socket",
    "Timing measured on five secret-dependent operations",
    "Public API pinned by a snapshot, releases published from CI",
]

NOT_YET = [
    "Independent review of the composition",
    "A registered wire format, frozen for 1.0",
    "A second implementation of the format",
    "HTTP/3, deployed proxies and CDNs, other browsers",
    "Flutter on devices",
    "Forward secrecy for sealed content",
]


def evidence():
    out = []
    tile_w, tile_gap, tile_y, tile_h = 350, 24, 164, 168
    for i, (number, label) in enumerate(TILES):
        x = LEFT + i * (tile_w + tile_gap)
        out.append(
            f'<rect x="{x}" y="{tile_y}" width="{tile_w}" height="{tile_h}" rx="10" fill="var(--tile)"/>'
        )
        out.append(text(x + 28, tile_y + 88, number, 62, weight=700))
        out.append(text(x + 28, tile_y + 130, label, 17, fill="muted"))

    col_y, step = 396, 56
    columns = [
        (LEFT, "Checked", CHECKED, True),
        (LEFT + 2 * (tile_w + tile_gap), "Not yet", NOT_YET, False),
    ]
    for x, heading, items, done in columns:
        out.append(text(x, col_y, heading, 22, weight=700))
        out.append(
            f'<line x1="{x}" y1="{col_y + 16}" x2="{x + 2 * tile_w + tile_gap - 24}" y2="{col_y + 16}" '
            f'stroke="var(--grid)" stroke-width="1"/>'
        )
        y = col_y + 56
        for item in items:
            if done:
                out.append(
                    f'<circle cx="{x + 12}" cy="{y - 6}" r="12" fill="var(--s1)"/>'
                    f'<path d="M{x + 6} {y - 6} l4.5 4.5 l8 -9" fill="none" stroke="var(--surface)" '
                    f'stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"/>'
                )
            else:
                out.append(
                    f'<circle cx="{x + 12}" cy="{y - 6}" r="11" fill="none" stroke="var(--muted)" '
                    f'stroke-width="2" stroke-dasharray="4 3"/>'
                )
            out.append(text(x + 40, y, item, 17.5, fill="text" if done else "muted"))
            y += step
    return frame(
        "What is verified, and what is not",
        "Post-quantum protection for HTTP messages in pure Dart: ML-DSA-87 signatures and ML-KEM-1024 sealing, over ordinary HTTPS.",
        "\n".join(out),
        "2026-12-04 · the README and doc/SECURITY_REVIEW.md hold the evidence",
    )


CHARTS = {"bytes": added_bytes, "latency": latency, "evidence": evidence}

if __name__ == "__main__":
    os.makedirs(OUT, exist_ok=True)
    for name, build in CHARTS.items():
        svg = build()
        for theme in THEMES:
            path = os.path.join(OUT, f"{name}-{theme}.html")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(page(theme, svg))
            print(path)
