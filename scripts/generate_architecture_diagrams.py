#!/usr/bin/env python3
"""Generate dark and light animated architecture SVG diagrams for idwick.

Run from the repository root:
    python3 scripts/generate_architecture_diagrams.py

Outputs:
    assets/architecture-dark.svg
    assets/architecture-light.svg
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from xml.sax.saxutils import escape


@dataclass(frozen=True)
class Theme:
    name: str
    bg: str
    frame_stroke: str
    dot_fill: str
    dot_opacity: str
    card_bg: str
    card_stroke: str
    icon_bg: str
    icon_bg_opacity: str
    icon_stroke: str
    rt_icon_bg: str
    rt_icon_bg_opacity: str
    rt_icon_stroke: str
    title_fill: str
    subtitle_fill: str
    section_fill: str
    mono_fill: str
    rt_mono_fill: str
    chip_bg: str
    chip_text: str
    rt_chip_bg: str
    rt_chip_text: str
    line_primary: str
    line_rt: str
    line_neutral: str
    pill_bg: str
    pill_stroke: str
    pill_text: str
    badge_bg: str
    badge_stroke: str
    badge_text: str


DARK = Theme(
    name="dark",
    bg="#0D0E12",
    frame_stroke="#262830",
    dot_fill="#FFFFFF",
    dot_opacity="0.05",
    card_bg="#16181F",
    card_stroke="#2B2E38",
    icon_bg="#FB7A29",
    icon_bg_opacity="0.13",
    icon_stroke="#FB7A29",
    rt_icon_bg="#10B981",
    rt_icon_bg_opacity="0.13",
    rt_icon_stroke="#34D399",
    title_fill="#F8FAFC",
    subtitle_fill="#A1A6B2",
    section_fill="#7A808E",
    mono_fill="#FDBA74",
    rt_mono_fill="#6EE7B7",
    chip_bg="#241914",
    chip_text="#FDBA74",
    rt_chip_bg="#10251F",
    rt_chip_text="#6EE7B7",
    line_primary="#FB7A29",
    line_rt="#10B981",
    line_neutral="#565B68",
    pill_bg="#1D2029",
    pill_stroke="#353946",
    pill_text="#E2E5EC",
    badge_bg="#1D1916",
    badge_stroke="#3B271A",
    badge_text="#FBBF24",
)

LIGHT = Theme(
    name="light",
    bg="#F6F7F9",
    frame_stroke="#DCDFE6",
    dot_fill="#0D0E12",
    dot_opacity="0.06",
    card_bg="#FFFFFF",
    card_stroke="#DCDFE6",
    icon_bg="#EB550C",
    icon_bg_opacity="0.09",
    icon_stroke="#EA580C",
    rt_icon_bg="#059669",
    rt_icon_bg_opacity="0.09",
    rt_icon_stroke="#059669",
    title_fill="#111318",
    subtitle_fill="#5B616E",
    section_fill="#858B99",
    mono_fill="#C2410C",
    rt_mono_fill="#047857",
    chip_bg="#FFF1E7",
    chip_text="#C2410C",
    rt_chip_bg="#ECFDF5",
    rt_chip_text="#047857",
    line_primary="#EA580C",
    line_rt="#059669",
    line_neutral="#B0B6C2",
    pill_bg="#F1F3F7",
    pill_stroke="#D4D8E1",
    pill_text="#272B35",
    badge_bg="#FFF4EB",
    badge_stroke="#F8D2B8",
    badge_text="#C2410C",
)


# Clean minimal line icons centered around (0, 0), fitting inside a 34x34 rounded badge.
ICONS: dict[str, str] = {
    "browser": (
        '<rect x="-10" y="-8" width="20" height="15" rx="2.5"/>'
        '<path d="M-10 -3 h20"/>'
        '<circle cx="-6.5" cy="-5.5" r="0.9" fill="currentColor" stroke="none"/>'
        '<circle cx="-3.5" cy="-5.5" r="0.9" fill="currentColor" stroke="none"/>'
    ),
    "code": (
        '<path d="M-4 -6 L-9.5 0 L-4 6" stroke-linejoin="round"/>'
        '<path d="M4 -6 L9.5 0 L4 6" stroke-linejoin="round"/>'
        '<path d="M1.5 -7 L-1.5 7"/>'
    ),
    "proxy": (
        '<path d="M-10 0 h5.5"/>'
        '<path d="M-4.5 0 L8 -7 M-4.5 0 H8 M-4.5 0 L8 7"/>'
        '<circle cx="-4.5" cy="0" r="1.6" fill="currentColor"/>'
    ),
    "server": (
        '<rect x="-9.5" y="-8.5" width="19" height="7" rx="2"/>'
        '<rect x="-9.5" y="1.5" width="19" height="7" rx="2"/>'
        '<circle cx="-5.5" cy="-5" r="1.1" fill="currentColor" stroke="none"/>'
        '<circle cx="-5.5" cy="5" r="1.1" fill="currentColor" stroke="none"/>'
    ),
    "shield": (
        '<path d="M0 -10 L8.5 -6.5 V1 C8.5 5.8 4.8 8.8 0 10.5 '
        'C-4.8 8.8 -8.5 5.8 -8.5 1 V-6.5 Z" stroke-linejoin="round"/>'
        '<path d="M-3.5 0.5 L-1 3 L4 -2.5" stroke-linejoin="round"/>'
    ),
    "fingerprint": (
        '<path d="M-7.5 4.5 V-1 a7.5 7.5 0 0 1 15 0 v2.5"/>'
        '<path d="M-4 6.5 V-1 a4 4 0 0 1 8 0 v4.5"/>'
        '<path d="M0 8 V-1"/>'
    ),
    "key": (
        '<circle cx="-4" cy="0" r="4.5"/>'
        '<path d="M0.5 0 H9.5 M6.5 0 V3.5 M9.5 0 V2.5"/>'
    ),
    "globe": (
        '<circle r="9"/>'
        '<ellipse rx="4" ry="9"/>'
        '<path d="M-9 0 h18"/>'
    ),
    "bolt": (
        '<path d="M1.5 -9.5 L-6 1.5 H0 L-1.5 9.5 L6 -1.5 H0 Z" stroke-linejoin="round"/>'
    ),
    "pin": (
        '<path d="M0 9.5 C-5.5 4 -7.5 0.5 -7.5 -2.5 a7.5 7.5 0 0 1 15 0 '
        'c0 3 -2 6.5 -7.5 12 Z" stroke-linejoin="round"/>'
        '<circle cx="0" cy="-2.5" r="2.4"/>'
    ),
    "database": (
        '<ellipse cy="-6" rx="8.5" ry="3.1"/>'
        '<path d="M-8.5 -6 v12 a8.5 3.1 0 0 0 17 0 v-12"/>'
        '<path d="M-8.5 0 a8.5 3.1 0 0 0 17 0"/>'
    ),
}


def card(
    t: Theme,
    x: float,
    y: float,
    w: float,
    h: float,
    icon: str,
    title: str,
    subtitle: str,
    mono: str,
    *,
    realtime: bool = False,
) -> str:
    icon_bg = t.rt_icon_bg if realtime else t.icon_bg
    icon_op = t.rt_icon_bg_opacity if realtime else t.icon_bg_opacity
    icon_st = t.rt_icon_stroke if realtime else t.icon_stroke
    mono_fill = t.rt_mono_fill if realtime else t.mono_fill
    ix = x + 13
    iy = y + (h - 34) / 2
    cx = ix + 17
    cy = iy + 17
    tx = x + 56
    return "\n".join(
        [
            f'<rect x="{x:.1f}" y="{y:.1f}" width="{w:.1f}" height="{h:.1f}" rx="13" '
            f'fill="{t.card_bg}" stroke="{t.card_stroke}"/>',
            f'<rect x="{ix:.1f}" y="{iy:.1f}" width="34" height="34" rx="9" '
            f'fill="{icon_bg}" fill-opacity="{icon_op}"/>',
            f'<g transform="translate({cx:.1f} {cy:.1f})" fill="none" stroke="{icon_st}" '
            f'stroke-width="1.7" stroke-linecap="round" color="{icon_st}">{ICONS[icon]}</g>',
            f'<text x="{tx:.1f}" y="{y + 25:.1f}" font-size="14.5" font-weight="600" '
            f'fill="{t.title_fill}">{escape(title)}</text>',
            f'<text x="{tx:.1f}" y="{y + 43:.1f}" font-size="11.5" '
            f'fill="{t.subtitle_fill}">{escape(subtitle)}</text>',
            f'<text x="{tx:.1f}" y="{y + 59:.1f}" font-size="10.5" '
            f'fill="{mono_fill}" class="mono">{escape(mono)}</text>',
        ]
    )


def bezier(
    x1: float,
    y1: float,
    x2: float,
    y2: float,
    stroke: str,
    marker: str,
    *,
    realtime: bool = False,
) -> str:
    mx = (x1 + x2) / 2
    cls = ' class="rt"' if realtime else ""
    if abs(y1 - y2) < 0.5:
        d = f"M{x1:.1f} {y1:.1f} L{x2:.1f} {y2:.1f}"
    else:
        d = f"M{x1:.1f} {y1:.1f} C{mx:.1f} {y1:.1f} {mx:.1f} {y2:.1f} {x2:.1f} {y2:.1f}"
    return (
        f'<path d="{d}" fill="none" stroke="{stroke}" stroke-width="1.8" '
        f'stroke-linecap="round"{cls} marker-end="url(#{marker})"/>'
    )


def render_svg(t: Theme) -> str:
    width = 1040
    height = 516
    parts: list[str] = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
        f'viewBox="0 0 {width} {height}" role="img" aria-labelledby="title desc">',
        "<title id=\"title\">idwick architecture</title>",
        "<desc id=\"desc\">Browser, mobile, backend SDKs, and homelab proxies connect to the "
        "idwick Rust HTTP edge (Axum) over OIDC, REST, ForwardAuth, and real-time SSE. "
        "Core crates handle OIDC 1.0, pluggable auth providers, and Ed25519/AES-256-GCM "
        "cryptography, backed by PostgreSQL 16-18 or single-file SQLite WAL, Valkey 9 or "
        "in-memory cache, async Outbox delivery, and optional offline MaxMind GeoIP.</desc>",
        "<defs>",
        f'<pattern id="dots" width="22" height="22" patternUnits="userSpaceOnUse">'
        f'<circle cx="2" cy="2" r="1.1" fill="{t.dot_fill}" fill-opacity="{t.dot_opacity}"/>'
        "</pattern>",
        f'<marker id="arr-http" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="8.5" '
        f'markerHeight="8.5" markerUnits="userSpaceOnUse" orient="auto">'
        f'<path d="M1 1.5 L9 5 L1 8.5 Z" fill="{t.line_primary}"/></marker>',
        f'<marker id="arr-rt" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="8.5" '
        f'markerHeight="8.5" markerUnits="userSpaceOnUse" orient="auto">'
        f'<path d="M1 1.5 L9 5 L1 8.5 Z" fill="{t.line_rt}"/></marker>',
        '<mask id="idwick-logo-mask">'
        '<rect width="512" height="512" fill="#FFFFFF"/>'
        '<circle cx="256.0" cy="335.0" r="56.0" fill="#000000"/>'
        '<rect x="239.0" y="335.0" width="34.0" height="180" fill="#000000"/>'
        "</mask>",
        "</defs>",
        "<style>",
        "text { font-family: 'Segoe UI', system-ui, -apple-system, 'Helvetica Neue', Helvetica, Arial, sans-serif; }",
        ".mono { font-family: ui-monospace, 'Cascadia Mono', Consolas, 'SF Mono', Menlo, monospace; }",
        ".rt { stroke-dasharray: 7 6; animation: flow 1.15s linear infinite; }",
        "@keyframes flow { to { stroke-dashoffset: -13; } }",
        "</style>",
        # Outer frame and dotted background
        f'<rect x="0.75" y="0.75" width="{width - 1.5:.2f}" height="{height - 1.5:.2f}" '
        f'rx="23.25" fill="{t.bg}" stroke="{t.frame_stroke}" stroke-width="1.5"/>',
        f'<rect x="1.5" y="1.5" width="{width - 3.0:.1f}" height="{height - 3.0:.1f}" '
        f'rx="22.5" fill="url(#dots)"/>',
        # Header: mini idwick brand mark + RAM pill + legend
        '<g transform="translate(28 19) scale(0.048)" mask="url(#idwick-logo-mask)">'
        '<path fill="#EB550C" d="M272.9 234.0 C296.9 216.0 336.0 188.0 350.0 162.0 '
        'C404.6 206.6 423.0 256.4 423.0 316.0 A167.0 167.0 0 0 1 273.0 482.1 '
        'L273.0 335.0 L256.0 335.0 L208.0 292.0 L225.0 250.0 L272.9 234.0 Z"/>'
        '<path fill="#F9B31C" d="M251.0 29.0 C286.5 55.3 317.0 90.6 317.0 131.0 '
        'C317.0 204.0 261.2 242.1 218.0 296.0 L256.0 335.0 L256.0 482.1 L239.0 482.1 '
        'A167.0 167.0 0 0 1 89.0 316.0 C89.0 253.7 126.5 207.4 174.0 165.0 '
        'C216.2 126.5 252.7 85.7 251.0 29.0 Z"/>'
        "</g>",
        f'<text x="60.0" y="36.5" font-size="15.5" font-weight="700" '
        f'fill="{t.title_fill}">idwick</text>',
        f'<rect x="118.0" y="20.5" width="132.0" height="23" rx="11.5" '
        f'fill="{t.badge_bg}" stroke="{t.badge_stroke}"/>',
        f'<text x="184.0" y="35.8" font-size="10.8" font-weight="600" text-anchor="middle" '
        f'fill="{t.badge_text}" class="mono">Rust · ~18 MB RAM</text>',
        # Legend (top-right)
        f'<path d="M620.0 32.0 h28" stroke="{t.line_primary}" stroke-width="1.9" stroke-linecap="round"/>',
        f'<text x="658.0" y="36.2" font-size="12" fill="{t.subtitle_fill}">OIDC / REST · HTTP</text>',
        f'<path d="M804.0 32.0 h28" stroke="{t.line_rt}" stroke-width="1.9" stroke-linecap="round" class="rt"/>',
        f'<text x="842.0" y="36.2" font-size="12" fill="{t.subtitle_fill}">Realtime · SSE / Outbox</text>',
        # Section headings
        f'<text x="30.0" y="79.0" font-size="11" font-weight="600" fill="{t.section_fill}" '
        f'letter-spacing="1.4">CLIENTS &amp; APPS</text>',
        f'<text x="278.0" y="79.0" font-size="11" font-weight="600" fill="{t.section_fill}" '
        f'letter-spacing="1.4">HTTP EDGE</text>',
        f'<text x="518.0" y="79.0" font-size="11" font-weight="600" fill="{t.section_fill}" '
        f'letter-spacing="1.4">CORE CRATES</text>',
        f'<text x="778.0" y="79.0" font-size="11" font-weight="600" fill="{t.section_fill}" '
        f'letter-spacing="1.4">INTEGRATIONS</text>',
    ]

    # Column 1: Clients & Apps (x=28, w=208, 3 cards)
    c1_x, c1_w = 28.0, 208.0
    parts.append(
        card(
            t,
            c1_x,
            96.0,
            c1_w,
            72.0,
            "browser",
            "Browser & Mobile",
            "PKCE S256 · RFC 8252",
            "SPA · Passkeys · 2FA",
        )
    )
    parts.append(
        card(
            t,
            c1_x,
            184.0,
            c1_w,
            72.0,
            "code",
            "Backend & SDKs",
            "TS · Python · Rust",
            "JWKS · Introspect · M2M",
        )
    )
    parts.append(
        card(
            t,
            c1_x,
            272.0,
            c1_w,
            72.0,
            "proxy",
            "Homelab & Proxy",
            "Grafana · Immich · Forgejo",
            "ForwardAuth · 8 presets",
        )
    )

    # Column 2: HTTP Edge card (x=276, y=106, w=198, h=228) with route chips
    e_x, e_y, e_w, e_h = 276.0, 106.0, 198.0, 228.0
    parts.extend(
        [
            f'<rect x="{e_x:.1f}" y="{e_y:.1f}" width="{e_w:.1f}" height="{e_h:.1f}" rx="13" '
            f'fill="{t.card_bg}" stroke="{t.card_stroke}"/>',
            f'<rect x="{e_x + 13:.1f}" y="{e_y + 13:.1f}" width="34" height="34" rx="9" '
            f'fill="{t.icon_bg}" fill-opacity="{t.icon_bg_opacity}"/>',
            f'<g transform="translate({e_x + 30:.1f} {e_y + 30:.1f})" fill="none" '
            f'stroke="{t.icon_stroke}" stroke-width="1.7" stroke-linecap="round" '
            f'color="{t.icon_stroke}">{ICONS["server"]}</g>',
            f'<text x="{e_x + 56:.1f}" y="{e_y + 27:.1f}" font-size="14.5" font-weight="600" '
            f'fill="{t.title_fill}">idwick-server</text>',
            f'<text x="{e_x + 56:.1f}" y="{e_y + 44:.1f}" font-size="10.8" '
            f'fill="{t.mono_fill}" class="mono">Axum · OpenAPI 3.1</text>',
        ]
    )
    chips = [
        ("/oauth/* · /.well-known", False),
        ("/api/v1/* · /docs", False),
        ("/api/v1/auth/forward", False),
        ("SSE · /session/events", True),
    ]
    for idx, (label, is_rt) in enumerate(chips):
        cy = e_y + 62.0 + idx * 38.0
        bg = t.rt_chip_bg if is_rt else t.chip_bg
        fg = t.rt_chip_text if is_rt else t.chip_text
        parts.append(
            f'<rect x="{e_x + 13:.1f}" y="{cy:.1f}" width="{e_w - 26:.1f}" height="28" '
            f'rx="8" fill="{bg}"/>'
        )
        parts.append(
            f'<text x="{e_x + 22:.1f}" y="{cy + 18.0:.1f}" font-size="10.6" '
            f'fill="{fg}" class="mono">{escape(label)}</text>'
        )

    # Column 3: Core Crates (x=516, w=220, 3 cards)
    c3_x, c3_w = 516.0, 220.0
    parts.append(
        card(
            t,
            c3_x,
            96.0,
            c3_w,
            72.0,
            "shield",
            "OIDC & Tokens",
            "PKCE S256 · Step-Up · BCL",
            "idwick-oidc",
        )
    )
    parts.append(
        card(
            t,
            c3_x,
            184.0,
            c3_w,
            72.0,
            "fingerprint",
            "Providers & Auth",
            "Passkeys · OAuth · TG · 2FA",
            "idwick-providers",
        )
    )
    parts.append(
        card(
            t,
            c3_x,
            272.0,
            c3_w,
            72.0,
            "key",
            "Crypto & JWKS",
            "Ed25519 · AES-256-GCM",
            "idwick-crypto",
        )
    )

    # Column 4: Integrations (x=776, w=236, 3 cards)
    c4_x, c4_w = 776.0, 236.0
    parts.append(
        card(
            t,
            c4_x,
            96.0,
            c4_w,
            72.0,
            "globe",
            "External IdPs",
            "Google · GitHub · Apple",
            "Discord · Telegram · OIDC",
        )
    )
    parts.append(
        card(
            t,
            c4_x,
            184.0,
            c4_w,
            72.0,
            "bolt",
            "Outbox & Alerts",
            "Webhooks · BCL · SMTP · TG",
            "async outbox · retries",
            realtime=True,
        )
    )
    parts.append(
        card(
            t,
            c4_x,
            272.0,
            c4_w,
            72.0,
            "pin",
            "Offline GeoIP & UI",
            "MaxMind .mmdb · React SPA",
            "zero-telemetry · SERVE_UI",
        )
    )

    # Connectors: Col 1 -> HTTP Edge
    # Browser & Mobile <-> HTTP + SSE kickout (clean parallel dual arrows)
    parts.append(bezier(c1_x + c1_w, 123.0, e_x - 3.0, 134.0, t.line_primary, "arr-http"))
    parts.append(
        bezier(e_x, 150.0, c1_x + c1_w + 3.0, 139.0, t.line_rt, "arr-rt", realtime=True)
    )
    # Backend & SDKs -> HTTP
    parts.append(bezier(c1_x + c1_w, 220.0, e_x - 3.0, 220.0, t.line_primary, "arr-http"))
    # Homelab & Proxy -> ForwardAuth + OIDC
    parts.append(bezier(c1_x + c1_w, 308.0, e_x - 3.0, 294.0, t.line_primary, "arr-http"))

    # Connectors: HTTP Edge -> Core Crates
    parts.append(bezier(e_x + e_w, 182.0, c3_x - 3.0, 132.0, t.line_primary, "arr-http"))
    parts.append(bezier(e_x + e_w, 220.0, c3_x - 3.0, 220.0, t.line_primary, "arr-http"))
    parts.append(bezier(e_x + e_w, 258.0, c3_x - 3.0, 308.0, t.line_primary, "arr-http"))

    # Connectors: Core Crates -> Integrations
    parts.append(bezier(c3_x + c3_w, 206.0, c4_x - 3.0, 132.0, t.line_primary, "arr-http"))
    parts.append(
        bezier(c3_x + c3_w, 220.0, c4_x - 3.0, 220.0, t.line_rt, "arr-rt", realtime=True)
    )
    parts.append(bezier(c3_x + c3_w, 234.0, c4_x - 3.0, 308.0, t.line_primary, "arr-http"))

    # Vertical dashed connectors down to Storage & Cache bar
    bar_y = 414.0
    for vx, start_y in ((375.0, 334.0), (626.0, 344.0), (894.0, 344.0)):
        parts.append(
            f'<path d="M{vx:.1f} {start_y:.1f} V{bar_y:.1f}" stroke="{t.line_neutral}" '
            f'stroke-width="1.6" stroke-dasharray="2 4" stroke-linecap="round"/>'
        )
        parts.append(f'<circle cx="{vx:.1f}" cy="{bar_y:.1f}" r="3" fill="{t.line_neutral}"/>')

    # Bottom Data & Storage bar (x=28, y=414, w=984, h=74)
    b_x, b_w, b_h = 28.0, 984.0, 74.0
    parts.extend(
        [
            f'<rect x="{b_x:.1f}" y="{bar_y:.1f}" width="{b_w:.1f}" height="{b_h:.1f}" rx="13" '
            f'fill="{t.card_bg}" stroke="{t.card_stroke}"/>',
            f'<rect x="{b_x + 13:.1f}" y="{bar_y + 20:.1f}" width="34" height="34" rx="9" '
            f'fill="{t.icon_bg}" fill-opacity="{t.icon_bg_opacity}"/>',
            f'<g transform="translate({b_x + 30:.1f} {bar_y + 37:.1f})" fill="none" '
            f'stroke="{t.icon_stroke}" stroke-width="1.7" stroke-linecap="round" '
            f'color="{t.icon_stroke}">{ICONS["database"]}</g>',
            f'<text x="{b_x + 56:.1f}" y="{bar_y + 32:.1f}" font-size="14.5" font-weight="600" '
            f'fill="{t.title_fill}">Storage, cache &amp; telemetry</text>',
            f'<text x="{b_x + 56:.1f}" y="{bar_y + 50:.1f}" font-size="10.8" '
            f'fill="{t.mono_fill}" class="mono">idwick-storage · Compose or single-file SQLite</text>',
        ]
    )

    # Pills inside bottom bar (right-aligned cleanly inside x=996)
    pills = [
        ("PostgreSQL 16+", 114.0),
        ("SQLite WAL", 90.0),
        ("Valkey 9", 72.0),
        ("MemoryCache", 102.0),
        ("Prometheus", 92.0),
        ("OTLP", 54.0),
    ]
    gap = 8.0
    total_pills_w = sum(w for _, w in pills) + gap * (len(pills) - 1)
    px = b_x + b_w - 16.0 - total_pills_w
    py = bar_y + 23.0
    for text_label, pw in pills:
        parts.append(
            f'<rect x="{px:.1f}" y="{py:.1f}" width="{pw:.1f}" height="28" rx="14" '
            f'fill="{t.pill_bg}" stroke="{t.pill_stroke}"/>'
        )
        parts.append(
            f'<text x="{px + pw / 2:.1f}" y="{py + 18.2:.1f}" font-size="11.8" font-weight="600" '
            f'text-anchor="middle" fill="{t.pill_text}">{escape(text_label)}</text>'
        )
        px += pw + gap

    parts.append("</svg>")
    return "\n".join(parts) + "\n"


def main() -> None:
    root = Path(__file__).resolve().parent.parent
    assets = root / "assets"
    assets.mkdir(exist_ok=True)
    for theme in (DARK, LIGHT):
        out = assets / f"architecture-{theme.name}.svg"
        out.write_text(render_svg(theme), encoding="utf-8")
        print(f"wrote {out.relative_to(root)} ({out.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
