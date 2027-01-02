# Design System

The `web/` surface uses a dark, high-contrast cybersecurity console aesthetic.

## Tokens
- Background: `#070b12` / surface `#0e1420` / elevated `#131b2c`
- Border: `rgba(255,255,255,.08)` / strong `rgba(255,255,255,.16)`
- Text: `#e8eef8` primary, `#9fb0c7` muted
- Semantic: ALLOW `#43d9b0` (green), DENY `#f06a5f` (red), HUMAN_APPROVAL `#f2b34b` (amber),
  REVERIFY `#a78bfa` (violet), UNKNOWN `#8b9bb4` (slate), accent `#5aa9ff` (blue)
- Typography: system sans stack + monospace (`ui-monospace`) for IDs, hashes, reason codes
- Spacing: 4/8/12/16/24/32/48px scale

## Components (`web/static/dashboard.css`, `dashboard.js`)
- `.badge` variants mapped to decision/status
- `.card`, `.grid`, `.kv`, `.bar`, `.table`, `.empty`, `.toast`, `.modal-back`, `.tabs`
- Accessible focus states, mobile sidebar toggle (`#menu-btn`), confirmation on destructive revoke.

## Principles
- No fake testimonials, logos, or certifications.
- Empty states explain what to do next.
- Real API data only; no mixed synthetic demo data in tenant views.
