# Design System — AgentPassport Enterprise Security Console

## Principles
- **Authority through clarity**: High-contrast slate/obsidian surfaces, crisp 1px borders, tabular monospace identifiers, semantic decision badges.
- **No decorative noise**: No oversized gradient blobs, no fake customer metrics, no unlabelled mock data.
- **Zero ambiguity in security state**: Every decision (`ALLOW`, `DENY`, `HUMAN_APPROVAL`, `REVERIFY`, `UNKNOWN`) has a distinct token, icon, and reason-code list.
- **Accessible by default**: WCAG 2.1 AA contrast, visible focus rings, semantic landmarks, keyboard-navigable sidebar and dialogs, `aria-live` announcements for async state.

## Design Tokens
- **Surfaces**: `--bg-canvas: #070B12`, `--bg-surface: #0D131F`, `--bg-elevated: #131B2C`, `--border-subtle: #1E2A42`, `--border-strong: #2F4061`.
- **Typography**: System UI sans (`Inter`, `-apple-system`) for prose; `JetBrains Mono` / `ui-monospace` for IDs, hashes, keys, reason codes.
- **Spacing scale**: 4px base (`4, 8, 12, 16, 24, 32, 48, 64`).
- **Semantic colours**:
  - Accent / Identity: `#38BDF8` (sky-400)
  - ALLOW / Active: `#34D399` (emerald-400)
  - HUMAN_APPROVAL / Warn: `#FBBF24` (amber-400)
  - REVERIFY / Info: `#A78BFA` (violet-400)
  - DENY / Revoked / Critical: `#F87171` (red-400)
  - UNKNOWN / Neutral: `#94A3B8` (slate-400)

## Component Library (`apps/web/src/components/ui.tsx`)
- `Badge` (outcome/status variants)
- `Card` / `SectionHeader`
- `StatCard`
- `Table` container
- `Button` (primary, secondary, danger, ghost)
- `Dialog` (keyboard-dismissible modal for approvals/confirmations)
- `EmptyState` / `ErrorState` / `LoadingSkeleton`
- `DecisionBadge` (maps all 5 outcomes consistently)
- `CopyableHash` (monospace truncated digest with copy action)

## Layout
- **Public site**: Top navigation (`Product`, `Architecture`, `Security`, `Integrations`, `Pricing`, `Docs`, `Enterprise`, `Research`), hero with truthful positioning, architecture diagram, CTA to Developer Docs / Dashboard Demo.
- **Dashboard**: Persistent left sidebar (grouped sections: Overview, Agents, Authorization, Trust, Evidence, Governance, Enterprise, Settings), top bar with org context + role badge + sign-out, responsive drawer on mobile.
