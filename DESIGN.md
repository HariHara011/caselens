---
name: "CaseLens — Compliance Audit System"
description: "An editorial slate and cobalt design system for evidence-first financial compliance investigation, pairing IBM Plex Sans with IBM Plex Mono."
---

## Overview

CaseLens is an AI investigation copilot built for compliance analysts who need to review flagged transaction patterns quickly without losing sight of raw evidence. The visual direction is **Editorial Slate & Cobalt** in a **Corporate / Modern** style: crisp light surfaces (`#F8F9FB` / `#FFFFFF`), authoritative cobalt primary actions (`#0037B0`), and teal secondary accents (`#006A61`). Every screen prioritizes scannability, tabular precision, and transparent human-in-the-loop decision states—never hiding evidence behind black-box risk scores or decorative gauges.

## Colors

The palette pairs high-contrast neutral slate surfaces with deep cobalt for primary actions and teal for analytical highlights. Semantic status colors (`success`, `warning`, `error`) are reserved strictly for analyst decision states (Approved, Pending / Edited, Dismissed) and rule-flag severity indicators.

```yaml
colors:
  success: "#15803D"
  on-success: "#FFFFFF"
  success-container: "#DCFCE7"
  on-success-container: "#14532D"
  warning: "#B45309"
  on-warning: "#FFFFFF"
  warning-container: "#FEF3C7"
  on-warning-container: "#78350F"
  light:
    primary: "#0037B0"
    on-primary: "#FFFFFF"
    primary-container: "#1D4ED8"
    on-primary-container: "#CAD3FF"
    secondary: "#006A61"
    on-secondary: "#FFFFFF"
    secondary-container: "#86F2E4"
    on-secondary-container: "#006F66"
    tertiary: "#7F2500"
    on-tertiary: "#FFFFFF"
    tertiary-container: "#A73400"
    on-tertiary-container: "#FFC9B7"
    error: "#BA1A1A"
    on-error: "#FFFFFF"
    error-container: "#FFDAD6"
    on-error-container: "#93000A"
    background: "#F8F9FB"
    on-background: "#191C1E"
    surface: "#F8F9FB"
    surface-dim: "#D9DADC"
    surface-bright: "#F8F9FB"
    surface-container-lowest: "#FFFFFF"
    surface-container-low: "#F2F4F6"
    surface-container: "#EDEEF0"
    surface-container-high: "#E7E8EA"
    surface-container-highest: "#E1E2E4"
    on-surface: "#191C1E"
    surface-variant: "#E0E1F4"
    on-surface-variant: "#434655"
    outline: "#747686"
    outline-variant: "#C4C5D7"
    inverse-surface: "#2E3132"
    inverse-on-surface: "#F0F1F3"
    inverse-primary: "#B7C4FF"
  dark:
    primary: "#B7C4FF"
    on-primary: "#002682"
    primary-container: "#1D4ED8"
    on-primary-container: "#CAD3FF"
    secondary: "#6BD8CB"
    on-secondary: "#003732"
    secondary-container: "#29A195"
    on-secondary-container: "#001D1A"
    tertiary: "#FFB59C"
    on-tertiary: "#5C1900"
    tertiary-container: "#A73400"
    on-tertiary-container: "#FFC9B7"
    error: "#FFB4AB"
    on-error: "#690005"
    error-container: "#93000A"
    on-error-container: "#FFDAD6"
    background: "#111415"
    on-background: "#E1E2E4"
    surface: "#111415"
    surface-dim: "#111415"
    surface-bright: "#37393B"
    surface-container-lowest: "#0C0F10"
    surface-container-low: "#191C1E"
    surface-container: "#1D2022"
    surface-container-high: "#282A2C"
    surface-container-highest: "#323537"
    on-surface: "#E1E2E4"
    surface-variant: "#434655"
    on-surface-variant: "#C4C5D7"
    outline: "#8E90A0"
    outline-variant: "#434655"
    inverse-surface: "#E1E2E4"
    inverse-on-surface: "#2E3132"
    inverse-primary: "#2151DA"
```

## Typography

**IBM Plex Sans** handles all interface headings, labels, and narrative summaries with crisp grotesque clarity. **IBM Plex Mono** is used for transaction IDs, account IDs, timestamps, BigQuery SQL blocks, and INR amounts—paired with `tabular-nums` so columns align vertically in evidence tables.

```yaml
typography:
  display-lg:
    fontFamily: "IBM Plex Sans"
    fontSize: 36px
    fontWeight: 600
    lineHeight: 44px
    letterSpacing: -0.5px
  display-lg-mobile:
    fontFamily: "IBM Plex Sans"
    fontSize: 28px
    fontWeight: 600
    lineHeight: 34px
    letterSpacing: -0.25px
  headline-lg:
    fontFamily: "IBM Plex Sans"
    fontSize: 24px
    fontWeight: 600
    lineHeight: 30px
    letterSpacing: -0.25px
  headline-md:
    fontFamily: "IBM Plex Sans"
    fontSize: 20px
    fontWeight: 600
    lineHeight: 26px
    letterSpacing: -0.15px
  title-lg:
    fontFamily: "IBM Plex Sans"
    fontSize: 16px
    fontWeight: 600
    lineHeight: 22px
    letterSpacing: 0px
  title-md:
    fontFamily: "IBM Plex Sans"
    fontSize: 14px
    fontWeight: 600
    lineHeight: 20px
    letterSpacing: 0px
  body-lg:
    fontFamily: "IBM Plex Sans"
    fontSize: 15px
    fontWeight: 400
    lineHeight: 22px
    letterSpacing: 0px
  body-md:
    fontFamily: "IBM Plex Sans"
    fontSize: 14px
    fontWeight: 400
    lineHeight: 20px
    letterSpacing: 0px
  body-sm:
    fontFamily: "IBM Plex Sans"
    fontSize: 13px
    fontWeight: 400
    lineHeight: 18px
    letterSpacing: 0px
  label-lg:
    fontFamily: "IBM Plex Sans"
    fontSize: 13px
    fontWeight: 500
    lineHeight: 18px
    letterSpacing: 0.1px
  label-md:
    fontFamily: "IBM Plex Sans"
    fontSize: 12px
    fontWeight: 500
    lineHeight: 16px
    letterSpacing: 0.2px
  label-sm:
    fontFamily: "IBM Plex Sans"
    fontSize: 12px
    fontWeight: 600
    lineHeight: 14px
    letterSpacing: 0.3px
  mono-md:
    fontFamily: "IBM Plex Mono"
    fontSize: 13px
    fontWeight: 400
    lineHeight: 20px
    letterSpacing: 0px
  mono-sm:
    fontFamily: "IBM Plex Mono"
    fontSize: 12px
    fontWeight: 500
    lineHeight: 16px
    letterSpacing: 0px
```

## Layout & Spacing

Designed primarily for a **1280px laptop demo viewport** using a **Master-Detail Investigation Workbench** layout: a fixed-width flag rail on the left and a two-column split stage on the right for the Evidence Table + SQL drawer and the Gemini Draft Copilot. Density follows a **Compact Audit Grid** (12px–16px cell padding) on a strict 4px/8px spacing scale so 7–18 transaction rows remain scannable without visual clutter.

```yaml
spacing:
  gutter-xs: 4px
  gutter-sm: 8px
  gutter-md: 12px
  gutter-lg: 16px
  gutter-xl: 24px
  section: 32px
  page-margin: 24px
```

## Elevation & Depth

CaseLens relies on **low-contrast hairline borders** (`1px solid outline-variant`) and subtle **tonal surface steps** (`surface` → `surface-container-lowest` for primary cards → `surface-container-low` for SQL code blocks and table headers). Heavy drop shadows are avoided so the interface feels like an authoritative financial ledger.

## Shapes

**Pill-Accented Modern**: cards and panels use crisp `10px` (`md`) corners, buttons and form controls use `8px` (`DEFAULT`), and status badges (such as `Pending Review`, `Approved`, `Dismissed`, `Synthetic Data`) use full-pill (`9999px`) capsules.

```yaml
rounded:
  sm: 4px
  DEFAULT: 8px
  md: 10px
  lg: 14px
  xl: 20px
  full: 9999px
```

## Motion & Micro-interaction

Motion is crisp and restrained. Interactive controls (flag card selection, View SQL toggle, Approve/Edit/Dismiss buttons) respond within 120ms; drawers or inline SQL panels expand smoothly without layout bounce.

```yaml
motion:
  state-change:
    duration: 120ms
    delay: 0ms
    timingFunction: ease-out
  surface-enter:
    duration: 200ms
    delay: 0ms
    timingFunction: cubic-bezier(0.2, 0, 0, 1)
  surface-exit:
    duration: 150ms
    delay: 0ms
    timingFunction: cubic-bezier(0.3, 0, 1, 1)
```

## Voice & Content Strategy

- **Tone of voice:** Factual, concise, and non-conclusory. Describe observable transaction patterns ("7 transactions between ₹9,000 and ₹9,999 totaling ₹68,340") rather than legal conclusions ("money laundering").
- **Capitalisation:** Sentence case for headings, buttons, and table headers (`View SQL`, `Load Sample Dataset`, `Approve Draft`).
- **Terminology:** Consistently use `Flag`, `Evidence Rows`, `Gemini Draft`, and `Analyst Decision`. Always label the 641-row dataset as `Synthetic Data`.
- **Numbers & Currency:** Format Indian Rupees using the Indian numbering system (`₹68,340`, `₹2,71,000`, `₹5,00,000`) in `IBM Plex Mono` with `tabular-nums`.

## Components

Component implementations live as individual HTML sticker sheet files in
`components/`. Each file contains the canonical, styled HTML components with
`<!-- COMPONENT: name -->` comment markers. Read each file before use.

- **Badge** → `@components/badge.html` — `badge-numeric`, `badge-dot`
- **Button** → `@components/button.html` — `button-primary`, `button-icon`, `button-with-icon`
- **Card** → `@components/card.html` — `card-elevated`, `card-action`, `card-interactive`, `card-interactive-2`
- **Table** → `@components/table.html` — `table-standard`, `table-interactive`, `table-selectable`
- **Typography** → `@components/typography.html` — `typography-display`, `typography-body`, `typography-label`
