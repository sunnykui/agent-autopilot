---
name: ui-global-parity
description: >-
  Ensure theme, styling, layout, and navigation changes stay consistent across every affected page
  and nested menu level. Trigger when modifying themes, design tokens, global CSS, shared UI
  components, headers/sidebars, or multi-level menus, or when checking 主题全局一致 / 漏改页面 /
  漏测二级三级菜单.
---

# ui-global-parity (Global Consistency, Zero Missed Pages)

Never patch a few visible screens and call a theme or navigation change done.

## Workflow (4 Steps)

1. **Map every consumer of the token/component/route first**
   - Prefer updating the **shared theme token / CSS variable / base component** instead of scattering per-page overrides.
   - Search with `rg` for hardcoded colors, duplicate theme constants, legacy class names, and all import sites of the changed component.
   - Output the explicit list of affected pages/views before claiming coverage.

2. **Sweep every navigation depth**
   - Build a flat checklist covering **L1 → L2 → L3** menus, tabs, drawers, and modals touched by the change.
   - Mark destructive buttons (delete/clear/reset/publish) as `SKIPPED (destructive)` explicitly — never silently omit them.

3. **Verify real rendered state (not build exit code alone)**
   - Inspect DOM/layout dimensions, console/page errors, broken images/videos, contrast/theme inheritance, and overflow/scroll behavior across **every** affected page (headless browser/Playwright/CDP preferred; never steal desktop focus unnecessarily).
   - Capture and visually inspect screenshots of representative updated views (including both default and newly changed theme/state).

4. **Report exact coverage matrix**
   - State `pages checked / total`, `menus traversed (L1/L2/L3)`, `hardcoded overrides remaining`, `console/runtime errors`, and any `unverified / skipped` views honestly.
