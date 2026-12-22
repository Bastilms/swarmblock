# ADR-0024: Design rules for the web panel

Date: 2026-12-22

## Status

accepted

## Context and Problem Statement

The web panel (`web/`, ADR-0018) works, but it is unstyled. Destructive buttons are the loudest element in every row. The navigation has 13 ungrouped entries. Names break in the middle of a word. Values such as "1284 (1278 / 6 / 2)" share one table cell. Visible German text writes "ae", "oe" and "ue" instead of umlauts.

Without fixed rules, every visual change adds its own look. The panel is a work tool that people look at for hours, so it needs one consistent visual language.

## Decision Drivers

* The panel must be calm and readable for long sessions
* Destructive actions must not compete with normal work
* The look must be consistent across pages, and new pages must follow the same rules
* The panel must work offline and under a strict Content-Security-Policy
* Text must be accessible and readable on small screens

## Considered Options

* "Own design rules, based on the unslop guidelines" (chosen)
* "A component library such as MUI or shadcn"
* "No rules, decide per change"

## Decision Outcome

Chosen option: "Own design rules, based on the unslop guidelines", because it gives a consistent look without new dependencies, keeps the bundle small, and fits the offline and CSP constraints. A component library would bring a generic look and new dependencies. Without rules, every change would decide its own style.

The rules are binding for every visual change of the panel, including new pages. A deviation needs the owner's consent.

* **Character:** watchful, exact, calm. No decoration for its own sake.
* **Color:** surfaces, borders and text come from one neutral graphite ramp, in dark and light (`prefers-color-scheme`), with three text roles.
* **Accent:** one accent, teal, used only for the primary action, focus, the selection mark and the time lines. Semantic colors (danger, warning, success) only carry meaning. No gradients between hues, no glows, no colored shadows, no decoration.
* **Emphasis:** at most one bright element per screen, and it shows real data. On the overview it is the time axis of expiring blocks.
* **Signature:** a thin line shows the time left of a block. It is used wherever a block with a start and an end is shown.
* **Layout:** spacing on a 4 px grid. Equal things have equal sizes. Tables never break an address or ID in the middle. Numbers are right-aligned with tabular figures. Compound values are split into separate cells.
* **Destructive actions:** quiet until used, and always confirmed in two steps.
* **Text:** German, short, with real umlauts (ä, ö, ü, ß). No exclamation marks, no hype, no emoji. Product terms (Decision, Client, Peer, Enrollment, Allowlist, Dry-Run) stay in English.
* **Resources:** no web fonts, no icon package, no generated images, no external resources. System fonts only.
* **Motion:** only as feedback, using color and opacity. Respects `prefers-reduced-motion`.
* **Accessibility:** contrast of at least 4.5:1 for text, visible keyboard focus, usable on small screens.
* **Tokens:** all values live as custom properties in `web/src/styles.css`. Components use these and never define their own values.
* **Confirmation before a commit:** the changed pages are checked rendered in dark, light and at mobile width, against the checklist of the guidelines. `npm run typecheck`, `npm run lint`, `npm test` and `npm run build` must pass.

### Consequences

* Good, because every page follows one look, and a new page does not need a new design decision
* Good, because destructive actions no longer dominate the rows, and the time signature makes expiry visible at a glance
* Good, because no new dependencies are added, the panel works offline, and it stays within the CSP
* Bad, because there are no ready-made components, so more custom CSS has to be written and maintained
* Neutral, because each visual change needs a rendered check in three modes, which takes longer than a code-only change

### Confirmation

* Rendered check of every changed page in dark, light and mobile width, against the checklist of the guidelines, before each commit
* `npm run typecheck`, `npm run lint`, `npm test` and `npm run build` in `web/`
* Review checklist: no hard-coded colors, sizes or fonts outside `web/src/styles.css`, no external URLs in the panel, no German "ae/oe/ue" in visible text, no more than one bright element per screen

## Pros and Cons of the Options

### Own design rules, based on the unslop guidelines

Chosen option as described above.

* Good, because it has a distinct character without dependencies
* Good, because the rules are short enough to check in review
* Bad, because the rules and their tokens must be maintained by hand

### A component library such as MUI or shadcn

* Good, because many components are ready to use and tested
* Bad, because it adds dependencies and a larger bundle
* Bad, because the default look is generic, which is the problem this ADR addresses

### No rules, decide per change

* Good, because there is no upfront work
* Bad, because every change adds its own look, and the panel stays inconsistent

## More Information

The rules are adapted from the unslop skill by Damir Sokolovsky (https://x.com/heydamir), licensed under CC BY 4.0. This credit must be kept.

Code reference:

* `web/src/styles.css`: the custom properties that hold all design values

Related ADRs:

* ADR-0018: Observability and optional web panel
* ADR-0015: Admin authentication and role-based authorization
