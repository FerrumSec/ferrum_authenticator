---
name: quar-design-source
description: Ferrum Authenticator's UI is designed in a Quar Animator project, not freehand. Use this before building or restyling any iOS/Android shell screen - how to read the design file for layout and copy, and how to get its graphics (icons, the animated logo mark) into the repo through Quar's own export tools instead of recreating them by hand.
---

# The Quar design file is the UI source of truth

Ferrum Authenticator's screens are designed in the Quar Animator project **"Ferrum Suite -
vector logo set"** (id `01M6KDRP11ZY3AA9REDMW6KX99`), page **"App screens"** (id `pg_app`), one
390×844 artboard per screen: the PRD's nine (`s1` "Onboarding" through `s9` "Settings") and `s10`
"Import choices", the step an import shows when an account in the file is already on the phone
with different settings (added 2026-12-12). This is the same file the PRD's UX section points to. Page 1 of the same project holds the master logo/icon artboards
(`ab_auth`, "Ferrum Authenticator mark", 1024×1024 — the app icon).

Building a screen without checking this file first produces UI that drifts from the approved
design — layout, copy, and iconography are all decided there, not invented in Swift/Kotlin.

## Before implementing a screen

1. Read the artboard with `get_scene_context(project_id, page: "pg_app", node: "<sN>", depth: 2-3)`
   to get the real layout: exact positions, sizes, colors, fonts, and copy. Don't guess spacing or
   re-derive colors from screenshots — the scene graph has the authoritative hex values and font
   specs.
2. If something looks ambiguous or incomplete for a requirement in the PRD's functional-requirements
   table, say so and ask, rather than inventing a design choice that belongs to the Quar file.
3. Match what's already shipped in `assets/` (see below) before re-exporting something that exists.

## Graphics come from Quar's exporter, not hand-drawn

Every icon, the animated mark, and the app icon live in the design file and must be pulled out
through Quar's `export`/`get_export` tools — never redrawn by hand in SF Symbols equivalents,
hand-rolled Canvas/CGPath code, or a different icon set that merely looks similar. `assets/README.md`
is the current inventory and the node each file came from:

- `assets/lottie/hero-mark.json` — the animated Ferrum Authenticator mark (lock body, rotating
  ticks, pulsing display, floor glow), one file shared by both the Onboarding and Lock screens
  (they carry the identical mark). Drive it with a Lottie runtime (`lottie-ios` /
  `lottie-android`/`compose`) rather than reimplementing the animation natively.
- `assets/icons/*.svg` — Face ID, viewfinder corners, download, copy, and exchange icons, in the
  app's accent green (`#6cf56a`). Import as vector assets (SF Symbols-style template image on iOS,
  a vector drawable on Android) rather than rasterizing.
- `assets/app-icon/ferrum-authenticator-icon-1024.png` (+ `.svg`) — the master app icon. Generate
  each platform's required icon sizes from this PNG; don't ask Quar to export every size
  individually.

If a screen needs a graphic not yet in `assets/`, export it from Quar rather than substituting a
placeholder — find the node in the scene graph (see the technique below), export it, save it under
`assets/` following the existing folder convention, and update `assets/README.md`'s table.

## How the existing assets were produced (for re-exports or new ones)

- **Icons and the app icon**: `export(format: "svg"|"png", page, node)` works directly on the
  specific group/artboard — these formats accept any node, not just a top-level artboard.
- **A whole screen at 2x or 3x** (store images, the website): the single `png` export ignores
  `width` for an artboard and comes back at 1x (390×844). Export a one-frame PNG sequence
  instead — `export(format: "png_sequence", page: "pg_app", node: "s3", start_frame: 0,
  end_frame: 0, width: 1170)` — and take `frame_0.png` out of the zip. At most three exports run
  at once; the rest answer `exports_busy` and have to be asked for again.
- **Lottie**: the `export` tool's `lottie` format only accepts a top-level **artboard**, not a
  nested group — exporting a group id directly fails with `no artboard <id>`. Since the hero mark
  lives nested inside the Onboarding/Lock artboards (alongside status-bar chrome, headline text,
  buttons, etc. that shouldn't be in a standalone logo asset), isolate it first:
  1. `duplicate_node` the whole screen artboard (e.g. `s1`) to get an independent copy with every
     child's real ids reported back.
  2. `delete_node` every direct child of the copy except the `Hero mark` group.
  3. `update_node` the copy: resize the artboard to the mark's own bounds (363×330), set its fill
     to a transparent color (`#00000000`), and recenter the kept `Hero mark` group at (0,0).
  4. Use `apply_edit_batch` with `dry_run: true` first and check the preview image before saving —
     cheap insurance against a bad crop or an off-center mark.
  5. `export(format: "lottie", node: "<temp artboard id>")`, then `get_export(wait: true,
     include_file: true)`.
  6. **Delete the temporary artboard** afterward (`delete_node`) so the design file stays just the
     9 screens + the 2 master logo artboards — it's scaffolding for the export, not a kept asset.
- Check `get_export`'s `details.unsupported` field after a Lottie export: it lists dropped effects
  (e.g. `drop-shadow`, which Quar's exporter cannot carry into Lottie — a risk the PRD's own open
  questions already flagged). Note what was dropped in `assets/README.md` rather than silently
  shipping a degraded asset without saying so.

## Saving exported files

`get_export(include_file: true)` returns SVG/Lottie JSON as text directly in the tool result, and
PNG as an image — for images, the harness also saves the raw bytes to a local blob path alongside
the tool result; copy that file into the right `assets/` subfolder rather than re-encoding the
displayed image.
