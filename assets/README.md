# assets

Graphics exported from the Quar Animator design file ("Ferrum Suite - vector logo set",
`01M6KDRP11ZY3AA9REDMW6KX99`), which is the source of truth referenced in
`docs/Ferrum Authenticator PRD.md`'s UX section. Regenerate these from that file, through Quar's
own export tools, rather than hand-editing or redrawing them — see
`.claude/skills/quar-design-source/SKILL.md` for the workflow and how to re-export after a design
change.

## lottie/

| File | Source node | Used on |
| --- | --- | --- |
| `hero-mark.json` | "App screens" page, the `Hero mark` group (identical on both artboard "1 Onboarding" and artboard "2 Lock") | Onboarding screen and Lock screen |

One file, not two: the Onboarding and Lock screens carry the exact same animated mark (bob,
rotating ticks, pulsing display, floor glow), 363×330, transparent background, 300 frames at 30fps —
exporting each separately produced byte-identical files, so they were consolidated into this one to
avoid maintaining two copies of the same asset. If the two screens' marks are ever deliberately
made to differ (a different state for locked vs. onboarding, say), split this back into two
files and update the table and both shells' references accordingly.

Quar's exporter dropped the `drop-shadow` effects on the shackle/body depth shading (11 effect
nodes, all dropped) since Lottie has no filter-effect equivalent — the PRD's own open questions
flagged this risk before export was attempted. Every shape and gradient fill (29/29) carried over;
only those drop-shadows are missing. Compare the rendered animation against `render_preview` in the
design file if the flattened look is a concern; a native drop-shadow added in SwiftUI/Compose around
the rendered Lottie view is the likely fix if one is wanted, rather than fighting the exporter.

A second exporter quirk, found live (opaque black square behind the mark on Android, only once the
Code list's empty state and a light theme existed to expose it against a light page): the export
included a `"Background"` shape layer whose fill color Quar wrote as a 4-component `[r,g,b,a]`
array (`[0,0,0,0]`, i.e. transparent) rather than Lottie's standard 3-component `[r,g,b]` plus a
separate `o` (opacity) key. `lottie-android` (`lottie-compose`) doesn't honor a 4th alpha component
there and renders it as opaque black instead; iOS never showed this because its hero mark is a
native SwiftUI reconstruction with no background layer at all, not this file. Fixed by deleting
that layer from both copies of `hero-mark.json` (`assets/lottie/` and
`android/app/src/main/assets/lottie/`) rather than trying to re-encode its color — the layer was
only ever meant to be fully transparent, so removing it is lossless. Re-exporting this asset from
Quar in the future will reproduce the same layer; strip it the same way rather than assuming a
fresh export is automatically safe.

A third exporter quirk, found live on a real Samsung Android device (reported as "concentric
circles instead of arcs" and the mark looking like it never animates): three of the mark's shapes —
`Second ticks`, `Inner side arcs`, `Outer side arcs` — are a full-circle `ellipse` stroked with a
**dash pattern** in the design file (e.g. `Second ticks` is `dashArray: [1.5, 5.202]` on a
radius-32 circle, read via `get_node`), which is what turns a plain ellipse outline into the look
of short ticks or partial arcs around the dial. Quar's Lottie export dropped the dash pattern
entirely on all three — the exported stroke (`"ty": "st"`) has no `"d"` (dash) array at all, so
`lottie-android` draws a plain solid stroked circle. Harmless-looking on its own, but `Second ticks`
is also the mark's one actually-animated shape (`transform.rotation` keyframed 0 → -360° across the
whole 300-frame timeline) — a solid, dash-less ring looks identical at every rotation angle, so the
dropped dashes also make the rotation animation look like it isn't playing at all, even though the
rotation keyframes themselves survived the export untouched. iOS never showed any of this, again
because its hero mark is a native SwiftUI reconstruction, not this file. Fixed by adding the dash
array back by hand to each of the three strokes in both copies of `hero-mark.json`, using the exact
dash/gap lengths read from the design file (`Second ticks` 1.5/5.202, `Inner side arcs` 55.71/76.24,
`Outer side arcs` 58.08/105.27) in Lottie's own stroke-dash shape (`"d": [{"n":"d",...},
{"n":"g",...}, {"n":"o",...}]`). Re-exporting from Quar in the future will drop these dashes again;
re-add them the same way, from each shape's own `dashArray` (`get_node`), rather than assuming a
fresh export carries it.

## icons/ (SVG, 24×24-ish viewboxes, stroke color `#6cf56a`)

| File | Source node | Used on |
| --- | --- | --- |
| `face-id.svg` | Lock screen, `Face ID button > Face ID icon` | Lock screen |
| `viewfinder-corners.svg` | Add account screen, `Viewfinder > Viewfinder corners` | Add account (QR scan) |
| `copy.svg` | Entry detail screen, `Copy button > Copy icon` | Entry detail, and the Code list's copy action |
| `download.svg` | Import screen, `Other authenticator apps > Download icon` | Import screen rows |
| `exchange.svg` | Import screen, `Credential Exchange file > Exchange icon` | Import screen (CXF row) |
| `vault-file.svg` | Import screen, `Ferrum vault file` row icon | Import screen (`.ferrumvault` row) — `VaultFileIcon` imageset |
| `google-auth.svg` | Import screen, `Google Authenticator` row icon | Import screen — `GoogleAuthIcon` imageset |
| `plain-list.svg` | Import screen, `Plain otpauth:// list` row icon | Import screen — `PlainListIcon` imageset |
| `add-plus.svg` | Code list screen, `Add button` plus glyph | Code list's Add button. Stroke is `#04130a` (dark), not the usual `#6cf56a` — it's drawn on top of the button's own green circle, which the shell draws natively; don't also wrap it in a green circle. |
| `checkmark.svg` | Export screen, the "Passphrases match" confirmation glyph | Export screen's passphrase-match state — `CheckmarkIcon` imageset |

The first five were specifically rebuilt as single open paths (see the design file's version
history, seq 36) so they export cleanly as icon assets; the other five were found later directly on
their screens (not pre-built as named icon groups) — don't recreate any of them from the
whole-screen mockups.

**Deliberately not exported**: the Code list's search field (magnifying glass) and "more options"
(three dots) glyphs, and the Export screen's warning card have no icon — these are either a few
plain shapes trivial to draw natively or a standard system glyph (`magnifyingglass` on iOS,
`Icons.search`/Material search on Android), not a brand-specific asset worth round-tripping through
Quar.

## app-icon/

| File | Source | Notes |
| --- | --- | --- |
| `ferrum-authenticator-icon-1024.png` | Page 1, artboard "Ferrum Authenticator mark" (`ab_auth`), 1024×1024, with the `au_label` wordmark text excluded | Master PNG for generating each platform's icon sizes |
| `ferrum-authenticator-icon.svg` | Same artboard, same exclusion, vector | Reference only — the PNG above is the one to resize for store/app icon catalogs |

`ab_auth` itself still carries the "Ferrum Authenticator" wordmark below the mark (for use as a
lockup elsewhere, e.g. marketing); the app icon deliberately drops it, since a store icon is just
the glyph. To re-export after a design change: duplicate `ab_auth`, delete its `au_label` text
child, export the duplicate, then delete the duplicate — see `quar-design-source` for the pattern.

Not yet run through either platform's icon-set generator (`Contents.json` / adaptive-icon layers);
that's shell-side build tooling, not a design-file export.

## Re-exporting after a design change

1. Open the project in Quar (`list_projects` / `get_project` for the current version).
2. Re-run `export` with the same node/page/format as the table above.
3. Replace the file here with the same name — don't rename, since the sprint-plan prompts and
   agent instructions reference these paths.
