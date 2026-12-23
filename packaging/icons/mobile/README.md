# Mobile icon layers

Same design as the desktop icon (`../hicolor/scalable/apps/`): a keyhole node with circuit-trace roots, white on violet `#5418AC`.

| File | Use |
|---|---|
| `icon.svg` | iOS / App Store / Play Store master, 1024×1024 full bleed, square corners (the system masks them) |
| `glyph.svg` | White drawing on transparent: iOS dark and tinted modes, Icon Composer foreground layer |
| `adaptive-fg.svg` | Android adaptive icon foreground, 108×108, drawing inside the 66 dp safe circle |
| `adaptive-bg.svg` | Android adaptive icon background (solid violet) |
| `adaptive-mono.svg` | Android themed icon (monochrome) layer; only its alpha is used |

The Android app uses these as VectorDrawables in `android/app/src/main/res/drawable/`: `ic_launcher_foreground.xml` and `ic_launcher_monochrome.xml` (same path and transform as `adaptive-fg.svg`), `ic_logo.xml` (the glyph in violet, for the autofill list). The violet is `icon_background` in `values/colors.xml`. Regenerate them when the SVGs change.
