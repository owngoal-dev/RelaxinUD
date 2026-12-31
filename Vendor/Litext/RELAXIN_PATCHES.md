# Relaxin integration

Upstream: `Lakr233/Litext`

Revision: `14c1b3048d5cf85cda275926936d8fd053fc460e` (3.8.3)

`Source` is `Sources/Litext`, compiled directly into the app. `LitextAnimation`
is not here.

- The SwiftUI view is gone, so that the app does not load SwiftUI. Its name was
  also the namespace of the other types, which `TextLabel.swift` keeps.
- The file for AppKit is gone.
- The titles of the selection menu are plain English strings without a string
  catalog: text in Relaxin cannot be selected, so the menu never shows.
- `package` access is internal, because the app is not a package.
