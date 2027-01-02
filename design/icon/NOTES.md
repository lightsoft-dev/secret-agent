# App icon

**A phone as the head of a key.** One silver object on graphite: the phone holds the key, and the key works only through the phone. The two teeth have the same length and thickness. `glyph.svg` is the same drawing in one colour for small sizes.

`./build.sh` draws the iPhone, web and Mac icons from `app-icon.svg`. The Mac app has its own copy of the path in `glyph.svg` (`Glyph` in `Views.swift`). The site and the web app show `pwa/icon-192.png`.

`alternatives/` has the other ideas. Silver: a key cut out of a phone's screen, and a round key with a phone cut out. Green, from before: B, a ring closing around a keyhole (the icon until January 2027), A, a key with a ring as its bow, and C, a key as the hand of a dial. To use one, copy it over `app-icon.svg` and run `build.sh`.
