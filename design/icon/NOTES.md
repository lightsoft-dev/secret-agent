# App icon

**Key in a phone.** A dark phone on silver, with a key cut out of its screen: the key is on the phone, and only the phone lets it out. Both shapes stay readable at 29 px. `glyph.svg` is the same drawing in one colour for small sizes.

`./build.sh` draws the iPhone, web and Mac icons from `app-icon.svg`. The Mac app has its own copy of the path in `glyph.svg` (`Glyph` in `Views.swift`). The site and the web app show `pwa/icon-192.png`.

`alternatives/` has the other ideas. Silver: a key whose head is a phone, and a round key with a phone cut out. Green, from before: B, a ring closing around a keyhole (the icon until January 2027), A, a key with a ring as its bow, and C, a key as the hand of a dial. To use one, copy it over `app-icon.svg` and run `build.sh`.
