FTXUI 7.0.3, upstream commit `f921fad208912747c17d129a8ef75ec7624b6eec`.

Source package: `ArthurSonzogni-FTXUI-f921fad208912747c17d129a8ef75ec7624b6eec.tar.gz`.
SHA512: `f04222b545ce1a4f35e3285c8ec146e4d2bfed7f7e2860adc272014e46b2389f09b3d257c152c4a966de84c3a00be1c5d69abd1d1b2da20e7dce9b60016cd85b`.

The unmodified source archive was copied from the read-only historical pure F
source cache; compiled libraries and installed prefixes were not reused.
`cmake/FTXUIPin.cmake` verifies the package hash and builds fresh static libraries
with static MSVC CRT in the current build tree. Configuration does not download
dependencies or execute the vcpkg overlay. `ports/ftxui` documents the matching
reviewed overlay recipe for a future authorized package-manager build; its
presence is not evidence that vcpkg executed it.

Upstream release and license verified live for A11:

- [Release v7.0.3](https://github.com/ArthurSonzogni/FTXUI/releases/tag/v7.0.3)
- [Pinned source](https://github.com/ArthurSonzogni/FTXUI/tree/f921fad208912747c17d129a8ef75ec7624b6eec)
- [Pinned MIT license](https://github.com/ArthurSonzogni/FTXUI/blob/f921fad208912747c17d129a8ef75ec7624b6eec/LICENSE)

Copyright (c) 2019 Arthur Sonzogni. The complete upstream MIT license is in
`LICENSE`; configuration also copies it into the build's `licenses` directory.
The receipt gate checks the complete extracted package, actual object CRT
directives, static archives, product PE imports and generated transitive graph.
