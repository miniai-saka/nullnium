# Third-party licenses

The MIT license in LICENSE covers the nullnium additions. It does not relicense Chromium or dependencies.

* Chromium: BSD-style license, reproduced in licenses/Chromium-LICENSE. The complete generated Chromium credits and all bundled third-party notices accompany browser distributions.
* WireGuard Go netstack adapter: MIT license, copyright Jason A. Donenfeld and contributors; https://git.zx2c4.com/wireguard-go/ . Only its userspace networking adapter is used.
* gVisor: Apache License 2.0, copyright The gVisor Authors; https://gvisor.dev/ .
* Bouncy Castle C#: MIT license, copyright The Legion of the Bouncy Castle Inc.; https://www.bouncycastle.org/ .
* Go standard library and golang.org/x modules: BSD-style licenses, copyright The Go Authors; https://go.dev/LICENSE .
* SevenZip and its decompression dependencies: original BSD, MIT, Apache and public-domain licenses; https://github.com/bodgit/sevenzip .
* RustCrypto digest implementations, BLAKE3, CRC and their dependencies: their original MIT, Apache, CC0 and dual licenses; https://github.com/RustCrypto/hashes , https://github.com/BLAKE3-team/BLAKE3 , https://crates.io/crates/crc .

Dependency license texts are collected from the locked source dependencies during packaging. Build tools are not part of the browser distribution.
