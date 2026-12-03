# Third-party notices

Dependencies compiled into `vibebooster.exe` (target `x86_64-pc-windows-msvc`, from `Cargo.lock`):

| Crate | Version | License (SPDX) | License chosen | Source |
|---|---|---|---|---|
| windows-sys | 0.101.0 | MIT OR Apache-2.0 | MIT | https://github.com/microsoft/windows-rs |
| windows-link | 0.101.0 | MIT OR Apache-2.0 | MIT | https://github.com/microsoft/windows-rs |

Both crates are pure declarations/link shims (`build = false`, no bundled binaries). License text, identical in both crates (`license-mit`):

```text
MIT License

Copyright (c) Microsoft Corporation.

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE
```

## JSON (journal parsing, added in VIB-7)

| Crate | Version | License (SPDX) | License chosen | Source |
|---|---|---|---|---|
| serde_json | 1.0.154 | MIT OR Apache-2.0 | MIT | https://github.com/serde-rs/json |
| serde_core | 1.0.229 | MIT OR Apache-2.0 | MIT | https://github.com/serde-rs/serde |
| itoa | 1.0.19 | MIT OR Apache-2.0 | MIT | https://github.com/dtolnay/itoa |
| zmij | 1.0.23 | MIT | MIT | https://github.com/dtolnay/zmij |
| memchr | 2.8.3 | Unlicense OR MIT | MIT | https://github.com/BurntSushi/memchr (Copyright (c) 2015 Andrew Gallant) |

Used without `derive` (no proc-macro crates are compiled). `serde_json`, `serde_core` and `zmij` have build scripts; reviewed: they only read Cargo env vars, may run `rustc --version`, and emit `cfg` flags / write into `OUT_DIR`. No network or file access outside the build directory.

These crates ship the standard MIT text (their `LICENSE-MIT` files carry no separate copyright line, except memchr as noted):

```text
Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

Development tools (not distributed): cargo-deny 0.22.2 (MIT OR Apache-2.0). CI uses `actions/checkout` (MIT) pinned by commit SHA. See COMPLIANCE.md and `deny.toml`.
