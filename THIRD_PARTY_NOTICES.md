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

Development tools (not distributed): cargo-deny 0.22.2 (MIT OR Apache-2.0). CI uses `actions/checkout` (MIT) pinned by commit SHA. See COMPLIANCE.md and `deny.toml`.
