# Release process

Release and publication are human decisions (GOVERNANCE). The workflow only prepares a **draft**.

## Steps

1. Maintainer bumps `version` in the root `Cargo.toml` and moves the CHANGELOG entry out of "unreleased", in a reviewed PR.
2. Maintainer pushes a tag equal to that version: `git tag v0.1.0-alpha.1 && git push origin v0.1.0-alpha.1`.
3. `.github/workflows/release.yml` (Windows runner):
   - checks tag = `Cargo.toml` version;
   - runs the tests;
   - builds the CLI with the `experimental-actions` feature (priority action, threat model D8) and fails unless `vibebooster.exe` contains `SetPriorityClass` and `SetProcessInformation` and `vibebooster-gui.exe` contains neither;
   - installs pinned tools: cargo-about 0.9.3, cargo-cyclonedx 0.5.10 (`--locked`);
   - packages `vibebooster.exe`, `vibebooster-gui.exe`, README, LICENSE, CHANGELOG, THIRD_PARTY_NOTICES, `THIRD_PARTY_LICENSES.md` (cargo-about, offline, `--fail`), `rules/example.toml`, CycloneDX SBOMs in `sbom/`;
   - writes `SHA256SUMS.txt` (zip + each top-level file);
   - creates a **draft pre-release** with the zip and checksums. Token permission `contents: write` only in this job.
4. Maintainer downloads the draft, checks it (below) and clicks *Publish*.

Rehearsal: run the workflow manually (`gh workflow run release.yml --ref <branch>`). Same build and packaging, the zip is kept 3 days as a workflow artifact, no release is created. Packaging stops on any failing command and checks that every required file exists and is non-empty before zipping.

## Checks before publishing (COMPLIANCE)

- `SHA256SUMS.txt` matches the downloaded zip: `Get-FileHash <zip> -Algorithm SHA256`.
- `vibebooster.exe --version` shows the tag version; `vibebooster.exe boost --dry-run` works; `vibebooster.exe status` says idle.
- CI green on the tagged commit, `cargo deny` included; GitHub secret scanning shows no alert.
- CHANGELOG known limitations are current (unsigned binaries, GUI memory).

## Not done

- **No code signing** (Authenticode). Stated in the CHANGELOG and release notes; SmartScreen may warn.
- Build is not verified as reproducible.
- Gain benchmark (PRD F12): docs/BENCHMARK.md (synthetic, one machine). The tools' own cost is in docs/SCANNER.md and docs/GUI.md.

Dry run on the maintainer's machine (2026-12-03): same packaging script, zip 1.99 MB, 112 crates in `THIRD_PARTY_LICENSES.md`, 3 SBOMs, no user path in generated files.
