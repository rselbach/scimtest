# Desktop app

The desktop app uses [Rune](https://github.com/anomalyco/rune) and its `rune-kit`
components, and runs the Rust identity engine in the same process. The local
JSON API, OIDC/SAML endpoints, directory, and SCIM client share its saved SQLite
state. The window renders natively via GPU without a WebView.

## Run from source

Use stable Rust. macOS builds require an Apple silicon Mac, macOS 26, and Xcode.
Linux builds require the XKB, Wayland, fontconfig, freetype, OpenSSL, and Vulkan
development libraries:

```sh
./packaging/rust/install-linux-deps.sh
```

Pass `--build-only` for compile-time libraries only, or `--packaging-only` for
package-building and Xvfb smoke-test runtime tools.

Start the desktop app or the headless local API runner:

```sh
cargo run --locked -p scimtest-desktop
cargo run --locked -p scimtest-core --bin scimtest -- --no-open
```

Source builds work locally without GitHub enrollment. Use `--state-file` to
select a specific database.

## Check the UI headlessly

With `SCIMTEST_PREVIEW_STATE` set, the desktop binary opens that database
without starting the HTTP/tunnel services and accepts Rune's headless flags. An
empty database gets the Greendale sample directory. Render a scene, dump its
element and accessibility tree, or drive it with a script:

```sh
SCIMTEST_PREVIEW_STATE=/tmp/greendale.db cargo run -p scimtest-desktop -- \
  --snap users.png --theme dark
SCIMTEST_PREVIEW_STATE=/tmp/greendale.db cargo run -p scimtest-desktop -- \
  --snap editor.png --scene user-editor --tree editor.json
```

The available scenes are listed in `SCENES` in
`crates/scimtest-desktop/src/workspace.rs`.

## Build release packages

Release builds embed the public application profile ID and require GitHub
enrollment before the workspace and local test endpoints unlock:

```sh
SCIMTEST_APPLICATION_PROFILE_ID='<32-character-profile-id>' \
  ./packaging/rust/build-desktop.sh build/scimtest-desktop 0.0.0 macos
```

Use `linux` instead of `macos` to build a single Linux desktop binary without
embedding a package format (or pass `deb`, `rpm`, or `pkg.tar.zst` to embed a
fallback `SCIMTEST_PACKAGE_KIND` directly). Each Linux packaging script takes
four required arguments — binary, output package, version, and architecture
(`amd64` or `arm64`) — plus an optional fifth `RELEASE_NOTES` markdown path, and
writes `/usr/share/scimtest-desktop/package-kind` so the binary detects its
package format at runtime. Packages declare the window-system, icon-theme, and
Vulkan runtime dependencies.

The release workflow builds Rust once on Linux (`linux`) and packages that
single binary into `.deb`, `.rpm`, and `.pkg.tar.zst` (alongside macOS arm64),
signs and notarizes the macOS app and DMG, verifies installed Linux packages
under Xvfb, and publishes the archives, signed update feed, legacy Sparkle
appcast, and Homebrew cask on tagged `v*` releases. The updater retains its
pinned signing key (`packaging/macos/update-requirement.txt`), Developer ID, and
notarization requirements.
