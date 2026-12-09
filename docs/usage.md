# Usage

`raspberry` is a patch driver, not a single self-contained binary. It checks the locked LINE PLAY 10.1.0.0 APK, applies already-built artifacts with the pinned JDK, Android SDK and smali tools, and signs an APK outside every git repository. It does not download tools, embed a key, or redistribute the game.

Build the artifacts first, from the repository root. These scripts write only under the gitignored `build\` tree:

```
powershell -File scripts\build-native.ps1
powershell -File scripts\build-dex.ps1
powershell -File scripts\build-dexpatch.ps1
go build -o $env:TEMP\opencode\raspberry\raspberry.exe .\cmd\raspberry
```

`build-native.ps1` needs NDK r30 (`%LOCALAPPDATA%\Android\Sdk\ndk\30.0.16248370` unless `ANDROID_NDK_HOME` is set) and mingw gcc for its host tests. `build-dex.ps1` needs `javac`, SDK platform `android-37.0` and build-tools `36.0.0` `d8`. `build-dexpatch.ps1` needs JDK 25 and the pinned smali 3.0.10 jars at `%LOCALAPPDATA%\Raspberry\tools\smali\3.0.10\lib`. Pins and the reason those tools are not one executable are in [build.md](build.md).

Then, with the keystore and output directory outside every repository (for example under `%LOCALAPPDATA%\Raspberry\` and `%TEMP%\opencode\raspberry\`):

```
& $env:TEMP\opencode\raspberry\raspberry.exe patch `
  --apk <pristine.apk> `
  --endpoint <host> `
  --port 443=<https-port> `
  --out <absolute-dir-outside-any-repo> `
  --keystore <absolute-keystore-outside-any-repo> `
  --password-file <absolute-owner-only-password-file>
```

The signed file name is fixed: `raspberry-lineplay-10.1.0.0.apk`. An existing file is not overwritten.

Installing a build for a different HTTPS origin requires fresh Discord SSO; it does not reuse the previous operator's saved authorization. A fresh SSO clears the old game-session cookie, not accounts or downloaded assets. Losing/changing the APK signing key still requires uninstalling the old app before Android will accept the replacement.

After Discord sign-in the browser opens `raspberry://auth`, which returns to LINE PLAY by itself (if the browser asks, allow opening LINE PLAY). The game finishes sign-in in the foreground; tickets last at most two minutes. If the ticket expires, use Retry for a new sign-in. The pending ticket is not saved across app/process exit.

Once the game is ready, the normal no-session path automatically uses the Discord-authorized guest transport instead of asking you to Register, Start as Guest or Log In again. An existing game-session cookie keeps the stock returning-player path. Separate consent prompts are not bypassed.

The notice-routing upgrade resets only the old notice-list cache and its four list cursors once for an unbound or changed endpoint. Cached notices/read history from that old origin are discarded; sign-in, game-session data and downloaded assets are preserved. Future notices from the same endpoint are not reset on every launch.

## Server list

The sign-in dialog (Android and iOS) has a Server row. The endpoint baked into the APK or IPA is listed first; players can add servers (host plus the same optional port map as `--port`, e.g. `443=8443,80=8080`, and an optional name the lists show instead of the host), edit or remove them, and pick one. Without a name, `cherry.festivity.moe` shows as Festivity's official server and `168-110-12-27.sslip.io` as the Naot test server, in the dialog's language. A pick is used by the next start only; a sign-in records the server it was made on, and later starts connect there, so a pick that never signs in falls back to the last server the player signed in to. The baked endpoint is used until the first sign-in. The edit list leaves out the server the app is connected to. Once per start the dialog also opens for a signed-in player, with Continue, so the rows are reachable without signing out; a sign-in is bound to its server, so switching asks for a sign-in on the new one. Switching closes the app, since the native routing is set up once per start. The files live in the app's private storage under `raspberry/` (Android `files/`, iOS `Application Support/`): `servers.json`, `endpoint-next.json`, `endpoint-last.json` and `language.txt`.

The dialog and its server dialogs follow the game's languages (English, Traditional Chinese, Japanese, Korean, Thai); the language row switches them, and until then the device language is used.

## Commands

`verify --apk <file>` checks size and SHA-256 only. Any other input is refused. The error text is the size and digest, never file bytes.

`keygen --keystore <absolute-new-file> (--password-file <file> | --password-env <name>)` creates a 3072-bit RSA PKCS#12 keystore through the JDK `keytool`. The password is the store password and the key password. It is never an argument. Back up the keystore: losing it means reinstalling every build made with it. `sign` keeps the keystore owner-only and refuses a loose key at sign time.

`patch` requires `--apk`, `--endpoint`, `--out` and `--keystore`, plus exactly one of `--password-file` or `--password-env`. `--out` and `--keystore` must be absolute. Both, and the output file, are refused when they sit inside a git worktree, including this repository and the read-only game archives. Relative paths are refused before any APK byte is hashed and before any output file is created.

Repeatable `--port <client>=<endpoint>` accepts client ports 80, 443, 10000 and 10123. Omitted ports stay identity. The endpoint is a DNS name or an IPv4 literal; `198.18.0.1` is reserved by the native hook and rejected. The baked asset is the shared descriptor serializer (`v`, `host`, optional `cdn`, and `ports`).

`--cdn-host <dns>` is optional on both `patch` and `ipa patch`. When set, it bakes `"cdn":"<dns>"` into `endpoint.json` so read-only static asset `GET` requests (`play-static.line-scdn.net`, `play-static.line-apps.com`, `obs.line-scdn.net`) go directly to `https://<dns><path>[?<query>]` on port 443 with `SNI`/`Host` = `<dns>` instead of round-tripping through the main endpoint. Must be a DNS hostname (not an IP literal and not in LINE's redirected host set). Omitting `--cdn-host` leaves `endpoint.json` and single-endpoint behavior unchanged. API traffic and authenticated `obs.line-apps.com` uploads always stay on `--endpoint`.

`--build` defaults to `build` and must already contain `native/arm64-v8a/libraspberry.so`, `native/armeabi-v7a/libraspberry.so` and `dex/classes5.dex`. `--patches` defaults to `patches` (`libgame-arm64.tbl`, `libgame-armv7.tbl`). `--dexpatch-classpath` defaults to `build\dexpatch` plus the pinned smali `lib\*`. `--java`, `--keytool`, `--zipalign` and `--apksigner` default to this lab's JDK and SDK build-tools 36.0.0 (`apksigner.jar`, not the `.bat`). Override them with absolute paths when the defaults are wrong. `JAVA_HOME` on this host may point at `bin`; the default lookup checks both.

After the native tables are applied, patch runs dexpatch `patch` and then dexpatch `verify` on `classes3.dex`. Verify must succeed before the APK is assembled or signed. Signing uses zipalign, then apksigner v1+v2+v3, then signature verification. JDK 25 may print a native-access warning on success; the process exit status is the result.

`--dev-pin-sha256` is optional and off by default. It is 64 hex characters, the SHA-256 of the endpoint leaf certificate, written only to `assets/raspberry/devPinSha256` when the flag is set. The client still requires platform certificate validation first; the pin is an extra check for that endpoint. It does not make a self-signed certificate trusted, and it does not change WebView or Chrome trust. A build that sets it prints a lab warning.

`--qol` selects optional quality-of-life patches: `all` (default), `none`, or a comma list of ids. Compatibility patches are always applied. `ipa patch` takes the same flag. The ids and their effects are in [qol.md](qol.md).

`--rename <name>` is optional on both `patch` and `ipa patch`. When set, it changes only the app's display name (Android `<application>`/`GateWay` `android:label`; iOS `Info.plist` `CFBundleDisplayName`/`CFBundleName` plus all six localized `*.lproj/InfoPlist.strings`). Without `--application-id`/`--bundle-id` it also keeps the stock package/bundle ID, so existing players can still upgrade in-place. Valid UTF-8 up to 80 characters, no control characters or whitespace-only names.

`--application-id <id>` (`patch`, Android) is optional. When set, the APK gets that application ID (for example `org.example.beta`) and installs beside the original LINE PLAY with its own data. The manifest package, provider authorities, the custom C2D permission and the `cct.` host move to the new ID, and the resource table package name follows it, so resource lookups by package name keep working. Players must download the game data again on the first launch and sign in with Discord again. The original app is untouched. The ID must have at least two dot-separated segments, each starting with a letter and then letters, digits or underscores, at most 127 ASCII characters, and must not equal the stock `jp.naver.lineplay.android`. With two Raspberry builds installed, Android may ask which app opens `raspberry://auth`; Cherry accepts only that return URL, so pick the app that started the sign-in. The Android notification sound URI and push badge still name the stock package; this is cosmetic.

`--bundle-id <id>` (`ipa patch`, iOS) is optional. When set, it replaces `CFBundleIdentifier` only; URL schemes and other stock values stay. The bundle ID gets its own data container, so the same first-run download and Discord sign-in apply, and the original app is untouched. It must have at least two dot-separated segments of ASCII letters, digits and hyphens, at most 127 characters, and must not equal the stock `jp.naver.lineplay`.

`version` prints `raspberry 0.0.0-r0`.

## iOS inspection and patching

```text
raspberry ipa inspect --ipa <decrypted.ipa>
```

`ipa inspect` accepts only the locked iOS 10.1.0 IPA documented in [ios.md](ios.md). It verifies size and SHA-256 before parsing a bounded in-memory snapshot, then prints JSON metadata for the main executable. It neither extracts nor changes files and does not patch, sign or install an IPA.

Bundle identity is explicitly labeled as a locked-baseline constant, not a parsed provisioning claim. Mach-O minimum OS and package minimum OS are different fields: the inspected executable declares iOS 12.0 while this app's `Info.plist` requires iOS 15.0. A successful report does not establish a valid signature, installability or gameplay compatibility.

To build the iOS runtime library and patch the locked iOS 10.1.0 IPA on macOS (with Xcode's `iPhoneOS` SDK installed):

```text
./scripts/build-ios-runtime.sh
go run ./cmd/raspberry ipa patch \
  --ipa <decrypted.ipa> \
  --endpoint cherry.example.org \
  --port 443=<https-port> \
  --out <absolute-dir-outside-any-repo>
```

`scripts/build-ios-runtime.sh` writes `build/ios/libraspberry.dylib` (`arm64-apple-ios15.0`, `@rpath/libraspberry.dylib`, version `1.0.0`) under the gitignored `build/` tree. `ipa patch` accepts repeatable `--port <client>=<endpoint>` mappings (ports `80`, `443`, `10000`, `10123`) and an optional `--dylib <file>` (default `build/ios/libraspberry.dylib`), verifies all Mach-O write/guard windows and deterministic ZIP assembly in memory, and writes `raspberry-lineplay-10.1.0-unsigned.ipa` atomically without overwriting an existing file. The output IPA is unsigned; sign and install it with your signing tool or vphone.

Raspberry preserves the input bundle ID when it builds the IPA. If your signer assigns a different bundle ID, keep that installed ID and signing identity the same across updates so iOS can retain the existing app data. Rebuild the runtime as well as the IPA when updating Raspberry.

## Limits

Combined signed reruns have been verified byte-identical, with exactly the [documented entry changes](patches.md). Full game/auth/web acceptance is still pending. Native game TLS verification stays disabled in the stock client; see [security.md](security.md). The patcher does not fix that. A successful local sign is not evidence of production transport security. The DEX verifier checks untouched methods and full expected edited bodies; the command refuses to sign when that check fails.
