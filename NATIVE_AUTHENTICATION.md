# Native Windows Authentication (Windows Hello, Passkeys, WAM)

> [!WARNING]
> This PILOT implementation must be built, unit tested (see CI) and validated manually and thoroughly on real Windows 10/11 machines (checklist below)
> before it is used in any exam or distributed in a signed installer.

## Idea
[Pilot Zero] is a hollestic approach to address the creeping of the native autherntication on Windows 11, which ncessiates a solution that doesnt compromise SEB. This approch is aiming to modify SEB Win so an administrator can selectively permit native Windows authentication interfaces (`Windows Hello, WebAuthn / FIDO2, Windows Credential UI, WAM, Security key UI`) during SSO, without broadly disabling kiosk restrictions or allowing arbitrary applications, then restore SEB foreground/focus after authentication completes.

## Approach:
1. Settings model: Add a NativeAuthenticationSettings model containing individual Boolean switches and a
conservative default policy.
2. Configuration serialization: Map the settings through the existing SEB configuration keys and
application data mapper so administrators can distribute them in .seb configuration files.
3. Process/window monitoring: Extend the application-monitoring decision path to recognise only
documented, expected Windows authentication components and their associated UI. Process permission
alone is not sufficient: the dialog's owning process, window identity, parent/owner relationship and
authentication context must be considered.
4. Focus handling: Preserve the approved authentication UI while it is active, then restore focus to SEB
when the flow ends. Do not exempt unrelated windows owned by the same process.

## Security requirements
- Do not disable kiosk mode or relax the general application allowlist.
- Do not allow Explorer, Task Manager, shells, command prompts or arbitrary child processes as a side
effect.
- Fail closed when a window cannot be positively associated with an approved authentication flow.
- Log allow/deny decisions for troubleshooting, without logging credentials, tokens or biometric data.
- Keep each exception independently configurable and default to disabled until the institution explicitly
enables it.

## Timeline of community attempts
Microsoft Entra ID makes passkeys the default sign-in method. The passkey prompt is a native *Windows Security* dialog, which SEB's application
monitor hides or closes, so SSO pages wait forever ([#1518](https://github.com/SafeExamBrowser/seb-win-refactoring/issues/1518),
[#921](https://github.com/SafeExamBrowser/seb-win-refactoring/issues/921)).

The current workaround is to permit `CredentialUIBroker.exe` as an application. As noted in #1518, this is unsafe unless the original name
**and** signature are set, because students could rename another application (e.g. Firefox) to `CredentialUIBroker.exe`.

There is a pull request ([#1595]https://github.com/SafeExamBrowser/seb-win-refactoring/pull/1595) that has a different approach, but more importantly, it doest have an AuthenticodeVerifier to verify the authenticity of CredentialUIBroker.

## What this change adds

### 1. Configurable allowlist (all disabled by default)

| Setting (`NativeAuthenticationSettings`) | `.seb` key | Default | Purpose |
| --- | --- | --- | --- |
| `AllowWindowsHello` | `allowNativeAuthWindowsHello` | `false` | Windows Hello UI (PIN, biometrics) |
| `AllowWebAuthn` | `allowNativeAuthWebAuthn` | `false` | Browser-triggered WebAuthn / FIDO2 (passkeys, security keys) |
| `AllowCredentialUi` | `allowNativeAuthCredentialUi` | `false` | Windows credential dialogs / broker UI |
| `AllowWebAccountManager` | `allowNativeAuthWebAccountManager` | `false` | Web Account Manager (WAM) UI |
| `AllowSecurityKeyUi` | `allowNativeAuthSecurityKeyUi` | `false` | Hardware security-key prompts |
| `RestoreFocus` | `nativeAuthRestoreFocus` | `true` | Return focus to SEB after the flow ended |

All keys are booleans in the top level of the `.seb` configuration (like other SEB keys). Values of any other type are ignored. Note that adding
keys to a configuration changes its Config Key hash. `RestoreFocus` is not an exception: it only has an effect after an approved flow.

Windows hosts the Hello, WebAuthn, credential and security-key dialogs in the same broker (`CredentialUIBroker.exe`), so they cannot always be
told apart: enabling **any** of these four permits the broker, and WAM alone does **not**. Each setting is still evaluated independently.

### 2. `AuthenticodeVerifier` closes the spoofing hole of #1518

`SafeExamBrowser.WindowsApi/AuthenticodeVerifier.cs` (`IAuthenticodeVerifier`) verifies signatures with `WinVerifyTrust`, for embedded **and
catalog** signatures (most Windows system files, including the credential broker, are catalog-signed).

The existing `ProcessFactory.TryLoadSignature` uses `X509Certificate.CreateFromSignedFile`, which only *extracts* the embedded certificate and
does not verify that it belongs to the file; a signature blob copied into another binary would yield the same thumbprint, and catalog-signed
files yield no signature at all. The new class does not have these weaknesses. The file is opened with write sharing denied during verification,
revocation checks are off and network retrieval is cache-only (no network access during an exam), and results are cached for 60 s and only for
an unchanged file (size and write time).

### 3. `NativeAuthenticationPolicy` fail-closed decision in the application monitor

A window is only permitted if **all** of these hold (every denial of a candidate is logged with its reason):

1. The matching feature is enabled.
2. Process name **and** original file name match a documented component (`CredentialUIBroker.exe`; WAM: `Microsoft.AAD.BrokerPlugin.exe`).
3. The image is in the expected protected location (`%SystemRoot%\System32`, resp. a `%SystemRoot%\SystemApps\Microsoft.AAD.BrokerPlugin_*` folder).
4. `AuthenticodeVerifier` reports a trusted signature and the signer's organization (`O=`) is exactly `Microsoft Corporation`.
5. The window belongs to the verified process, and its owner (if any) is SEB or the same process.
6. The flow was started from within SEB (SEB lost the foreground within the last 30 s) and has not run longer than 5 minutes.

Other windows of the same process are evaluated individually; Explorer, Task Manager, shells and arbitrary children are never part of the
catalog. Logs contain names, IDs and window class names only - no window titles, credentials, tokens or biometric data. When all windows of the
flow are gone, SEB brings one of its own regular windows back to the foreground (if `RestoreFocus` is on).

## Known limitations

* The catalog is based on the documented/observed Windows behavior and **must be confirmed on the target Windows builds**. In particular the WAM
  entry (`Microsoft.AAD.BrokerPlugin.exe`, original name not verified) and whether the Entra ID passkey prompt on your builds is hosted by
  `CredentialUIBroker.exe` need on-device confirmation. If a dialog is hosted elsewhere it stays blocked (fail closed) and the deny log shows it.
* The window of an approved broker is permitted as a whole; there is no finer distinction of dialog types.
* Signature, location and original name are checked at window time against the image path; replacing the file between check and use requires
  write access to the protected system folders.
* `SetForegroundWindow` may be refused by Windows under some foreground-lock conditions; focus restoration is best effort.
* Manually whitelisted applications (`permittedProcesses`) still use the legacy thumbprint check of `ProcessFactory`; migrating them to
  `IAuthenticodeVerifier` is a possible follow-up but changes behavior for applications with self-signed certificates and was left out.

## Tests and CI

* `SafeExamBrowser.Monitoring.UnitTests` - policy decision matrix (spoofed names, locations, signatures, owners, context, timeouts, focus).
* `SafeExamBrowser.WindowsApi.UnitTests` - real `WinVerifyTrust` tests (genuine, unsigned, tampered, copied/renamed binaries, caching, locking).
* `SafeExamBrowser.Configuration.UnitTests` - key mapping and defaults.
* `.github/workflows/build-and-test.yml` - builds the solution (x64/x86) on `windows-latest` and runs all unit test assemblies; AppVeyor config
  was extended with the two new test projects.

## Manual validation checklist (Windows 10/11, each kiosk mode)

- [ ] Passkey, Hello PIN, biometric and security-key sign-in succeed with the matching option enabled.
- [ ] Each option alone: other options still deny (see log).
- [ ] Cancel and timeout (> 5 min) end the flow; focus returns to SEB.
- [ ] A copy of any other executable renamed to `CredentialUIBroker.exe` (also in System32 look-alike folders) stays blocked.
- [ ] Explorer, Task Manager, cmd and other applications stay blocked during an active flow.
- [ ] Multi-monitor; with and without SEB service; 32-bit and 64-bit build.
