# Windows 11 reference VM (arm64, QEMU + HVF)

LiberNT compares its behavior against Windows 11. This VM is the reference; compare only in `test` mode, so the image never changes. Results here are black-box observations only (status codes, outputs, sizes).

## Install

- Use the arm64 ISO from microsoft.com. Say which build it is when citing results (an Insider build is not the GA release).
- No TPM: QEMU's `tpm-tis-device` fails under HVF with `HV_BAD_ARGUMENT`. Skip Setup's checks with `HKLM\SYSTEM\Setup\LabConfig` (`BypassTPMCheck`, `BypassSecureBootCheck`).
- No network in OOBE: press Shift+F10, click inside the cmd window (keys do not reach it before it has focus), then run `start ms-cxh:localonly`.
- A keyboard on macOS may not deliver Shift+F10; send it over QMP instead.

## Driving the VM over QMP

- Win+X does not open its menu over QMP; right-click Start instead.
- A guest reboot hangs on "Restarting" (PSCI reset under HVF). Use QMP `system_reset`. Windows then shows a black screen until Win+Ctrl+Shift+B. A `test` snapshot survives a reset inside the same QEMU process.
- After a bug check the guest also hangs on a black screen: `system_reset`, wait about 90 s, then Win+Ctrl+Shift+B.

## Running a LiberNT kmtest on Windows 11

1. Pack `kmtest.exe` and `kmtest_drv.sys` (arm64 build) into an ISO: `hdiutil makehybrid -iso -joliet -o kmt.iso <dir>`.
2. Attach it: `-drive file=kmt.iso,media=cdrom,readonly=on,if=none,id=kmt -device usb-storage,drive=kmt`.
3. In an admin PowerShell: `bcdedit /set testsigning on`, reboot.
4. Create a code-signing certificate with `New-SelfSignedCertificate -Type CodeSigningCert`, add it to the LocalMachine Root and TrustedPublisher stores.
5. Copy the files to `C:\kmt`, `attrib -r` them (files from the CD are read-only), sign them with `Set-AuthenticodeSignature -HashAlgorithm SHA256` (the default hash fails to load with 0x241), and run `kmtest.exe <Test>`.
