# D.Y.F.Y.K — "Did You Forget Your Keys"

A small Windows tool that reads an **iOS keychain backup** (`backup_keychain_v2.plist`) and
recovers the secrets inside it — including the **SQLCipher database key** used by apps like
**Signal** and **Session** — through a simple forensic dashboard.

> For use on devices and data you are authorized to examine.

![DYFYK — forensic intake dashboard](dashboard.png)

![DYFYK — decryption complete](dyfyk_done.png)

*The dashboard, and a completed run — 1,711 keychain entries decrypted (0 failed), with the source SHA‑256 logged for integrity.*

## Why this exists
Built to help **investigators and practitioners on a budget**. Keychain/SQLCipher key
recovery is often locked behind expensive commercial suites — this does the core job for
**free**: free to download, free to use, open source, no paid tools and no code‑signing
certificate required. If it helps you get into evidence you're authorized to examine without
blowing a budget, it's doing its job.

## What it does
- Parses an iOS keychain backup plist
- Decrypts each entry (two-step **AES‑256‑GCM**: class key → item key → contents)
- Lets you filter (e.g. `signal`) and exports **TXT / CSV / JSON** reports
- Every report carries a forensic header: examiner, case #, exhibit #, source filename,
  **SHA‑256** of the source, timestamp, and entry counts

> Note: a GrayKey *full file system* keychain export is usually already decrypted — its item
> values are in the clear, so no AES‑GCM step is needed for that format.

## Run it
**Option A — just run (needs Python 3.9+):** double‑click `run_dev.bat`
**Option B — build a standalone .exe:** double‑click `build_exe.bat` → produces `dist\DYFYK.exe`

A prebuilt `DYFYK.exe` is included in this folder.

> ⚠️ **Unsigned build.** Windows may show *"Windows protected your PC"* (SmartScreen) on first
> run — click **More info → Run anyway**. Some antivirus may flag it as a false positive. This
> is normal for free, unsigned PyInstaller tools. If you'd rather not trust the prebuilt exe,
> build it yourself with `build_exe.bat` from the source in this repo.

### Requirements
- Windows, Python 3.9+ (tick *Add python.exe to PATH* during install)
- Tkinter ships with Python on Windows
- `cryptography` (the `.bat` scripts install it automatically)

## Using the dashboard
1. **Case information** — examiner / username, case number, exhibit number
2. **Evidence** — browse to the keychain `.plist` (or drop it next to the exe and leave the box blank — it auto‑detects); optional **Filter** box narrows results
3. **Output** — choose a folder and tick TXT / CSV / JSON
4. **Decrypt** — progress bar + log; files are named `DYFYK_<case>_<exhibit>_decrypted.(txt|csv|json)`

## Sample output

Redacted examples from a **test** keychain — all real key material is blacked out:

![DYFYK report — header and first entry](report_redacted.png)

![Signal SQLCipher key recovered (redacted)](signal_redacted.png)

![Raw keychain plist — unwrapped class keys redacted](plist_redacted.png)

## ⚠️ Handling
Output contains **secrets in plaintext** (including SQLCipher key material). Treat it as
evidence: store on controlled media and delete working copies when finished. Do not commit
any real keychains, databases, or decrypted output to this repository.

## Note on the prebuilt .exe
It's an unsigned PyInstaller one‑file build, so Windows SmartScreen or antivirus may warn on
first run (a common false positive for this kind of build). You can always build it yourself
with `build_exe.bat`.

## Creators
- **Frank Mazzola**
- **Claude** (Anthropic)

## Disclaimer
For authorized examinations only. Use it solely on devices and data you have the legal right to
access. Provided **as‑is, without warranty of any kind**; the creators assume no liability for
misuse or for any outcome of its use.
