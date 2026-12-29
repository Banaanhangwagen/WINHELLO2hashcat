# WINHELLO2hashcat

Extract a Windows Hello PIN verifier from offline Windows artifacts and crack
it with [Hashcat](https://hashcat.net) mode `28100`.

Tested with Windows 10 (21H1/21H2) and Windows 11. See the original
[Hashcat forum post](https://hashcat.net/forum/thread-10461.html) for background.

## Requirements

- Python 3.9+
- [dpapick3](https://pypi.org/project/dpapick3/)

## Usage

### Full Windows directory

If you have a complete Windows directory (live, mounted, or extracted):

```powershell
python WINHELLO2hashcat.py --windows "D:\Windows"
```

`--windows` expects the Windows installation directory itself, not the drive
root. It auto-detects the standard `SYSTEM`, `SECURITY`, `SOFTWARE`,
masterkey, `Crypto\Keys`, and `Ngc` paths. Any explicit path option overrides
the detected default.

### Explicit paths

For exported pass each path directly:

```powershell
python WINHELLO2hashcat.py `
  --cryptokeys "path\to\Microsoft\Crypto\Keys" `
  --masterkey "path\to\Microsoft\Protect\S-1-5-18\User" `
  --system "path\to\SYSTEM" `
  --security "path\to\SECURITY" `
  --ngc "path\to\Microsoft\Ngc" `
  --software "path\to\SOFTWARE"
```

Use `--pinguid "{GUID}"` instead of `--ngc` to target a single PIN protector.
`--software` is optional;

Add `--verbose` for diagnostic output. Run `--help` for all options.

## Options

| Option | Required | Description |
|---|---|---|
| `--windows PATH` | No | Windows installation directory (e.g. `D:\Windows`) |
| `--cryptokeys PATH` | Yes* | `...\Windows\ServiceProfiles\LocalService\AppData\Roaming\Microsoft\Crypto\Keys` directory |
| `--masterkey PATH` | Yes* | `...\Windows\System32\Microsoft\Protect\S-1-5-18\User` directory |
| `--system PATH` | Yes* | `SYSTEM` registry hive |
| `--security PATH` | Yes* | `SECURITY` registry hive |
| `--ngc PATH` | One of these | `...\Windows\ServiceProfiles\LocalService\AppData\Local\Microsoft\Ngc` directory |
| `--pinguid GUID` | One of these | PIN GUID to use instead of scanning NGC |
| `--software PATH` | No | `SOFTWARE` hive, adds usernames when using `--ngc` |
| `--verbose` | No | Verbose output |

\* Not required when `--windows` supplies the defaults.

## Notes

- TPM-backed protectors are not supported; the PIN key must use a software
  protector.
- Non-GUID entries in the NGC directory, such as `PregenPool`, are ignored.
- When working with a live system or mounted image, run as admin; the NGC
  directory may require SYSTEM-level access.
- Use these two commands in order to correctly acces the NGC-folder:
> TAKEOWN /f %windir%\ServiceProfiles\LocalService\AppData\Local\Microsoft\Ngc /r /D Y

> ICACLS %windir%\ServiceProfiles\LocalService\AppData\Local\Microsoft\Ngc /grant "%username%":(F) /t

## Credits

Inspired by `ngccryptokeysdec.py` by
[@tijldeneut](https://github.com/tijldeneut/dpapilab-ng/blob/main/ngccryptokeysdec.py).

Script authors: mneitsabes and Banaanhangwagen. License: MIT.
