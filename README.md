# RBW Service Checker

Made by Joel, for Ranked Bedwars ScreenShare Management.

Shows whether the Windows services that forensic tools rely on are running, looks for signs that they were stopped or changed, and can turn them back on. Works on Windows 10 and 11 with the built-in Windows PowerShell 5.1.

> **A stopped or restarted service is a lead, not proof.** Optimizers, "debloated" Windows installs, crashes, updates and Windows itself also stop or restart services. Always compare the times with the moment of the freeze/SS request (Art. 92 Type I) before you call it a bypass attempt.

## Start it

Only with the suspect's consent. Open a **new** PowerShell or Command Prompt window, because the tool clears the window it starts in. Then run this command. It also works in the Win+R box:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -Command "irm https://raw.githubusercontent.com/J4CK4L32124/RBW-Service-Checker/main/RBWServiceChecker.ps1 | iex"
```

If you see `'irm' is not recognized`, only the short form `irm ... | iex` was pasted into Command Prompt. Use the full command above.

Or download `RBWServiceChecker.ps1`, right-click it and choose **Run with PowerShell**.

Windows asks for administrator rights. The suspect may have to click **Yes**, because AnyDesk and RustDesk often cannot show or control that prompt.

A red "not recognized" line can flash by just before the window clears. That is harmless: it is the file's byte order mark, see "Editing the script".

## During a screenshare

1. Note the time of the freeze/SS request.
2. Start the tool. The terminal shows every service with a check, a `!` or a cross, with a color legend below the list. The blinking snake eye is only decoration; it is left out when the terminal is too small. Then the window opens. Nothing is changed at this point.
3. The window opens in a simple view: the exact service name, what it is for, On or Off, and an **Enable** button. Click **Details** for the start times, the **Finding** column and the **Event log** tab.
4. Click **Export report** and post the SHA-256 in the ticket straight away.
5. Only then turn services back on: **Enable** in the row of one service, **Enable all**, or **Enable selected** in the detailed view. The original state is saved again automatically first. If it cannot be saved, nothing is changed.
6. Click **Export report** again, so the changes are recorded too.

Do not reboot the PC during the screenshare. A reboot resets all start times.

## Colors

| Color | Meaning |
|---|---|
| Green | Running, with a normal start type |
| Orange (yellow `!` in the terminal) | Running, but started more than 10 minutes after boot, or its start type was changed. Also used when access was denied |
| Red | Stopped, disabled or missing |
| Blue | Extra check that Article 8 does not name. The symbol or the text shows whether it is on |

**Do not ban for "Disabled Services" because of a blue service alone.** Blue services only give extra clues.

Good to know:

- **"not started since boot"** means the service was already off when Windows started. It was *not* stopped after the freeze.
- **"did run since boot, then stopped"** means it stopped at some point in this Windows session. Look for the time in the event log.
- **Appinfo** starts when it is needed, so a late start is normal and stays green. This tool's own administrator prompt can start it.
- **bam** is a kernel driver and has no process, so it has no start time.
- **"shares its process"** means the start time belongs to a group of services, not only to this one.
- Services you turn on with the tool become **orange**, not green (blue ones stay blue). They really were started after boot.
- With Windows Fast Startup, "shut down" does not count as a reboot, so the boot time can be days old.

## What it checks

| Service | Normal start type | Why it matters |
|---|---|---|
| SysMain | Automatic | Prefetch: which programs ran, when and how often |
| PcaSvc | Automatic (Delayed), Manual on some builds | Traces of executed programs |
| DPS | Automatic | Diagnostics, including SRUM app and network usage |
| EventLog | Automatic | Records service changes and cleared logs |
| Appinfo | Manual | Handles administrator prompts |
| bam | System (driver) | Program paths and last run time per user |
| DiagTrack (blue) | Automatic | Diagnostic data can hold program traces |
| DusmSvc | Automatic | Network usage per application |
| CDPSvc (blue) | Automatic (Delayed) | Related to the activity history (ActivitiesCache.db) |
| WSearch | Automatic (Delayed) | The index can still list moved or deleted files |
| Dnscache (blue) | Automatic | Recently contacted domains; a restart empties the cache |
| Schedule | Automatic | Scheduled tasks can start or clean up cheats |

Event log entries, since the last boot or the last 7 days, whichever is longer:

| Event | Meaning | Shows who did it? |
|---|---|---|
| 7036 | Service stopped or started | No, Windows does not record it |
| 7040 | Start type changed | Yes |
| 7045 | New service or driver installed (all services) | Yes |
| 104 / 1102 | A log was cleared / the Security log was cleared | Yes |

Some Windows builds do not log 7036 at all. The tool says so when it finds none. In that case, no stop events does **not** mean that nothing was stopped. Many 7045 entries are normal: programs such as MSI Center install their driver again at every boot.

## Reports

Reports go to a folder `RBW-SS_<PC>_<time>` on the Desktop, or in another place you pick. Each report has three files:

- `.txt` to read. It also contains the hash of the `.json`.
- `.json` with the same data for other tools.
- `.sha256` with the hashes of both.

The hash only proves that a report was not edited **after** you posted the hash, so post it during the screenshare. Reports contain the PC name and Windows account name. Do not post them in public channels.

## What the tool does to the PC

- It changes nothing until you click an enable button and confirm.
- It never stops or disables a service, clears a log or uploads anything. The only download is the `irm` command itself.
- Enabling sets the start type to the Windows default and starts the service. Windows may also start other services that it depends on.
- With `irm`, a temporary copy of the script is needed for the administrator prompt. It deletes itself.
- Running it leaves normal traces of its own (PowerShell, the administrator prompt, 7040 events). The report shows when the tool started, so you can tell them apart.
- The ExecutionPolicy is only set for the tool's own process.

Windows can refuse to change protected services such as Dnscache, even for an administrator. The tool then shows "Access denied".

## Host it on GitHub

1. Create a **public** repository and upload `RBWServiceChecker.ps1` and `README.md` with **Add file > Upload files**. Do not paste the script into the web editor, because that can remove the BOM.
2. Open the script on GitHub, click **Raw** and copy the address.
3. For a copy on another account, change the account and repository name in the command above.

Whoever controls the repository can run code as administrator on every suspect's PC. Turn on two-factor authentication and limit who can push. It is safer to give screensharers a link to one exact version. On GitHub, press `y` while viewing the script and then click **Raw**. The link then contains a commit ID instead of `main` and can never change:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -Command "irm https://raw.githubusercontent.com/J4CK4L32124/RBW-Service-Checker/<COMMIT>/RBWServiceChecker.ps1 | iex"
```

Do not host it as a release download: those are served as a binary file, and `irm` may then not read it as text.

## Editing the script

- The service list and settings are at the top of the file.
- Save it as **UTF-8 with BOM** and keep the **first line empty**. With `irm | iex` the BOM sticks to the first line. The empty line takes the error, so the script still works.
- Run the developer checks after every edit. They do not change any service:

```powershell
powershell -NoProfile -STA -ExecutionPolicy Bypass -File .\tests\Test-RBWServiceChecker.ps1
```
