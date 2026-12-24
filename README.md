# RBW Service Checker

Made by Joel, for Ranked Bedwars players.

**Not sure if your Windows services are on? Run this before you play Ranked Bedwars.**

Ranked Bedwars can ban you for "Disabled Services" (Article 8 of the SS Charter), even if an optimizer turned them off without you knowing. This tool shows which services are on or off, and opens a small window where you can turn them on with one click.

> **Do not run this tool when you are frozen or a screenshare has been requested.** Starting services at that moment can look like a bypass attempt. Leave everything as it is and tell the screensharer.

## How to use it

1. Open PowerShell or Command Prompt and paste this:

   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -Command "irm https://raw.githubusercontent.com/J4CK4L32124/RBW-Service-Checker/main/RBWServiceChecker.ps1 | iex"
   ```

2. Click **Yes** when Windows asks for administrator rights. They are needed to turn services on.
3. The terminal shows a list of your services. Then a window opens with the same list.
4. Click **Enable** next to a service that is off, or **Enable all** to turn on everything at once.
5. Click **OK** to confirm.
6. Restart your PC and run the tool once more, to make sure the services stay on.

If a service turns itself off again, an optimizer or a modified Windows is probably doing that. If you can't fix it, open a ticket before you play.

## What the colors mean

| Color | Meaning |
|---|---|
| Green | On |
| Red | Off or missing. Turn it on before you play |
| Orange (yellow in the terminal) | On, but it was started later than normal or its settings were changed. This is normal right after you enable a service |
| Blue | Extra service that Article 8 does not name |

## Which services it checks

| Service | What it is |
|---|---|
| SysMain | Program launch history |
| PcaSvc | Program compatibility records |
| DPS | Windows diagnostics |
| EventLog | Windows event log |
| Appinfo | Admin permission prompts |
| bam | Background app activity |
| DusmSvc | Network data usage |
| WSearch | Windows search index |
| Schedule | Scheduled tasks |
| DiagTrack (extra) | Windows usage data |
| CDPSvc (extra) | Connected devices |
| Dnscache (extra) | Website address cache |

**Not checked:** `CDPUserSvc` and `DAM`. Article 8 names these too, but this tool does not check them yet.

All green means these services are running normally. It does not guarantee that you pass a screenshare.

## Is it safe?

- It only looks at your services until you click an enable button and confirm.
- It never turns a service off, clears a log or uploads anything.
- Before it changes something, it saves a report of the old state in a folder on your Desktop. The report contains your PC name and Windows account name, so don't post it in public.
- The code is public, so you can read it before you run it.

## Problems

- **`'irm' is not recognized`**: you pasted only a part of the command into Command Prompt. Copy the whole line above.
- **A red line flashes by at the start**: this is harmless.
- **"Access denied" on a service**: Windows protects some services, even from administrators.
- **"Missing"**: the service was removed, or your Windows version does not have it.

## For developers

The service list and settings are at the top of `RBWServiceChecker.ps1`. Save the file as UTF-8 with BOM and keep its first line empty, or `irm | iex` breaks. Run the checks after every edit. They do not change any service:

```powershell
powershell -NoProfile -STA -ExecutionPolicy Bypass -File .\tests\Test-RBWServiceChecker.ps1
```
