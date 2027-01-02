# SSTool
Tools for Minecraft screenshares, in one window. Windows 10 and 11.

## Download
Get `SSTool.exe` from the releases page and start it. It asks for administrator, because Windows hides most of what it looks at from normal programs.

## Single scripts
Paste one into PowerShell:

Mod analyzer
```powershell
irm https://raw.githubusercontent.com/granndpa/SSTool/main/ModAnalyzer.ps1 | iex
```
Service check
```powershell
irm https://raw.githubusercontent.com/granndpa/SSTool/main/ServiceCheck.ps1 | iex
```

## What is in it
- Mod analyzer: checks a mods folder
- Cheat scanner: checks the running game and this PC session
- Jar parser: jars that were started, renamed or deleted
- Class dump: classes of the running game and where they are from
- Fileless: code that runs without a file
- Service check: services, settings and logs
- Tools tab: downloads tools of other creators from their own GitHub

It only reads. The service check can turn disabled services back on, and it asks first.

## What leaves the PC
- Hashes, names and versions of mods go to Modrinth.
- The Mod analyzer and the Jar parser load their list from our server and send nothing about the PC to it. They need internet for that.
- When the Cheat scanner asks staff to accept the scan, it sends the name of the PC and the Minecraft names of the running games to the staff channel.
- After the scan, staff gets the Minecraft name and UUID, the result and the full report: everything the result screen shows. That includes file names and paths, started programs, other Minecraft and Discord accounts and visits to cheat websites. The files themselves, login tokens and the Windows user name in paths are never sent. Staff can look it up later, also which Minecraft and Discord accounts were used on the same PC. It is deleted after 90 days. Ask staff if you want yours deleted sooner.

Yellow means look at it by hand. Never ban on this tool alone.

## Credits
- praiselilly, creator of the service check script ours looks like
- NiccBlahh, creator of MacroDetector, for where mouse software keeps its macros
- Everyone in the Tools tab. Their files always come from them, nothing is uploaded again
- Icons: Phosphor Icons, MIT, see LICENSES.md
