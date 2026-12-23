# The Case of the Unexplained — Windows Investigative Field Guide

> A reference to Mark Russinovich’s Windows troubleshooting methodology, Sysinternals workflows, and real-world case studies.

[Official Sysinternals tools](https://learn.microsoft.com/en-us/sysinternals/downloads) · [Mark’s webcasts](https://learn.microsoft.com/en-gb/sysinternals/resources/webcasts) · [Official reference book](https://learn.microsoft.com/en-us/sysinternals/resources/troubleshooting-book)

| Investigative philosophy | Technical workflows | Case catalogue |
|---|---|---|
| 5 principles | 59 techniques | 45+ referenced cases |

Mark Russinovich’s **[“Case of the Unexplained” conference sessions](https://learn.microsoft.com/en-gb/sysinternals/resources/webcasts)** (TechEd and Microsoft Ignite, covering the 2007–2017 era), his **[“Malware Hunting with the Sysinternals Tools”](https://learn.microsoft.com/en-us/shows/teched-2012/sia302)** and **[“Windows Hang and Crash Dump Analysis”](https://www.youtube.com/watch?v=JSeNWvjhBfg)** talks, his **“The Case of the…” blog series** ([Sysinternals resource hub](https://learn.microsoft.com/en-ca/sysinternals/)), and his reference books ([*Windows Sysinternals Administrator’s Reference*](https://techcommunity.microsoft.com/blog/sysinternals-blog/updates-release-of-the-windows-sysinternals-administrators-reference-process-exp/725962) and [*Troubleshooting with the Windows Sysinternals Tools*, 2nd Ed.](https://www.microsoftpressstore.com/store/troubleshooting-with-the-windows-sysinternals-tools-9780133986518), co-authored with Aaron Margosis) form the foundation of his Windows investigative methodology.

> [!NOTE]
> **Scope and provenance:** This field guide preserves the supplied synthesis of investigative techniques and discovery walkthroughs from recorded sessions, slide decks, blog posts, and book case studies. Several recordings from the 2007–2017 era lack indexed public transcripts. Microsoft’s official book page confirms 45 case examples; the links below provide primary reference material, not proof that every individual walkthrough or historical detail has been independently verified. The catalogue is not guaranteed exhaustive.

> [!IMPORTANT]
> Treat historical commands, UI names, and thresholds as starting points; check the current utility documentation and your organization’s change-control requirements. Use read-only collection first, preserve evidence, and test destructive actions, forced handle closures, and deliberate crashes only in authorized environments.

## Contents

- [1. Core investigative philosophy](#1-core-investigative-philosophy)
- [2. Master list of investigative techniques](#2-master-list-of-investigative-techniques)
  - [I. Process Monitor](#i-process-monitor-procmon)
  - [II. Process Explorer](#ii-process-explorer-procexp)
  - [III. Autoruns](#iii-autoruns)
  - [IV. Crash, hang and kernel dumps](#iv-crash-hang-and-kernel-dumps)
  - [V. Memory, handle and disk forensics](#v-memory-handle-and-disk-forensics)
  - [VI. Security, permissions and Active Directory](#vi-security-permissions-and-active-directory)
  - [VII. Network, binary and kernel namespace](#vii-network-binary-kernel-namespace-and-escalation)
- [3. Master case catalogue](#3-master-case-catalogue)
  - [A. Error messages and configuration failures](#a-error-messages-and-configuration-failures)
  - [B. Crashes](#b-crashes-user-mode-and-kernel-blue-screens)
  - [C. Hangs and sluggish performance](#c-hangs-and-sluggish-performance)
  - [D. Malware hunting and persistence](#d-malware-hunting-and-persistence)
  - [E. System behavior and developer troubleshooting](#e-system-behavior-and-developer-troubleshooting)
- [4. Source library](#4-source-library)

---

## 1. Core investigative philosophy

Mark approaches every mystery through a consistent mental model:

1. **The “Violated Assumptions” Principle:** Most applications do a poor job of reporting unexpected errors because developers make hidden assumptions (that a file exists, permissions allow access, or a registry key isn't corrupt). When those assumptions are violated, code follows untested error-handling paths—producing **misleading error messages, silent crashes, or hangs**.
2. **“When in doubt, run Process Monitor”** (attributed to Mark and David Solomon): Even when a problem looks impossible for file/registry tracing to solve, capture a trace first.
3. **Never Trust Surface Symptoms:** Task Manager CPU percentages, Event Viewer summaries, and error dialogs can obscure the real culprit (e.g., the `System` process hosting third-party drivers, `svchost.exe` hosting multiple services, or UI apps stalling on background network timeouts).
4. **Always Follow Call Stacks and Symbols:** Raw addresses don’t explain *why* something happened; configuring `dbghelp.dll` and a symbol server transforms opaque crashes, high-CPU threads, and Procmon events into readable module and function names.
5. **Differential Diagnosis (Working vs. Failing):** When an isolated trace shows no obvious error, compare a failing trace or autostart snapshot directly against a working one to locate the exact point of divergence.

---

## 2. Master list of investigative techniques

### I. Process Monitor (Procmon)

*Real-time file system, registry, process/thread, network, and profiling event tracer.*

**Reference:** [Official Process Monitor documentation](https://learn.microsoft.com/en-us/sysinternals/downloads/procmon)

1. **Failure Result Filtering (`ACCESS DENIED`, `SHARING VIOLATION`, `NAME NOT FOUND`, `PATH NOT FOUND`):**
   - Start capture → reproduce the error → stop capture → filter by `Process Name` (or isolate via Process Tree) → scan/filter the `Result` column for permission denials, file-lock sharing violations, or missing keys/DLLs.
2. **Process Tree Forensics (`Tools → Process Tree`) for Short-Lived Processes:**
   - Open the Process Tree after a trace to inspect every captured process—even processes that exited in milliseconds before Process Explorer or Task Manager could see them.
   - Inspect **parent-child hierarchies**, **exact command-line arguments**, **user security contexts**, and **start/exit times**, then right-click to `Include Process` or `Include Subtree`.
3. **Differential Trace Comparison (Working vs. Failing):**
   - Capture one trace on a broken system/run and a second trace on a clean/working system. Compare the sequence of registry/file lookups around the failure point to catch unexpected `SUCCESS` (stale/orphaned keys) or `NAME NOT FOUND` divergences.
4. **Latency & Hang Hunting via the `Duration` Column:**
   - Right-click columns → `Select Columns` → enable **Duration** → filter `Duration is greater than 1` (or `0.5` seconds). This exposes operations stalling threads (e.g., offline UNC shares, DNS/SMB timeouts, CRL revocation checks).
5. **Boot-Time Tracing (`Options → Enable Boot Logging`):**
   - Enable boot logging, reboot, and reopen Procmon to convert the raw kernel boot buffer into a `.pml` trace—capturing early driver loads, Winlogon, and service initialization before a user can log in.
6. **Surviving Logoff / Capturing Logon Delays (`PsExec -sid procmon.exe`):**
   - Standard user-session apps are terminated at logoff. Mark launches Procmon in Session 0 as `NT AUTHORITY\SYSTEM` via `psexec -sid procmon.exe`, enables capture/boot logging, logs off, and logs back in to capture the full logon/logoff sequence.
7. **In-Event Call Stack Inspection (`Stack` Tab + Symbols):**
   - Configure symbols (`Options → Configure Symbols` pointing to `dbghelp.dll` and Microsoft’s public symbol server) → double-click any Procmon event → open the **Stack** tab to see the kernel-mode and user-mode call stack that triggered that I/O or registry call.
8. **Write-Activity Isolation (`Category is Write`):**
   - Filter `Category is Write` to focus on file creations/modifications and registry writes—cutting out read noise when analyzing malware droppers, configuration changes, or application installers.
9. **Statistical Aggregation (`Summary` Tools & `Count Occurrences`):**
   - Use `Tools → Process Activity Summary`, `File Summary`, `Registry Summary`, `Stack Summary`, `Network Summary`, `Cross Reference Summary`, and `Count Occurrences` to detect infinite loops, hot files, or massive registry-key enumerations.
10. **Profiling Events (`Options → Enable Profiling Events`):**
    - Records periodic thread CPU/context-switch/memory profiling samples inside the Procmon timeline alongside file/registry I/O.
11. **Long-Running / Ring-Buffer Tracing (`Drop Filtered Events` & `History Depth` / Backing Files):**
    - For intermittent bugs over hours, enable `Filter → Drop Filtered Events`, cap `History Depth`, or write directly to disk backing files so Procmon doesn't exhaust RAM.
12. **Custom Debug Output Injection (`Exclude Events Before/After`):**
    - Developers emit custom markers into the Procmon event stream on function entry/exit, then right-click the marker and select `Exclude Events Before` / `Exclude Events After` to isolate the execution window.
13. **XML Export & Automated Scripting (`Procmon /SaveAs ...xml`):**
    - Export filtered traces to XML so PowerShell/scripts can parse them (e.g., reconstructing an application installer without needing the original setup binary).
14. **Direct Navigation & Triage (`Jump To` & `Search Online`):**
    - Use `Jump To...` (`Ctrl+J`) to open Regedit or Explorer straight to the offending key/file, or `Search Online` for unknown paths/DLLs.

### II. Process Explorer (Procexp)

*Live process, thread, handle, DLL, memory, GPU, and security-context inspector.*

**Reference:** [Official Process Explorer documentation](https://learn.microsoft.com/sysinternals/downloads/process-explorer)

15. **Always-On Tray Baseline (`/t` and `/e`):**
    - Configure Process Explorer to launch minimized in the system tray (`/t`) with elevation (`/e`) and **Kernel Times** enabled (red = kernel CPU, green = user CPU) to spot CPU/driver spikes immediately when a machine feels sluggish.
16. **Color-Coded Process Tree Anomaly Detection:**
    - Inspect parent-child lineage (e.g., services typically descend from `services.exe`; system processes from `wininit.exe`; user apps often from `explorer.exe`).
    - Spot **Purple** processes (packed/compressed/encrypted binaries like UPX, also used in malware), **Pink** (service hosts), and **Green/Red** flashes (short-lived creation/termination).
17. **Digital Signature & VirusTotal Verification:**
    - Enable `Options → Verify Image Signatures` and `Options → VirusTotal.com → Check VirusTotal.com` (viewing both processes and the lower **DLLs pane** via `Ctrl+D`) to flag unsigned executables, spoofed system filenames, and suspicious hashes. A signature or low detection count does not establish safety.
18. **`System` Process (PID 4), `Interrupts`, and `DPCs` CPU Triage:**
    - Recognize that `System` hosts Windows kernel threads and **device drivers**. When `System` pegs a core, open its Properties → **Threads** tab → sort by CPU → inspect the thread's `Start Address` (often `driver.sys+offset`) and click **Stack** to pinpoint the driver function spinning.
19. **Thread-Level Start Address vs. Live Call Stack (`Threads` Tab + `Stack`):**
    - Open Process Properties → **Threads** tab → sort by `CPU` or `Cycles Delta`. Because Windows threads often display a generic `Start Address` (like `kernel32.dll!BaseThreadInitThunk`), click **Stack** with symbols configured to see the *actual current call stack* and investigate the third-party DLL causing a hang or CPU loop.
20. **Handle & DLL Searching (`Ctrl+F` / `Find Handle or DLL`):**
    - Search across every process’s open handle table and loaded module list to solve "File/Folder in Use" errors or DLL version conflicts (`DLL Hell`).
21. **Window Finder ("Bullseye" Target Icon):**
    - Drag the toolbar crosshair onto any mysterious popup, error dialog, hung window, or scareware screen to immediately jump to the owning process.
22. **Command-Line & Parent Inspection (`Image` Tab):**
    - Inspect the full `Command line`, `Current directory`, `Parent`, and `Autostart Location` of running processes to catch hijacked shortcuts, encoded scripts, or malicious arguments.
23. **Hosting Process Unpacking (`Services`, `.NET`, `WMI`, `TCP/IP` Tabs):**
    - Inspect the **Services** tab inside `svchost.exe` to identify which services are hosted, the **TCP/IP** tab to tie remote sockets to a PID, and `.NET` tabs for managed assemblies/AppDomains.
24. **Disk vs. Memory Strings Comparison (`Strings` Tab):**
    - Toggle between **Image** (on disk) and **Memory** (in RAM). A mismatch can indicate runtime unpacking, encryption, or process hollowing/injection; investigate before concluding.
25. **GPU Utilization Column (`GPU` Tab / Column):**
    - Add the `GPU` / `GPU Dedicated Bytes` columns in Process Explorer to catch silent cryptocurrency miners or runaway hardware-accelerated processes when fans spin up while CPU usage looks low.
26. **Break Watchdog Respawn Loops (`Suspend` before `Kill`):**
    - When two malware processes monitor and restart each other, suspend the identified malicious processes first before terminating them, after evidence collection and approved containment.
27. **Anti-Tamper Executable Renaming:**
    - If malware blocks `procexp.exe` by filename, renaming the binary can bypass malware’s process-name blacklist or IFEO hijack. Do not use this to circumvent legitimate enterprise controls.

### III. Autoruns

*Complete Autostart Extensibility Point (ASEP) auditor.*

**Reference:** [Official Autoruns documentation](https://learn.microsoft.com/en-us/sysinternals/downloads/autoruns)

28. **Full ASEP Enumeration Beyond `MSConfig`:**
    - Check all tabs (`Everything` or targeted tabs: `Logon`, `Explorer`, `Internet Explorer`, `Scheduled Tasks`, `Services`, `Drivers`, `Codecs`, `Boot Execute`, `Image Hijacks`, `AppInit`, `KnownDLLs`, `Winlogon`, `Winsock Providers`, `Print Monitors`, `LSA Providers`, `Network Providers`, `WMI`, `Office`)—catching persistence that `msconfig` hides (such as `RunOnce`, WMI consumers, or shell extensions).
29. **Microsoft/Windows Filtering + Signature & VirusTotal Scanning:**
    - Enable `Hide Microsoft Entries` + `Hide Windows Entries` + `Verify Code Signatures` + `Check VirusTotal.com` to focus attention on third-party/unsigned autostarts.
30. **IFEO / Debugger Hijack Detection (`Image Hijacks` Tab):**
    - Inspect `Image File Execution Options` entries to detect malware (or broken policies) redirecting executables like `procexp.exe` or `taskmgr.exe` to a bogus debugger.
31. **Snapshot Baseline Diffing (`File → Save` `.arn` → `File → Compare`):**
    - Save a known-good `.arn` snapshot and later run `Compare` to highlight newly added or modified ASEPs.
32. **Offline System ASEP Analysis (`File → Analyze Offline System`):**
    - Mount an unbootable or heavily infected OS disk (or run from WinRE) and inspect its offline registry hives and user profiles.
33. **Cross-User Profile Inspection (`User` Menu):**
    - Switch user context inside Autoruns to inspect `HKCU` and Startup entries belonging to *other* user accounts on the machine.

### IV. Crash, hang and kernel dumps

*ProcDump, WinDbg, LiveKd, NotMyFault.*

**References:** [ProcDump](https://learn.microsoft.com/en-us/sysinternals/downloads/procdump) · [WinDbg](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/) · [LiveKd](https://learn.microsoft.com/en-us/sysinternals/downloads/livekd) · [NotMyFault](https://learn.microsoft.com/en-us/sysinternals/downloads/notmyfault)

34. **Trigger-Based Process Dumping (`ProcDump`):**
    - Capture intermittent bugs non-interactively using threshold triggers:
      - `-e` / `-e 1`: Unhandled or first-chance exceptions.
      - `-h`: Hung window (>5s unresponsive).
      - `-c <%> -s <sec>`: CPU spike threshold.
      - `-m <MB>`: Commit memory threshold.
      - `-w <proc>`: Wait for a process that hasn't launched yet.
      - `-mp` (**Minidump Plus**): Omits large data/cache sections while retaining more context than a mini dump, potentially reducing large server dump sizes substantially.
      - `-i`: Register as `AeDebug` postmortem crash dumper.
35. **“ProcDump + Procmon: Better Together”:**
    - Run Procmon and ProcDump concurrently so a captured process-state dump at the moment of an exception, hang, or CPU spike can be correlated with the preceding file/registry I/O and Procmon markers.
36. **Kernel Crash Dump Triage in `WinDbg` (`!analyze -v` + `STACK_TEXT`):**
    - Open `\Windows\MEMORY.DMP` or `\Windows\Minidump\*.dmp` in WinDbg → set symbol path → run `!analyze -v`.
    - Read the Stop Code, `IMAGE_NAME`, and `STACK_TEXT`: examine standard `nt!` kernel frames and look for third-party `.sys` drivers on the stack, verify timestamp/version, and research the Stop Code/driver (avoid SEO scam "driver fixer" sites). Presence on a stack is a lead, not proof of culpability.
37. **Live Kernel Debugging Without Crashing (`LiveKd`):**
    - Run `livekd -w` (or `livekd -o dump.dmp` to snapshot a live kernel memory dump, or `livekd -hv <VMName>` to debug a Hyper-V guest from the host) to inspect kernel threads, IRP/driver deadlocks, and pool allocations on a live machine.
38. **Controlled Crash/Leak Testing (`NotMyFault`):**
    - Deliberately trigger kernel crashes or pool leaks in a disposable lab VM to verify whether Windows crash dump generation (pagefile size, dump type, disk space) is properly configured.
39. **Kernel Rate Profiling (`Kernrate` / WPR/Xperf):**
    - When `System` or `DPCs/Interrupts` spike without an obvious user thread, profile kernel-mode CPU execution by module/function to identify the driver routine burning cycles.

### V. Memory, handle and disk forensics

*RAMMap, VMMap, Handle, PsFile, DU, Contig.*

**References:** [Sysinternals utility index](https://learn.microsoft.com/en-us/sysinternals/downloads) · [RAMMap](https://learn.microsoft.com/en-us/sysinternals/downloads/rammap) · [VMMap](https://learn.microsoft.com/en-us/sysinternals/downloads/vmmap) · [Handle](https://learn.microsoft.com/en-us/sysinternals/downloads/handle)

40. **Physical RAM & Kernel Pool Attribution (`RAMMap`):**
    - When Task Manager shows unexplained physical RAM exhaustion, inspect `Use Counts` (`Nonpaged Pool`, `Paged Pool`, `Driver Locked`, `Metafile`, `Standby`, `Modified`) and `File Summary` to detect driver memory leaks, hypervisor ballooning (`Driver Locked`), or massive file-cache pressure.
41. **Process Virtual Memory & Heap Leak Stack Tracing (`VMMap`):**
    - Inspect private vs. mapped/image/heap/stack allocations; diagnose **Address Space Fragmentation** (32-bit OOM errors despite plenty of total free VA space); launch an instrumented process under VMMap and inspect the **Heap Allocations → Stack** dialog to pinpoint the call stack leaking memory.
42. **Command-Line Handle Leak Counting (`Handle -p <pid> -s`):**
    - Summarize handle counts by object type (`File`, `Event`, `Key`, `ALPC Port`) to confirm and classify handle leaks (e.g., millions of leaked `File` handles in `System`).
43. **Remote SMB File Lock Detection & Closure (`PsFile`):**
    - Run `psfile` against a file server to list files opened remotely over network shares and, when authorized, close stuck remote handles (`psfile <id> -c`).
44. **Disk & Registry Space Profiling (`DU`, `RU`, `Contig`):**
    - Use `du` (Disk Usage) to locate hidden directory bloat, `ru` (Registry Usage) to locate oversized registry keys/hives, and `contig` to analyze/defragment specific file fragmentation.

### VI. Security, permissions and Active Directory

*AccessChk, AccessEnum, ShareEnum, Sigcheck, Sysmon, LogonSessions, ADExplorer.*

**References:** [Sysinternals utility index](https://learn.microsoft.com/en-us/sysinternals/downloads) · [AccessChk](https://learn.microsoft.com/en-us/sysinternals/downloads/accesschk) · [Sigcheck](https://learn.microsoft.com/en-us/sysinternals/downloads/sigcheck) · [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)

45. **Effective Permissions & Raw ACL Inspection (`AccessChk`):**
    - Query effective permissions on files, registry keys, Windows services (`-c`), processes (`-p`), or kernel objects—including dumping raw ACLs and ignoring inherited ACEs to spot overly restrictive permissions or privilege-escalation flaws. Confirm current switch semantics with the utility help.
46. **Tree-Wide Permission Anomaly Scanning (`AccessEnum` / `ShareEnum`):**
    - Scan an entire volume, directory tree, or registry hive with AccessEnum to highlight sub-objects whose ACLs differ from their parent—quickly finding broken permissions or overly permissive folders. Use ShareEnum for network share permissions.
47. **Batch Cryptographic Signature & Manifest Auditing (`Sigcheck`):**
    - Run `sigcheck -e -u -vr` across `System32` or suspect folders to find unsigned binaries/drivers and check VirusTotal scores; use `sigcheck -m` to dump embedded UAC/DPI/compatibility manifests (to check if an app disables file/registry virtualization). Follow your organization’s external hash-query policies.
48. **Persistent Endpoint Event Logging (`Sysmon`):**
    - Deploy Sysmon as a persistent service/driver to log process creation (with parent PID, hashes, command lines), network connections, driver/image loads, and file deletions/ADS streams to the Windows Event Log for retrospective investigation.
49. **Active Logon Session Auditing (`LogonSessions`):**
    - Enumerate active logon sessions (interactive, network, service, batch) and associated authentication packages/logon times.
50. **Active Directory & LDAP Tracing (`ADExplorer`, `Insight for Active Directory`):**
    - Snapshot and diff AD objects/attributes (ADExplorer) and trace LDAP API calls (Insight for AD) to diagnose Kerberos delegation, functional-level upgrades, and AD replication failures.

### VII. Network, binary, kernel namespace and escalation

**References:** [Sysinternals utility index](https://learn.microsoft.com/en-us/sysinternals/downloads) · [PsExec](https://learn.microsoft.com/en-us/sysinternals/downloads/psexec) · [Sysinternals Live](https://live.sysinternals.com/)

51. **Live Socket-to-Process Mapping (`TCPView` & `Whois`):**
    - Monitor real-time TCP/UDP connections (green = opening, red = closing) mapped to owning processes to catch rogue outbound connections or remote registry/SMB sessions locking files, and research remote IPs via Whois.
52. **Latency/Bandwidth & Port Histograms (`PsPing`):**
    - Run TCP pings and latency/bandwidth histograms to isolate network bottlenecks vs. application stalls.
53. **Binary String Forensics (`Strings`):**
    - Extract printable ASCII/Unicode strings from unknown binaries, drivers, or dumps to reveal hardcoded URLs, IPs, registry paths, or error strings.
54. **NTFS Alternate Data Streams & Links (`Streams`, `Junction`, `FindLinks`):**
    - Detect hidden payloads or `Zone.Identifier` tags in NTFS streams (Streams) and trace directory junctions/hardlinks (Junction, FindLinks).
55. **Kernel Object Manager & Symbolic Link Inspection (`WinObj`, `PipeList`, `LoadOrder`, `ClockRes`):**
    - Browse `\Device`, `\Driver`, `\BaseNamedObjects`, and drive-letter symbolic links in WinObj; inspect named pipes (PipeList), boot driver ordering (LoadOrder), and system timer resolution (ClockRes).
56. **Live Debug Output Monitoring (`DebugView`):**
    - Capture `OutputDebugString` (user-mode) and `DbgPrint` (kernel-mode) diagnostic messages emitted by applications and drivers in real time.
57. **Privilege Elevation to `SYSTEM` (`PsExec -s -i`):**
    - With appropriate authorization, spawn `regedit`, `cmd`, or `procmon` interactively as `NT AUTHORITY\SYSTEM` to inspect locked registry hives (`SECURITY`, `SAM`) or troubleshoot SYSTEM-context service failures.
58. **Zero-Install Cloud Execution (`\\live.sysinternals.com\tools\`):**
    - Run a Sysinternals utility directly from the official web UNC path without pre-installing tools on the target machine, subject to network access and organizational policy.
59. **Legacy Rootkit Cross-View Detection (`RootkitRevealer`):**
    - Compare high-level Win32 API directory/registry enumerations against raw NTFS/registry hive parsing on disk to uncover kernel-mode API hooking/cloaking (such as the Sony BMG XCP `$sys$` rootkit). This is a historical technique; the tool is legacy.

---

## 3. Master case catalogue

### A. Error messages and configuration failures

*Reference collection: [Case of the Unexplained webcasts](https://learn.microsoft.com/en-gb/sysinternals/resources/webcasts) and [Troubleshooting with the Windows Sysinternals Tools, Part III, Chapter 17](https://www.microsoftpressstore.com/store/troubleshooting-with-the-windows-sysinternals-tools-9780133986518).*

#### The Case of the ASP.NET State Service Error (`Error 5: Access is denied`)

- **Discovery:** Filtered Procmon to `services.exe` → saw `QueryOpen` on `aspnet_state.exe` succeed, followed immediately by `CreateFile` returning **`ACCESS DENIED`** → pinpointed broken file ACLs on the service binary.

#### The Case of My Mom’s Broken MSE Installation (`0x80070643`)

- **Discovery:** Captured Procmon during setup → checked `Process Tree` (`Msiexec.exe`, `Wermgr.exe`) → no obvious error in one trace → **diffed failing trace against a working trace** → spotted `HKCR\Installer\UpgradeCodes\11BB99F8B7FD53D4398442FBBAEF050F` returning `SUCCESS` on the failing PC vs. `NAME NOT FOUND` on the working PC → deleted the orphaned key and setup succeeded.

#### The Case of the Temporary Registry Profiles

- **Discovery:** User got temporary profiles at logon. Procmon trace revealed **`SHARING VIOLATION`** when Windows tried to open the user's `NTUSER.DAT` hive because another process (or a remotely loaded registry hive via `regedit` from another workstation—spotted via Process Explorer's `TCP/IP` tab / TCPView) still held an exclusive handle.

#### The Case of the Locked Folder

- **Discovery:** Users got "folder in use" errors on a share/folder → ran Process Explorer **`Find → Find Handle or DLL`** (`Ctrl+F`) / Handle / PsFile to locate the exact process holding the open handle.

#### The Case of the Installation Failure (`IniFileMapping` / `Autorun.inf`)

- **Discovery:** Installer mysteriously failed → Procmon trace revealed the installer trying to read `Autorun.inf` but being silently redirected by an **`IniFileMapping`** registry entry created as an old security tweak.

#### The Case of the Missing AutoPlay

- **Discovery:** AutoPlay failed during Mark's own ReadyBoost demo → ran Procmon while inserting media to watch Explorer/Shell Hardware Detection query AutoPlay registry settings and identify the disabled/corrupted handler.

#### The Case of the Phantom Desktop Files

- **Discovery:** Files saved from IE appeared to exist in Explorer/dialog boxes but vanished or lived elsewhere → traced with Procmon and Process Explorer, revealing **UAC File/Registry Virtualization** for Low/Medium integrity processes redirecting writes to `VirtualStore`.

#### The Case of the Installer Service Error

- **Discovery:** "The Windows Installer Service could not be accessed" → administrator ran Procmon during install to uncover the failing registry/file lookup by `msiexec.exe`.

**Additional documented error-message cases ([book Chapter 17](https://www.microsoftpressstore.com/store/troubleshooting-with-the-windows-sysinternals-tools-9780133986518)):**

- *The Case of the File In Use Error*
- *The Case of the Unknown Photo Viewer Error* (Procmon trace explaining an undocumented error)
- *The Case of the Failing ActiveX Registration*
- *The Case of the Failed Play-To*
- *The Case of the Unreadable Text Files*
- *The Case of the Missing Folder Association* (Procmon with `/noconnect` and `ThreadID` column)
- *The Case of the Office RMS Error*
- *The Case of the Failed Lotus Notes Backups*
- *The Case of the Failed Forest Functional Level Raise* (AD/Sysinternals diagnostics)

### B. Crashes (user-mode and kernel blue screens)

*Reference collection: [Case of the Unexplained webcasts](https://learn.microsoft.com/en-gb/sysinternals/resources/webcasts) and [book Chapter 18](https://www.microsoftpressstore.com/store/troubleshooting-with-the-windows-sysinternals-tools-9780133986518).*

#### The Case of the Random IE Crash

- **Discovery:** Inspected Internet Explorer crash dumps and loaded DLLs in Process Explorer/WinDbg → discovered an outdated, 2-year-old **Yahoo Toolbar** DLL injected into the main IE frame process was crashing the entire browser.

#### The Case of the Crashing Hyper-V Systems

- **Discovery:** Random BSODs on a Hyper-V cluster → opened `\Windows\Minidump` in WinDbg → ran **`!analyze -v`** → searched the Stop Code → found the exact Microsoft KB hotfix.

#### The Case of the GFI Backup Crash (`ncfsd.sys`)

- **Discovery:** BSOD 1 minute into network backups after upgrading GFI Backup → analyzed dump in WinDbg (`!analyze -v` + `STACK_TEXT`) → pointed to `ncfsd.sys` → searched online (skipping rogue "driver fixer" scam results) and found the driver crashed under low disk space conditions.

#### The Case of the Crashed Phone Call

- **Discovery:** David Solomon hit BSODs during calls → analyzed kernel dump in WinDbg (`!analyze -v` + `STACK_TEXT`, examining third-party frames) → identified an outdated third-party driver.

#### The Case of the Failed AV Update

- **Discovery:** Startup crash during/after AV update → resolved using **Autoruns' `Analyze Offline System`** feature to inspect and disable the broken startup component.

#### The Case of the Printing Failure

- **Discovery:** Network printing failed → combined **ProcDump** and **Process Monitor** to capture the process state dump alongside the failing file/registry operations.

**Additional documented crash cases ([book Chapter 18](https://www.microsoftpressstore.com/store/troubleshooting-with-the-windows-sysinternals-tools-9780133986518)):**

- *The Case of the Crashing Proksi Utility*
- *The Case of the Failed Network Location Awareness Service*
- *The Case of the Failed EMET Upgrade*
- *The Case of the Missing Crash Dump* (dump/pagefile configuration analysis)
- *The Case of the Random Sluggishness*

### C. Hangs and sluggish performance

*Reference collection: [Case of the Unexplained webcasts](https://learn.microsoft.com/en-gb/sysinternals/resources/webcasts) and [book Chapter 19](https://www.microsoftpressstore.com/store/troubleshooting-with-the-windows-sysinternals-tools-9780133986518).*

#### The Case of the System Process CPU Spikes

- **Discovery:** Dual-core laptop felt sluggish; Process Explorer tray icon showed **50% CPU (100% of one core) in red (kernel mode)** inside the **`System` process** → opened System Properties → **Threads** tab (with symbols) and ran Kernrate → traced the spinning kernel thread to a faulty third-party device driver.

#### The Case of the Runaway Website (`Jrun.exe` / ColdFusion)

- **Discovery:** `Jrun.exe` sporadically pegged a CPU core → Process Explorer `Threads` tab `Start Address` wasn’t enough, so Mark clicked **Stack** → saw ColdFusion `Cfxneo.dll` → ran **Procmon** and saw massive registry key enumeration → opening that key in Regedit hung for 10 minutes because it held tens of thousands of browser client-state subkeys → switched ColdFusion to cookies.

#### The Case of the Hanging PayPal Emails

- **Discovery:** Outlook hung for ~1 minute on PayPal emails even with images blocked → captured Procmon trace → added **Duration** column → spotted a **3-second** stall querying a file share by raw IP (`\\<IP>\...`) → web search tied the IP to Omniture tracking embedded in the HTML triggering SMB timeouts.

#### The Case of the Slow Keynote Demo

- **Discovery:** Mark's `.NET` `Stockviewer.exe` demo app stalled on startup → Procmon/network inspection showed .NET seeing the assembly was Authenticode-signed and hanging while attempting an **online Certificate Revocation List (CRL) check** on an offline keynote machine.

#### The Case of the Veeerrry Slow Logons / Company 15-Minute Logons

- **Discovery:** Multi-minute logon hangs → used Procmon (with boot logging / `psexec -sid procmon.exe` to survive logoff) → filtered for **`Duration > 1 second`** → uncovered timeouts trying to reconnect unavailable mapped network shares or unreachable GPO/printer servers.

#### The Case of the Slow Project File Opens

- **Discovery:** Captured Procmon trace during slow file opens and inspected **Procmon thread call stacks** (`Stack` tab) on the slow/repeated I/O events to identify the exact internal component causing the delay.

#### The Case of the Stuttering Laptop Blu-ray Player

- **Discovery:** Blu-ray playback stuttered → Process Explorer revealed `wmiprvse.exe` CPU spikes alongside Procmon optical drive I/O & Windows Event Log correlation (supplied page reference: 518–521).

#### The Case of the Excessive ReadyBoost

- **Discovery:** Sluggish disk/system → Procmon filtered on **`System` process activity** showed ReadyBoost aggressively caching/thrashing I/O (supplied page reference: 517–518).

#### The Case of the Hung Game Launcher (`Portal 2` / `Steam.exe`)

- **Discovery:** Inspected `Steam.exe` thread call stacks in Process Explorer and captured Procmon traces when the game launcher hung.

#### The Case of the Hanging Accounting Software

- **Discovery:** Traced with Procmon using `Category is Write` to uncover a `RunOnce` / registry-write bug stalling the app (supplied page reference: 526–528, especially 527).

**Additional documented hang/performance cases:**

- *The Case of the IExplore-Pegged CPU*
- *The Compound Case of the Outlook Hangs*
- *The Case of the Slooooow System* (identifying faulty DLLs with Autoruns/Procmon)
- *The Case of the Frozen Clock Gadget*

### D. Malware hunting and persistence

*Reference collection: [Malware Hunting with the Sysinternals Tools (TechEd Europe 2012)](https://learn.microsoft.com/en-us/shows/teched-2012/sia302), [Malware Hunting (Ignite 2015)](https://learn.microsoft.com/en-us/shows/ignite-2015/brk3319), and [book Chapter 20](https://www.microsoftpressstore.com/store/troubleshooting-with-the-windows-sysinternals-tools-9780133986518). Historical forensic examples for authorized analysis.*

#### The Sony BMG XCP Rootkit Incident

- **Discovery:** Used **RootkitRevealer** to compare Win32 API directory/registry views against raw on-disk NTFS/hive parsing → exposed files and registry keys prefixed with `$sys$` being cloaked by Sony BMG’s kernel driver.

#### Stuxnet Live System Analysis

- **Discovery:** Used Process Monitor (filtered with `Category is Write`), Process Explorer (`<unknown>` module markers, signature checks), and Autoruns to expose .PNF file drops, USB .LNK infection vectors, Windows 7 privilege escalation, and driver modifications.
- **Recording:** [TechEd Europe 2012 – Malware Hunting with the Sysinternals Tools](https://learn.microsoft.com/en-us/shows/teched-2012/sia302) (the session description explicitly identifies the Stuxnet demonstration).

#### The Case of the Runaway GPU (`Vicenor` / `Bitcount` Miner)

- **Discovery:** Loud GPU fan noise with low CPU → ATI Catalyst showed 95–99% GPU → opened Process Explorer and added the **GPU column** → spotted the hidden miner → Defender missed it, so Mark checked **VirusTotal** inside Process Explorer (`Bitcount miner`) → malware blocked Autoruns, so Mark tracked its Run key persistence manually and deleted it.

#### The Case of the Fake Antivirus (`Winwebsec` Scareware)

- **Discovery:** Malware blocked Process Explorer, Process Monitor, and sysinternals.com → booted to **Safe Mode** → `msconfig` showed nothing unusual → ran **Autoruns**, which revealed the malware hiding in a **`RunOnce`** key → disabled and rebooted.

#### The Case of the Unexplained FTP Connections

- **Discovery:** Outbound FTP traffic persisted after AV claimed cleanup → captured Procmon trace → opened **Process Tree** → saw short-lived `ftp.exe` processes and one active one → inspected `ftp.exe` command line showing an FTP script file (`-s:...`) → filtered for the process and saw the script had already been deleted → inspected the **parent process's command line** in Process Tree, revealing the command that exported the script → pasted into Notepad to recover the attacker's FTP hostname.

#### The Case of the Unwanted Software (Browser Hijack)

- **Discovery:** Inspected `iexplore.exe` **Command line** in Process Explorer → saw an injected startup URL parameter → opened the IE desktop/start-menu shortcut and removed the hijacked command-line argument.

#### The Case of the Sysinternals-Blocking Malware & Process-Killing Malware

- **Discovery:** Malware was blocking analysis tools by executable name; Mark bypassed the malware’s blocking by renaming Process Explorer (or checking **Image Hijacks** in Autoruns). For dual-process watchdog malware, he suspended both identified malicious processes before killing them and cleaning their ASEPs.

**Additional documented malware cases (book Chapter 20 & blog):**

- *The Case of the Strange Reboots* / *Mysterious Reboots*
- *The Case of the Fake Java Updater*
- *The Case of the Misconfigured Service*
- *The Case of the Fake System Component* (spoofed system process names caught via parent tree + signature check)
- *The Case of the Mysterious ASEP*
- *The Case of the Malicious Autostart*
- *The Case of the Unusable System*

### E. System behavior and developer troubleshooting

*Reference collection: [book Chapters 21–22](https://www.microsoftpressstore.com/store/troubleshooting-with-the-windows-sysinternals-tools-9780133986518).*

#### The Case of the App Install Recorder

- **Discovery:** Needed to install a legacy app without running its incompatible (e.g., 16-bit) setup binary → captured a full Procmon trace of the installer on a compatible machine, exported to **XML**, and used scripts to parse every file/registry write (`Category is Write`) so the installation could be replayed cleanly.

**Additional documented system & developer cases:**

- *The Case of the Q: Drive* (inspecting symbolic links/virtual drives)
- *The Case of the Unexplained Network Connections*
- *The Case of the Short-Lived Processes* (Procmon `Process Tree` + `Process Exit`/`Profiling` events + XML export)
- *The Case of the Unknown NTLM Communications* (Procmon network/NTLM auditing)
- *The Case of the Broken Kerberos Delegation* (comparing program/library versions)
- *The Case of the ProcDump Memory Leak*

---

## 4. Source library

### Conference recordings

| Source | Link |
|---|---|
| Mark’s Webcasts — Case of the Unexplained series and other sessions | [Microsoft Learn](https://learn.microsoft.com/en-gb/sysinternals/resources/webcasts) |
| Case of the Unexplained, Ignite 2016 | [Recording](https://learn.microsoft.com/en-us/shows/ignite-2016/brk4028) |
| Case of the Unexplained, Ignite 2015 | [Recording](https://learn.microsoft.com/en-us/shows/ignite-2015/brk3316) |
| Malware Hunting with the Sysinternals Tools, TechEd Europe 2012 | [Recording](https://learn.microsoft.com/en-us/shows/teched-2012/sia302) |
| Malware Hunting, Ignite 2015 | [Recording](https://learn.microsoft.com/en-us/shows/ignite-2015/brk3319) |
| Windows Hang and Crash Dump Analysis | [Recording, part 1 of 9 (archived YouTube upload)](https://www.youtube.com/watch?v=JSeNWvjhBfg) |

### Books and articles

- [*Windows Sysinternals Administrator’s Reference* — Microsoft announcement](https://techcommunity.microsoft.com/blog/sysinternals-blog/updates-release-of-the-windows-sysinternals-administrators-reference-process-exp/725962), Mark Russinovich and Aaron Margosis.
- [*Troubleshooting with the Windows Sysinternals Tools*, Second Edition — Microsoft Press](https://www.microsoftpressstore.com/store/troubleshooting-with-the-windows-sysinternals-tools-9780133986518), Mark Russinovich and Aaron Margosis (2016).
- [Official book overview and 45-case count](https://learn.microsoft.com/en-us/sysinternals/resources/troubleshooting-book).
- [Microsoft announcement of the updated book](https://techcommunity.microsoft.com/blog/sysinternals-blog/announcing-a-new-book-troubleshooting-with-the-windows-sysinternals-tools/726066).
- [Sysinternals resources and Mark's blog](https://learn.microsoft.com/en-ca/sysinternals/).

### Tools and documentation

- [All Sysinternals utilities — official download and documentation index](https://learn.microsoft.com/en-us/sysinternals/downloads)
- [Process utilities](https://learn.microsoft.com/en-us/sysinternals/downloads/process-utilities)
- [System information utilities](https://learn.microsoft.com/en-us/sysinternals/downloads/system-information)
- [Windows debugging documentation](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/)
- [Sysinternals Live](https://live.sysinternals.com/)

---

*Independent study/reference project. The underlying case studies, tools, and original books and talks are credited to Mark Russinovich, Aaron Margosis, and their respective authors. Not an official Microsoft publication.*
