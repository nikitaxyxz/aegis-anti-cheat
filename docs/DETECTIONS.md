# Detections

Each entry states what is observed, why it is a signal, what produces a false
positive, and what the recommended response is. Severities here are the ones the
driver emits before the service applies its rolling threshold.

## Remote thread creation — `AeEventThreadAnomaly`, kick

**Observed.** A thread is created inside a watched process and
`PsGetCurrentProcessId()` at creation time is a different, non-system process.

**Why.** Threads are normally created by their own process. Creation from outside
is what every injector does, regardless of API: `CreateRemoteThread`,
`NtCreateThreadEx`, a hijacked `SetThreadContext`, or an APC queued by a third
party. The notification gives the pair (target pid, creator pid) directly.

**False positives.** Debuggers (already covered by the debugger signal), the WER
fault handler, and some anti-malware callouts. The trusted-image list suppresses
those.

**Response.** Kick, no threshold.

## `.text` integrity failure — `AeEventIntegrityFail`, kick

**Observed.** SHA-256 of the protected module's `.text` in memory differs from
the baseline taken from the same range in the file on disk.

**Why.** A hook placed by patching instructions changes memory and leaves the file
alone. Hooking by overwriting the first five bytes of a function is still the
most common in-process technique.

**False positives.** Any legitimate self-modifying code, a packer that decrypts
`.text` at startup before the first scan, or a loader relocating sections. Record
the baseline after the image is fully initialised, not before.

**Response.** Kick, no threshold. This event cannot be produced by accident in a
normal build.

## Unsigned image in a watched process — `AeEventUnsignedImage`, warn

**Observed.** `PsSetLoadImageNotifyRoutine` reports an image mapped into the
watched process whose optional header has no certificate table entry.

**Why.** A cheat DLL loaded from disk is usually unsigned; retail game modules
are not.

**False positives.** JIT output, generated shaders, and any module the platform
maps without a signature. The check is on the image's own certificate entry, so it
reflects the file as shipped.

**Response.** Warn, and let the rolling threshold escalate.

## Blocked image name — `AeEventBlockedDriver`, kick

**Observed.** An image whose base name matches the blocklist (`kd2.sys`,
`iqvw64e.sys`, `winio64.sys`, `dbk64.sys`, and so on) is loaded, or a process
whose image matches the mapper executable list is created.

**Why.** Manual mapping of a driver requires a vulnerable signed driver to carry
the payload. Those carriers are a short, well-known list. A process-level mapping
tool on the same machine as a protected client is worth refusing outright.

**False positives.** A developer with a legitimate diagnostic tool installed. The
blocklist is compiled in; remove entries you actually need.

**Response.** Process creation is cancelled; module load raises a kick event.

## Handle downgrade — `AeEventHandleStripped`, warn

**Observed.** A foreign process requests `PROCESS_VM_READ` (or write, inject,
suspend, or thread context) against a watched process and receives a handle
without those rights.

**Why.** An external ESP, a memory editor, or a manual mapper needs exactly those
rights. The request itself is the signal; the handle is the mitigation.

**False positives.** `taskmgr.exe` reading a process for the details pane, crash
handlers, and backup agents. All are on the trusted list.

**Response.** Warn once per caller per process, and log the caller's image name.

The callback runs inside the object manager. Work is a PID comparison, a
32-entry linear scan, and one image-name lookup; nothing blocks, allocates, or
touches a user buffer.

## Pattern hit — `AeEventPatternHit`, warn

**Observed.** A signature from `pattern.c` matched in a committed, non-image,
private page of the watched process.

**Why.** Overlay and injected-code artefacts leave strings and instruction
sequences in private memory. The table is short and specific: a 4-byte hit is
noise, a 16-byte hit spanning a call target is not.

**False positives.** Any of these strings appearing in ordinary game data. Keep
signatures long enough that a coincidence is implausible, and prefer ones that
span an immediate value.

**Response.** Warn; escalate to kick at `kick_threshold` inside
`window_seconds`.

## PE image in private memory — `AeEventPatternHit`, kick

**Observed.** A committed, private page whose first bytes are `MZ` and which
carries a valid `PE\0\0` header at `e_lfanew`.

**Why.** A manually mapped module has no entry in the loader list, so the image
guard never sees it and no file ever appears on disk. The header is the one thing
a mapper cannot avoid writing, and a normal heap page does not accidentally
contain a well-formed PE header.

**False positives.** Rare but real: a game that stores its own executable as a
blob, or a self-extracting updater holding a payload in memory. Allow-list the
image if the title does that.

**Response.** Kick, no threshold.

## Debugger and hardware breakpoints — `AeEventDebugAttach`, warn

**Observed.** Either the SDK reports `IsDebuggerPresent` /
`CheckRemoteDebuggerPresent`, or a `Dr0..Dr3` register is non-zero on any thread
of the protected process.

**Why.** Hardware breakpoints read a value without modifying a single byte of
code. It is the quietest way to watch a variable, and no integrity check will
ever see it.

**False positives.** Anyone running the title under a debugger. That is the point
— production builds should not be.

**Response.** Warn by default; kick when the policy action is `terminate`.

## Service heartbeat expiry — `AeEventServiceLost`, flag

**Observed.** No heartbeat for three times `heartbeat_ms`.

**Why.** Killing the service is the first step in disabling an anti-cheat. The
guard has to fail toward enforcement, not toward silence.

**False positives.** A service that is being stopped legitimately during an
upgrade. Bump `heartbeat_ms` around maintenance windows.

**Response.** Session invalidated. With `action=terminate`, every watched client
is kicked.

## Tuning

Two numbers do most of the work.

`kick_threshold` is how many warn-severity events inside `window_seconds` are
tolerated before the client is kicked. Three in sixty seconds is a reasonable
start for a title with no legitimate overlay; raise it to five for a title with
an in-game browser, which mints unsigned JIT pages continuously.

`max_scan_bytes` bounds the memory pass. 8 MB per process per pass keeps the scan
under a few milliseconds on a normal client. Raising it costs frame time on the
scan thread's process, not on the game.
