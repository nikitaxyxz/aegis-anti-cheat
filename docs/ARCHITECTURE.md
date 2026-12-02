# Architecture

## Trust model

There are three boundaries.

**Ring 0 to the service.** The driver creates one device, `\Device\Aegis`, with a
DOS link at `\\.\Aegis`. The first `AE_IOCTL_HELLO` to arrive from a caller that
is both elevated and resolvable to an Aegis image mints a session number. Every
subsequent request must carry it. There is exactly one session: a second hello
replaces the first, so a stale service cannot keep acting.

The driver never maps a user buffer. `DO_BUFFERED_IO` means the I/O manager
copies in and out, and every handler checks `InputBufferLength` before reading a
field. A request that fails its length check produces `STATUS_BUFFER_TOO_SMALL`
and no state change.

**Service to the game client.** A named pipe, `\\.\pipe\aegis-client`, message
mode, one instance at a time. The client sends a fixed record; the service
replies with a verdict. Nothing the client sends is trusted for enforcement — a
compromised client can only lie about itself, and the driver's own view of the
process is what backs the integrity and thread events.

**Driver to the protected process.** No handle. The driver reaches memory with
`MmCopyVirtualMemory` against an explicit `PEPROCESS`, and it resolves modules by
walking the target PEB under `Ldr->LoaderLock`. Both are documented paths that do
not require a user-mode handle, which is the whole reason the handle guard can be
strict without breaking the scanner.

## Components

### driver.c

Load, unload, dispatch, watchdog. Owns the session number, the boot nonce, and
the heartbeat clock. The watchdog thread invalidates the session when the
heartbeat stops and, when the policy action is `terminate`, kicks every watched
client — the "service is gone, so the client is no longer supervised" rule.

### event.c

One ring of `AEGIS_EVENT_QUEUE` (512) records behind a `KSPIN_LOCK`. Producers
run at arbitrary IRQL. `AeEventPushEx` is the only entry point that matters; the `AeEventPush` wrapper
fills in the current process and thread for records raised without a target.

Producers never kill. An image notification runs under the loader lock, a
handle callback runs inside the object manager, and a thread notification runs
on the thread that is being judged — terminating from any of those can deadlock.
Severity is recorded here; enforcement happens on the service pump, which calls
`AE_IOCTL_TERMINATE`, and on the watchdog, which owns no callback.

### protect.c

The watched set: 32 entries, one spinlock, initialised on first use. Linear
scan. Lookups happen from a handle callback, so they must not block or allocate.

### handle_guard.c

`ObRegisterCallbacks` at altitude `321000` for `PsProcessType` and
`PsThreadType`, with `OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE`.

For a watched target and a caller that is neither the target, the system, a
watched process, nor a short list of diagnostics images, the requested access is
reduced:

```
PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION |
PROCESS_SUSPEND_RESUME | PROCESS_SET_INFORMATION | PROCESS_CREATE_THREAD

THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT |
THREAD_SET_INFORMATION | THREAD_SET_LIMITED_INFORMATION
```

Downgrade, not denial. A cheat that treats a failed `OpenProcess` as "try again"
and a cheat that treats a handle without `VM_READ` as "keep going" behave very
differently under load, and only one of them is quiet.

### image_guard.c

`PsSetLoadImageNotifyRoutine`. Runs under the loader lock, so it touches only the
mapped headers and never performs I/O.

1. Base name against the blocklist (mapper and memory-driver images).
2. Base name against loader artefact names (`.asi`, `dinput8.dll`, …) for watched
   processes.
3. Certificate table entry present in the optional header — the in-memory
   definition of "signed" at this stage.

### process_guard.c

`PsSetCreateProcessNotifyRoutineEx`, so a refusal actually cancels creation. Used
to block known mapper executables and to clear a watch when its process exits, so
a recycled PID is never silently inherited.

### thread_guard.c

`PsSetCreateThreadNotifyRoutine`. For a watched process, a thread whose creator is
a different, non-system process is remote thread creation — the mechanism behind
`CreateRemoteThread`, `NtCreateThreadEx` and `SetThreadContext` queues. This is
a stronger signal than any post-hoc stack walk and costs one PID comparison.

### memory.c

`AeReadProcessMemory` / `AeWriteProcessMemory` via `MmCopyVirtualMemory`, capped
at 16 MB per call. `AeFindModule` walks the PEB loader list under the shared push
lock and copies the base name of each entry into a fixed buffer; it never
allocates and never touches the file system.

### scan.c

Two passes, both bounded.

**Integrity.** Read the target's PE headers, locate `.text`, hash the mapped
range, compare with the baseline recorded on the first pass. The baseline comes
from the same range in the file on disk, read with a kernel handle at
`PASSIVE_LEVEL` on the first scan only.

**Patterns and mapped images.** Walk the target's VA space one region at a time
with `ZwQueryVirtualMemory` from an attached context. Committed, non-image,
non-mapped pages are read in 64 KB chunks with a 32-byte overlap and matched
against `pattern.c`. The first chunk of every region is also checked
structurally: `MZ` at the start plus `PE\0\0` at `e_lfanew` means a PE image is
sitting in private memory, which no loader put there. A page budget per process
per pass stops a fragmented heap from holding the thread.

Both passes read PE headers by `SizeOfOptionalHeader` rather than by a struct
size, so a 32-bit client is parsed correctly by the 64-bit driver.

### service

`main.c` is the SCM entry point. `driver_link.c` wraps every IOCTL. `policy.c`
owns the ini, the rolling threshold and the ledger. `pipe.c` serves the SDK.

The pump thread is the only place that talks to the driver, which means the
heartbeat, the event drain and the target attachment all share one clock and one
connection — no lock, no second session.

## Failure behaviour

| Failure | Result |
|---|---|
| Driver not loaded | Service retries every second, client SDK keeps running, `aegisctl` reports the missing device |
| Guard registration fails | Policy bit cleared, event raised, remaining guards continue |
| Scan read fails | Region skipped; a short read is never treated as a match |
| Event ring full | Oldest event dropped, `dropped` counter incremented |
| Heartbeat lost | Session invalidated; with `action=terminate`, watched clients are kicked |
| Client pipe broken | Client reconnects on the next tick; no state is lost |
| Protocol mismatch | Handshake refused with `AE_STATUS_BAD_PROTOCOL`; nothing else is attempted |

## Threads

| Thread | Owner | Interval | Work |
|---|---|---|---|
| Service pump | `main.c` | 100 ms tick | heartbeat, event drain, target attach |
| Service pipe | `pipe.c` | blocking accept | SDK reports and verdicts |
| Scan | `scan.c` | `scan_interval_ms` | integrity + pattern pass per watched process |
| Watchdog | `driver.c` | `heartbeat_ms` | session expiry, optional kick |

No DPC, no timer object, no work items: three system threads and one spinlock.
