# aegis-anti-cheat
## Kernel Assisted Anti-Cheat for Windows made by @scourge006 on discord

How it works
Aegis is three programs.

Aegis.sys is a kernel driver. It registers callbacks for process creation, image loads, thread creation and handle opens, and it can edit a handle request before Windows grants it. That is the whole trick: a cheat asks for read access to the game, and gets a handle that can't read.

aegis-service.exe runs as SYSTEM. It hands the driver one session number at startup and keeps proving it's alive. It reads the driver's event queue, applies the policy from aegis.ini, writes the log, and tells the driver to terminate when needed. The driver never kills from inside a callback; those run under the loader lock and the object manager, where killing can deadlock a machine.

aegis_client is a small SDK you link into the game. It checks its own code against disk, looks for debuggers and hardware breakpoints, and reports over a local pipe. It also exits the game when told to.

You register one process with aegisctl protect <pid> <name>. Only that process is guarded; the rest of the machine is ignored.

The driver refuses a caller unless it's privileged, resolves to an Aegis binary, sits in an install path or registry-registered path, and carries a live session. Copying the exe elsewhere or renaming it does nothing.

What it suits
Best on native Windows games with one main module and server-authoritative logic: competitive shooters, fighting games, racing, extraction shooters, and small studios that can't afford EAC.

Bad fit for modding-first games, packed or JIT-heavy engines that self-modify, and anything where the server trusts the client's health and position. No client anti-cheat fixes that.
