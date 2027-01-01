# Windows — manual checklist

> Insigno on Windows is experimental: it has not been tested on Windows and is not recommended for production.

The same line is in the overview of the admin panel, in `aldap check` and in the log of the start of a core
on Windows (SPEC §42.10). CI only cross-compiles `windows/amd64` (`make build`), there is no
Windows runner. Run this checklist by hand on Windows 10/11 or Server 2019+ before a release and record
the result (date, Windows build, Insigno version) in the release notes.

## Build

- [ ] `make build` (or CI artifact `binaries`) produces `dist/aldap_windows_amd64.exe` and
      `dist/aldapctl_windows_amd64.exe`; `aldap.exe version` prints `windows/amd64`.

## Configuration

- [ ] `aldap.exe check --config C:\ProgramData\ALDAP\aldap.toml` passes; without `[server].ipc_socket`
      the default is `\\.\pipe\aldap`.
- [ ] `ipc_socket = "C:\\aldap.sock"` (not a pipe path) → `aldap.exe run` refuses to start with
      `ipc: ... is not a named pipe path`.

## IPC named pipe (`github.com/Microsoft/go-winio`)

Run the daemon from an **elevated** PowerShell (`aldap.exe run --config ...`).

- [ ] The pipe exists: `Get-ChildItem \\.\pipe\ | Where-Object Name -eq aldap`.
- [ ] ACL is SYSTEM + Administrators only (and the account of the service when the core runs as one):
      `[System.IO.Directory]::GetAccessControl('\\.\pipe\aldap').Access` (or Sysinternals
      `accesschk.exe \pipe\aldap`) lists `NT AUTHORITY\SYSTEM` and `BUILTIN\Administrators` only.
- [ ] Elevated shell: `go test -run TestListenIPC ./internal/api/` passes without the skip.
- [ ] A non-elevated shell of the same user cannot open the pipe (access denied); the same test skips
      with the access error.
- [ ] A second `aldap.exe run` with the same `ipc_socket` refuses to start (pipe in use).
- [ ] From another host `\\<host>\pipe\aldap` is refused (remote clients rejected).
- [ ] After `Ctrl+C` the pipe is gone and a new `aldap.exe run` starts.

## Store and key halves

- [ ] `aldapctl.exe store init --dir C:\ProgramData\ALDAP\keys` from an elevated shell creates the store
      directory and the directory of the key halves for SYSTEM and Administrators only:
      `icacls <directory>` lists these two and nobody inherited.
- [ ] A store directory or a file in it that `Users` can read is refused at the start and by `aldapctl.exe`,
      and the message has the `icacls` command to repair it.
- [ ] The same for a file of a key half and for its directory (`half1_file`, `half2_file`): readable for
      `Users`, it is refused at the start, at `aldapctl.exe store rekey` and at a reload.
- [ ] A store directory, a directory of key halves or a file in them that belongs to an ordinary person
      (`icacls <path> /setowner <person>`) is refused, and the message has the command that gives it to
      Administrators: `icacls "<path>" /setowner *S-1-5-32-544`. After that command, run as printed, the
      core starts.
- [ ] Elevated shell: `go test -run TestStage38 ./internal/store/` passes without the skip.
- [ ] With `aldap.exe` running, `aldapctl.exe store rekey` on the same store is refused (the second-process
      lock); after a stop it works, and compaction replaces the files.

## aldapctl over the pipe

From an **elevated** PowerShell (the pipe ACL admits SYSTEM and Administrators only):

- [ ] `aldapctl.exe status` (default `--socket \\.\pipe\aldap`) prints the status; a non-elevated shell
      gets `cannot reach aldap at IPC socket \\.\pipe\aldap: ... Access is denied`.
- [ ] `aldapctl.exe lock 192.0.2.7 --for 1m --yes`, `aldapctl.exe locks`, `aldapctl.exe unlock 192.0.2.7 --yes`.
- [ ] `aldapctl.exe` without a command prints the help; `aldapctl.exe admin init --dir <dir>` in Windows Terminal
      and in the classic console (`conhost`) shows neither the password nor a mask, and Ctrl+C restores the admin panel.
- [ ] `aldapctl.exe --url https://<host>:8636 --token-file C:\path\token --ca-file ca.pem status` over TCP.

## Service (`aldap.exe service`, `kardianos/service`)

From an **elevated** PowerShell:

- [ ] `aldap.exe service install --config C:\ProgramData\ALDAP\aldap.toml` registers the service
      `aldap` (automatic start, restart on failure after 5 s) with the command line
      `aldap.exe service run --name aldap --config C:\ProgramData\ALDAP\aldap.toml --log-file C:\ProgramData\ALDAP\aldap.log`;
      an invalid configuration is refused before anything is registered (exit 1).
- [ ] `(Get-CimInstance Win32_Service -Filter "Name='aldap'").StartName` is `NT SERVICE\aldap`.
- [ ] The `icacls` commands `service install` prints work as printed; without them `service start` fails and
      the cause is in the Event Log.
- [ ] `Get-Service aldap` shows it; `aldap.exe service status` prints `stopped` (exit 3).
- [ ] `aldap.exe service start` → `running`; the listeners answer; `aldapctl.exe status` works over the pipe.
- [ ] `C:\ProgramData\ALDAP\aldap.log` receives the log, and the events with `[events.stdout]`; its ACL is the
      creating administrator's (the file is created 0600 on Unix, inherited ACL on Windows — check
      that `Users` cannot read it, tighten with `icacls` otherwise).
- [ ] Warnings and errors also appear in the Event Log: `Get-WinEvent -LogName Application -MaxEvents 20 |
      Where-Object ProviderName -eq aldap` (e.g. after `aldapctl.exe reload` with a broken file).
- [ ] A configuration that does not start (e.g. port in use) makes `service start` fail and the
      cause is in the log file and the Event Log.
- [ ] `aldap.exe service stop` drains (requests in flight finish, clients get the Notice of
      Disconnection) within `server.shutdown_timeout`; the pipe is gone afterwards.
- [ ] `aldapctl.exe reload` reloads without a restart (Windows has no SIGHUP).
- [ ] `aldap.exe service uninstall` removes the service and the Event Log source.
