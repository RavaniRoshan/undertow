# Security policy

## Supported versions

| Version | Supported |
| --- | --- |
| 0.1.x | Yes, on Linux x86_64 |

Pre-1.0 releases may change the storage schema. A database written by a newer
binary is refused, not migrated silently.

## Reporting a vulnerability

Please do **not** open a public issue for a security problem. Use GitHub's
private vulnerability reporting on this repository, or contact the maintainer
listed on the repository profile. Include:

- affected version and `undertow doctor --json` output;
- platform and kernel;
- a minimized reproduction command and expected vs actual behaviour;
- impact assessment: what data or process could be affected.

Do not include secrets, raw traces, absolute host paths, environment values or
export bundles. Redacted evidence or synthetic fixtures are enough.

You can expect an acknowledgement within a few days. This is a single-maintainer
project; no bounty or formal SLA is offered.

## Scope

Undertow launches and traces a command the operator chooses. It is not a
sandbox. In-scope reports include:

- escaping the default redaction such that absolute outside paths, argv values,
  environment values or payloads reach storage, reports or exports;
- a crafted tracee causing Undertow to read/write out of bounds, panic on
  external input, or corrupt the database;
- terminal escape injection through path/string content into the CLI or TUI;
- tracing processes the operator did not launch;
- privilege escalation through the tracer or its helper process;
- exit-code or stream separation bugs that mislead automation about the child's
  result;
- denial of service against the host through the launched tree (e.g. orphaned
  processes or unbounded resource use that the caps fail to contain).

Out of scope: attacks that require the same user to already have read access to
the state directory; the overhead and behavioral differences of `ptrace`
itself; malware analysis; any claim that Undertow provides sandboxing or
complete causal diagnosis.

## Safe defaults

- State directory `0700`, database and sidecars `0600`.
- Reports and exports are written `0600` and refuse to overwrite without
  `--force`.
- No telemetry, no network access, no AI dependency.
- Default redaction is per-run salted; `--paths raw` warns because artifacts
  become host-identifying.
