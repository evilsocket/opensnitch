# Writing an alternative OpenSnitch UI

This document describes the gRPC contract between `opensnitchd` and its UI. It is
written for people building a frontend in another language or toolkit. It is
based on the 1.8.0 tree; `proto/ui.proto` is byte-for-byte identical in 1.7.2
and the current 1.9.0 `master`.

## The UI is the server

This is the part that surprises most people: **the UI is the gRPC server and
`opensnitchd` is the client.** The daemon dials the UI's Unix socket, subscribes,
pings for statistics, and blocks on `AskRule` when it needs a verdict. A frontend
must start listening before the daemon can use it; the daemon retries once a
second.

The socket is read from `/etc/opensnitchd/default-config.json`, `Server.Address`.
The default is `unix:///tmp/osui.sock`. The Python UI restricts it to the current
user (`0640`). A UI that wants to follow a different path must point the daemon's
configuration at the same address. The daemon supports TLS client authentication
for the connection (`Authentication.Type`: `simple`, `tls-simple`,
`tls-mutual`); this document covers the default `simple` mode.

The daemon does not own the socket. A UI should:

1. Refuse to start if another UI answers on the address (the Python UI uses a
   separate `QLocalServer` instance lock).
2. Remove a stale socket file only after proving nothing is listening.
3. Create the socket and set `0640`.

## The service

`proto/ui.proto` defines:

```proto
service UI {
    rpc Ping(PingRequest) returns (PingReply) {}
    rpc AskRule (Connection) returns (Rule) {}
    rpc Subscribe (ClientConfig) returns (ClientConfig) {}
    rpc Notifications (stream NotificationReply) returns (stream Notification) {}
    rpc PostAlert(Alert) returns (MsgResponse) {}
}
```

### Subscribe

The daemon calls `Subscribe` when it connects. `ClientConfig` contains:

- `name`, `version` (hostname and kernel version, not the daemon version),
- `config` (the daemon's JSON configuration, including `DefaultAction`,
  `InterceptUnknown`, `ProcMonitorMethod`, `Firewall` and `Rules.Path`),
- `rules` (the daemon's currently loaded rules),
- `systemFirewall` (nftables chains/rules, when available),
- `logLevel`.

The UI returns a `ClientConfig`. In the current daemon, **only
`Config.DefaultAction` from the reply is applied**: it sets the action used while
the UI is connected and cannot answer (busy, timed out, or the UI disconnects).
The reply's `rules` and `systemFirewall` are not applied. Rule changes must go
through the `Notifications` stream.

While a UI is connected, the daemon treats unmatched connections as "ask the UI":
it calls `AskRule` one at a time. The daemon's built-in `clientConnectedRule` is
**deny**; returning the daemon's own config (usually `DefaultAction: allow`) or a
chosen default from `Subscribe` decides what happens when the UI cannot answer.

The daemon's `Subscribe` reply is also where a UI communicates its policy for the
connected period. A UI that wants allow-on-failure should return a config with
`DefaultAction: "allow"`; a UI that wants fail-closed should return `"deny"`.

### Ping

The daemon sends `Ping` about once per second with:

- `Statistics.daemon_version`, uptime, counters (`connections`, `accepted`,
  `dropped`, `ignored`, `rule_hits`, `rule_misses`, `dns_responses`),
- maps by protocol/address/host/port/uid/executable,
- `events`: the connections since the previous ping.

The UI must return a `PingReply` with the **same `id`**; the daemon checks it and
logs a warning otherwise. `Statistics.Serialize()` clears the event list after
building the reply, so each ping carries only the new events. A UI keeps its own
history if it wants one.

### AskRule

`AskRule` is a unary call that the daemon blocks on while a connection waits. The
daemon's context has a **120-second deadline**. Returning no rule (or an invalid
one) makes the daemon apply its default action. A UI should answer before the
deadline; a countdown and a fallback action are strongly recommended.

The reply is a `Rule`:

- `name` — unique. The daemon stores rules by name; a duplicate name replaces the
  previous rule.
- `created` — Unix seconds.
- `enabled`, `precedence`, `nolog`.
- `action` — `allow`, `deny`, or `reject`.
- `duration` — `once`, `until restart`, `always`, or a Go duration such as
  `12h`.
- `operator` — see below.

Durations matter:

| Duration | Effect |
| --- | --- |
| `once` | Applies to the current connection and is not added to the loader. |
| `until restart` | Added to the in-memory loader; lost when the daemon restarts. |
| `always` | Added to the loader and written to `Rules.Path` (normally `/etc/opensnitchd/rules`). |
| other (`30s`, `12h`, ...) | Added temporarily and removed by a timer. |

`precedence` is important: a matching precedence rule stops the rule search
immediately. Without it, the loader scans **all** active rules and keeps the
**last** matching allow rule unless a `deny`, `reject`, or precedence rule is
found. A UI that creates a specific allow rule must account for that ordering.

#### Operators

An operator is one of:

- `simple` — exact comparison; `operand` + `data`.
- `regexp` — regular expression; `operand` + `data`.
- `list` — all child operators must match (AND); `operand` is `list`, children
  in `list`.
- `lists` — a named list file (domains, IPs, networks, hashes).
- `network` — a CIDR/network match.

Common operands: `process.path`, `process.command`, `process.id`, `user.id`,
`dest.host`, `dest.ip`, `dest.port`, `dest.network`, `source.ip`, `protocol`,
`iface.out`, `iface.in`, and the hash operands.

Two practical notes from implementing a UI:

- `dest.host` can still be empty at the instant a rule is evaluated when DNS is
  resolved through an encrypted proxy. The host often appears later in the
  event/UI representation. If a rule must be reliable at decision time, prefer
  `process.path` or `process.command`, or combine a host rule with a process
  rule and test on the target setup.
- `process.command` is the process arguments joined with spaces.

### Notifications

`Notifications` is a bidirectional stream. The daemon opens it after
`Subscribe` and sends an initial `NotificationReply` (`id: 0`, `code: OK`) as a
hello. The UI then writes `Notification` messages to change state; the daemon
replies with `NotificationReply` (`OK` or `ERROR` with `data`).

The daemon currently handles:

- `CHANGE_RULE` — add or replace a rule (this is also how a new rule is added).
- `ENABLE_RULE`, `DISABLE_RULE` — replace with `enabled` changed.
- `DELETE_RULE` — delete by name.
- `RELOAD_FW_RULES` — replace the system firewall configuration.
- `CHANGE_CONFIG` — reload a JSON daemon configuration.
- `TASK_START`, `TASK_STOP` — start/stop a monitor task (JSON in `data`).

The proto also defines `ENABLE_INTERCEPTION`, `DISABLE_INTERCEPTION`,
`ENABLE_FIREWALL`, `DISABLE_FIREWALL`, `LOG_LEVEL`, `STOP`, and `NONE`; not every
daemon release handles every action, so a UI should not assume more than the
list above.

The stream is also the UI's liveness signal. If it closes, the daemon reverts to
its own default action and reconnects. A UI must keep reading it; a write while
the stream is closed should fail cleanly.

### PostAlert

`PostAlert` delivers an `Alert` (errors, warnings, kernel/eBPF messages, rule
matches, process/connection events). It returns a `MsgResponse`. A UI can display
the alert or ignore it; the daemon does not require a particular behavior.

## Connection and statistics structures

`Connection` carries the process (`pid`, `ppid`, `uid`, `comm`, `path`, `args`,
`env`, `cwd`, checksums, IO counters, process tree), the source and destination
(`src_ip`, `src_port`, `dst_ip`, `dst_host`, `dst_port`), the protocol, and the
owning user. `Event` wraps a connection, the matching rule, a timestamp string,
and `unixnano`.

A UI that shows a prompt usually displays: process basename and path, command
line, cwd, uid/pid, destination host or IP, port, protocol, and rule match. Large
paths and command lines should be elided or expanded; the daemon sends the full
values.

## Versioning and compatibility

The UI proto is stable across 1.7.2, 1.8.0 and the 1.9.0 `master` tree (the file is
byte-identical). That is not a formal guarantee for future releases. Recommended:

- compare `Statistics.daemon_version` with the protocol version the UI was built
  against;
- warn (do not silently misbehave) when the major/minor differs;
- regenerate the bindings from the release's `proto/ui.proto` and rerun the UI's
  tests before shipping.

Unknown protobuf fields are ignored, but a renamed action or operator is not.

## Security notes

- The UI socket is a privilege boundary: anyone who can connect can answer
  connection prompts. Keep it `0640` and owned by the user running the UI.
- The daemon runs as root; the UI should not.
- `simple` authentication has no cryptographic authentication. For a UI listening
  beyond a private Unix socket, use the TLS auth modes from the Python UI rather
  than exposing `simple` on TCP.
- A UI can read process environments and command lines from the daemon; treat
  that data as sensitive.

## A reference implementation

[Snitch](https://github.com/mayankmohan1992/omarchy-snitch) is a native Qt Quick
frontend implementing this service in C++ (gRPC C++ + Qt 6), built for Omarchy.
It is GPL-3.0-or-later, tested against a 1.7.2 daemon and the 1.8.0/1.9.0 proto,
and includes a fake-daemon test suite for `Subscribe`, `Ping`, `AskRule`,
`Notifications` and rule changes.

It covers prompts, rules, connections, alerts, the Omarchy theme/language, silent
allow mode and background operation. It does **not** yet cover the nftables
system-firewall editor, multi-node management, plugins, or the historical SQLite
statistics database. It is a reference, not a claim that the Python UI should be
removed.

## A minimal lifecycle

1. Bind the UI socket and start the gRPC server.
2. Accept `Subscribe`; store the daemon config and current rules.
3. Open/accept `Notifications`; keep reading and replying.
4. Answer each `Ping` with the same id; append `events`.
5. On `AskRule`, show a prompt (or apply your policy), return a valid `Rule`
   before 120 s, and keep it consistent with the daemon's duration/name rules.
6. Send rule changes through `Notifications`; do not edit the daemon's rule
   files directly unless you are intentionally operating outside the UI contract.
7. When the UI exits, close the server cleanly; the daemon will fall back to its
   default action and reconnect to the next UI.

## Existing discussions

- #424 — UI layout discussion
- #1711 — a UI modernization proposal for the Python UI

This document is complementary to those; it does not propose removing the Python
UI.
