# Security policy

Iris runs a privileged engine (a Windows service). It changes
firewall rules through an admin-only elevation channel, or through a stored
rule grant for a desktop account the user authorized once. Bugs in that surface
can have real consequences, so security reports are welcome and taken seriously.

## Reporting a vulnerability

Please report privately, not in a public issue. Use GitHub's private
vulnerability reporting: open the **Security** tab of this repository and choose
**Report a vulnerability**. That opens a private advisory visible only to you and
the maintainer.

Include what you need to make the problem concrete: affected component (engine,
IPC socket, elevation channel, rule grant, state directory, plugin sandbox,
UI), Windows version and Iris version, reproduction steps, and the impact you think
it has. A proof of concept helps but is not required.

Expect an acknowledgement within a few days. Once a fix is ready it ships in a
tagged release and the advisory is published with credit if you want it.

## In scope

- The privileged engine and its local IPC socket.
- The elevation channel used for rule changes (UAC).
- The rule grant that lets an authorized desktop account change rules and
  approve or enable plugins without a prompt, and the file that stores it.
- The engine's state directory (`%ProgramData%\Iris`) and its permissions.
  The engine refuses
  to start if that directory or anything in it is owned by an account other
  than SYSTEM or Administrators, or is a link.
- The plugin sandbox and egress pinning.

## Who the engine talks to

The engine's telemetry connection accepts the Iris app from any desktop session
that is connected and in use: the PC's own screen or a Remote Desktop session.
Background services (session 0), disconnected sessions and sandboxed
low-integrity processes are refused. A connected app can see network activity
(apps, connections, DNS, alerts) and answer an Allow or Block card. Other rule
changes need the UAC elevation channel or a stored rule grant. On a multi-user
Windows Server, other signed-in
users could therefore see this machine's network activity. On Windows 10/11
only one person is signed in at a time.

## Supported versions

This is a Windows-only fork of [zeo/iris](https://github.com/zeo/iris). Report
issues in this repository; a problem that also affects the original is worth
reporting there too.

Fixes land on the latest release. There are no long-term support branches while
the project is pre-1.0, so please test against the newest version before
reporting.
