# Desktop service

::: info Planned for v0.22.0
The desktop service is planned for mqvpn v0.22.0. It is not in a released version yet.
:::

A desktop app for mqvpn runs as an ordinary user, without administrator
rights. To let it control the VPN, the client runs in the background as a
system service, and the app talks to it through the management socket (see
[`[ClientManagement]`](./configuration#clientmanagement-client-only)). mqvpn ships the
service files, and the desktop app's installer sets the service up. The steps
below are for setting it up without the app. Those who may control the
service can also use `mqvpnctl` without `sudo` or an Administrator prompt.

The service starts without a connection and waits for the app, or for
`mqvpnctl connect --config FILE`, to start one. Its settings file,
`desktop.conf`, contains only this (on macOS the group is `admin`):

```ini
[ClientManagement]
Enabled = true
Persistent = true
SocketGroup = mqvpn
```

Anyone who may control the service can connect the VPN to a server of their
choice, with their own DNS servers and routes. Give that right only to people
you would let change this computer's network settings.

| | Linux | macOS | Windows |
|---|---|---|---|
| Service | `mqvpn-desktop.service` | `dev.mp0rta.mqvpn.client` | `mqvpn` |
| Who may control it | members of the `mqvpn` group | members of the `admin` group (administrator accounts) | members of the local group `mqvpn` |
| Log | the system journal (`journalctl -u mqvpn-desktop`) | `/var/log/mqvpn-client.log` | `C:\ProgramData\mqvpn\logs\client.log` |

On macOS and Windows the log moves to the same name with `.1` added when it
reaches 1 MiB, and a new log starts.

Reading the log needs administrator rights on every system: on Linux, `sudo`
or membership in the `systemd-journal` group; on macOS, `sudo`; on Windows, an
administrator account. Being allowed to control the service is not enough.

## Linux

The `mqvpn` deb installs `mqvpn-desktop.service` turned off, and creates the
`mqvpn` group. To set it up by hand:

```bash
sudo systemctl enable --now mqvpn-desktop
sudo usermod -aG mqvpn "$USER"
```

- After you are added to the `mqvpn` group, sign out and sign in again.
  Until then the app and `mqvpnctl` get `permission denied`.
- Do not run `mqvpn-client@...` units while the desktop service runs. With
  the default settings they use the same tunnel name, so one of them fails.
- Upgrading the `mqvpn` package does not restart the desktop service, so an
  update does not drop your VPN connection. The new version runs from the
  next restart of the service or of the computer.
- Removing the `mqvpn` package does not stop or turn off the desktop service.
  Run `sudo systemctl disable --now mqvpn-desktop` first.

## macOS

The release archive contains the launchd file `dev.mp0rta.mqvpn.client.plist`
and `desktop.conf`. Its `README.txt` shows how to install them.

- Errors from before the log file opens go to `/var/log/mqvpn-client.stderr`. So do the messages of `pfctl`, which mqvpn runs when it starts, connects and disconnects.
- If the client keeps stopping with an error, for example because another
  mqvpn client is already running, launchd starts it again about every 10
  seconds. Stop the other client, or remove the service.

## Windows

The service runs `mqvpn.exe --service --config <folder>\desktop.conf`. The
release archive contains `desktop.conf`, and its `README.txt` shows how to
create the `mqvpn` group and register the service.

- After you are added to the `mqvpn` group, sign out and sign in again.
- Only administrators can open the log folder.
- Members of the group reach the socket through a Windows user right called
  "Bypass traverse checking", which every user has by default. If a policy on
  this computer removed it, members cannot connect: `mqvpnctl` reports
  `permission denied`. Only administrators can then use the service.

::: warning Do not create `C:\ProgramData\mqvpn` yourself
mqvpn creates this folder with the permissions it expects. If the folder
already exists with other permissions, the service does not start
(`sc.exe start` fails with error 1053). Because
the log is kept in that folder, it then leaves no log. Delete the folder and
start the service again; mqvpn creates it anew. (A folder is also accepted if
its owner is SYSTEM or Administrators and its only permission entries give
full control to SYSTEM or Administrators.)
:::

## Server certificates

The service does not run as you, so it does not see certificates that you
trusted only for your own account.

- On Windows, the service checks the server's certificate against the
  computer's certificate stores. A private certificate authority (CA) in your
  personal store ("Current User") is not used. Add it to "Trusted Root
  Certification Authorities" of the Local Computer, or use `Pin`.
- On Linux and macOS, the service checks it against `/etc/ssl`, as mqvpn
  does when you start it with `sudo`. `SSL_CERT_FILE` or `SSL_CERT_DIR` set
  in your own shell does not reach the service. For a server whose
  certificate comes from a private CA, use `Pin`.

In the settings the app connects with, `Pin` is the `pin` key.
