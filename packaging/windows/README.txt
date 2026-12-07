mqvpn for Windows - quickstart
================================

Requirements
------------
  - Windows 10 or 11, amd64 or arm64
  - Administrator privileges (required for Wintun TUN device, routing, and
    firewall changes)
  - PowerShell (recommended; cmd.exe also works)
  - No additional runtime needed: this binary statically links the C runtime.

Files in this archive (keep them together in one directory)
-----------------------------------------------------------
  mqvpn.exe                       client binary (Apache 2.0)
  mqvpnctl.exe                    command-line tool for the client's management socket
  xquic.dll                       QUIC engine, dynamically linked
  wintun.dll                      TUN device driver, runtime-loaded
  desktop.conf                    configuration for running mqvpn as a service
  README.txt                      this file
  LICENSE                         mqvpn license (Apache 2.0)
  NOTICE                          mqvpn and third-party attribution notices
  THIRD_PARTY_LICENSES/
    xquic.txt                     xquic (Apache 2.0)
    boringssl.txt                 BoringSSL (Apache 2.0 / ISC), linked into xquic.dll
    libevent.txt                  libevent (BSD-3-Clause), linked into xquic.dll
    wintun.txt                    wintun (WireGuard LLC license)
    lwip.txt                      lwIP (BSD-3-Clause), compiled in
    qrcodegen.txt                 QR Code generator library (MIT)

Step 1: open an Administrator PowerShell
----------------------------------------
  Right-click PowerShell -> "Run as Administrator"
  cd to the folder where you extracted this archive.

  Verify the binary loads:
    .\mqvpn.exe --help

Step 2: list your network adapters
----------------------------------
  --path requires the adapter FriendlyName as shown by Get-NetAdapter:

    Get-NetAdapter | Where-Object Status -eq 'Up' | Select Name, InterfaceDescription

  Use the value in the "Name" column (e.g. "Ethernet", "Wi-Fi",
  "イーサネット 3"). Quote names that contain spaces.

Step 3: connect
---------------
  Single path:
    .\mqvpn.exe --mode client `
      --server vpn.example.com:443 `
      --auth-key <YOUR_PSK> `
      --path "Ethernet"

  Multipath (multiple NICs aggregated):
    .\mqvpn.exe --mode client `
      --server vpn.example.com:443 `
      --auth-key <YOUR_PSK> `
      --path "Ethernet" --path "Wi-Fi" `
      --scheduler wlb

  Common options:
    --dns 1.1.1.1 --dns 8.8.8.8     set DNS servers (repeatable, max 4)
    --kill-switch                    block traffic outside the tunnel
    --tun-name mqvpn0                TUN device name (default mqvpn0)
    --log-level debug                more verbose logging
    --insecure                       accept untrusted certs (testing only)

  Stop with Ctrl+C.

Using a config file (optional)
------------------------------
  Instead of CLI flags you can pass --config:

    .\mqvpn.exe --config .\client.conf

  See systemd/client.conf.example in the repo for the INI format. On
  Windows the [Multipath] Path = ... values are adapter FriendlyNames
  (not "eth0" / "wlan0").

Running mqvpn as a Windows service (optional)
---------------------------------------------
  As a service, mqvpn starts with Windows and runs without a console
  window. Users you choose can then connect, disconnect and check it with
  mqvpnctl.exe, without an Administrator prompt. The mqvpn desktop app's
  installer sets the service up; these are the steps to do it by hand.

  1. Copy the files of this archive, desktop.conf included, to a folder
     only administrators can change, for example C:\Program Files\mqvpn.
     Do not create C:\ProgramData\mqvpn yourself. mqvpn creates it with
     the permissions it expects. If the folder already exists with other
     permissions, the service does not start (sc.exe start fails with
     error 1053), and because the log is kept in that folder, it leaves
     no log. Delete the folder and start the service again; mqvpn creates
     it anew.

  2. Create the local group "mqvpn" and add the Windows users who may
     control the VPN (in an Administrator PowerShell):

       New-LocalGroup -Name mqvpn
       Add-LocalGroupMember -Group mqvpn -Member <USER>

     A user must sign out and sign in again after being added.

  3. Register and start the service. The service name must be "mqvpn".
     In the sc.exe lines, keep the space after each "=":

       New-Service -Name mqvpn -BinaryPathName '"C:\Program Files\mqvpn\mqvpn.exe" --service --config "C:\Program Files\mqvpn\desktop.conf"' -StartupType Automatic
       sc.exe failure mqvpn reset= 86400 actions= restart/5000/restart/5000//
       sc.exe failureflag mqvpn 1
       sc.exe start mqvpn

     The failure settings start mqvpn again 5 seconds after it stops with
     an error, at most twice a day. Stopping the service yourself does not
     start it again.

  4. Check that the service is running:

       sc.exe query mqvpn

     STATE 4 RUNNING means it is ready. START_PENDING means it is still
     starting. STOPPED with a WIN32_EXIT_CODE other than 0 means it
     stopped with an error. With 1066, SERVICE_EXIT_CODE is mqvpn's exit
     code. The reason is normally in the log; if there is no log, see the
     note about C:\ProgramData\mqvpn in step 1.

  5. As a member of the mqvpn group, in a normal PowerShell:

       .\mqvpnctl.exe connect --config <SETTINGS.json>
       .\mqvpnctl.exe status
       .\mqvpnctl.exe disconnect

  desktop.conf contains:

       [ClientManagement]
       Enabled = true
       Persistent = true
       SocketGroup = mqvpn

  Without SocketGroup, only administrators can use mqvpnctl. Do not start
  mqvpn.exe from a console while the service runs: only one mqvpn client
  can run at a time.

  The service writes its log to C:\ProgramData\mqvpn\logs\client.log.
  When it reaches 1 MiB it is renamed to client.log.1 (replacing the older
  one) and a new client.log starts. To write it elsewhere, add
  --log-file <PATH> to the command line in -BinaryPathName. Only
  administrators can open the log folder.

  Members of the mqvpn group reach the control socket through the
  "Bypass traverse checking" user right, which every user has by default.
  If a policy on this computer removed it, members get "permission
  denied", and only administrators can use mqvpnctl.

  Server certificate: the service runs as SYSTEM and checks the server's
  certificate against the computer's certificate stores. A private CA in
  your own "Current User" store is not used. Add it to "Trusted Root
  Certification Authorities" of the Local Computer, or use pin in the
  settings.

  To stop and remove the service:

       sc.exe stop mqvpn
       sc.exe delete mqvpn

Notes and limitations
---------------------
  - Only the client is supported on Windows. The server is Linux-only.
  - --path is required on Windows (specify at least one adapter).
  - ARM64 builds use software-only crypto (BoringSSL ASM disabled due to
    an upstream CMake issue at the pinned version). VPN throughput on
    ARM64 may be lower than on amd64 for AES-heavy workloads.

For full documentation: https://github.com/mp0rta/mqvpn
