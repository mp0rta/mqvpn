mqvpn for macOS - quickstart
==============================

Requirements
------------
  - macOS on Apple silicon (arm64)
  - Root privileges (sudo; required for the utun TUN device, routing, and
    DNS changes)
  - No additional runtime needed: xquic, BoringSSL and libevent are
    statically linked into the binary.

Files in this archive (keep them together in one directory)
-----------------------------------------------------------
  mqvpn                           client binary (Apache 2.0)
  mqvpnctl                        command-line tool for the client's management socket
  client.conf.example             sample configuration file (INI format)
  dev.mp0rta.mqvpn.client.plist   launchd file for running the client as a background service
  desktop.conf                    configuration for the background service
  README.txt                      this file
  LICENSE                         mqvpn license (Apache 2.0)
  NOTICE                          mqvpn and third-party attribution notices
  third-party/
    xquic.txt                     xquic (Apache 2.0), statically linked
    boringssl.txt                 BoringSSL (Apache 2.0 / ISC), statically linked
    libevent.txt                  libevent (BSD-3-Clause), statically linked
    lwip.txt                      lwIP (BSD-3-Clause), compiled in

Step 1: allow the unsigned binary
---------------------------------
  The binary is not code-signed or notarized. If you downloaded the
  archive with a browser, Gatekeeper quarantines it; clear the flag:

    xattr -d com.apple.quarantine mqvpn

  (Not needed when fetched with curl/wget.) Then verify it runs:

    ./mqvpn --help

Step 2: list your network interfaces
------------------------------------
  --path takes BSD interface names (en0, en1, ...). To map them to
  hardware:

    networksetup -listallhardwareports

  or check which interfaces are up:

    ifconfig -u | grep -E '^en[0-9]+:'

Step 3: connect
---------------
  Single path:
    sudo ./mqvpn --mode client \
      --server vpn.example.com:443 \
      --auth-key <YOUR_PSK> \
      --path en0

  Multipath (e.g. Wi-Fi + USB Ethernet aggregated):
    sudo ./mqvpn --mode client \
      --server vpn.example.com:443 \
      --auth-key <YOUR_PSK> \
      --path en0 --path en7 \
      --scheduler wlb

  Common options:
    --dns 1.1.1.1 --dns 8.8.8.8     set DNS servers (repeatable, max 4)
    --kill-switch                    block traffic outside the tunnel
    --log-level debug                more verbose logging
    --insecure                       accept untrusted certs (testing only)

  Stop with Ctrl+C.

Using a config file (optional)
------------------------------
  Instead of CLI flags you can pass --config:

    sudo ./mqvpn --config ./client.conf

  See the bundled client.conf.example for the INI format. On macOS the
  [Multipath] Path = ... values are BSD interface names (en0, en1, ...).

Running as a background service (optional)
------------------------------------------
  As a background service, the client starts at boot. Administrator
  accounts can then connect, disconnect and check it with mqvpnctl,
  without sudo. The mqvpn desktop app's installer sets the service up;
  these are the steps to do it by hand.

    1. Copy mqvpn to a fixed place, for example
       /usr/local/libexec/mqvpn/mqvpn, and desktop.conf next to it. The
       folder that holds them must be owned by root and not writable by
       other users.
    2. In dev.mp0rta.mqvpn.client.plist, replace @MQVPN_BIN@ with the
       path to mqvpn and @MQVPN_CONF_DIR@ with the folder that holds
       desktop.conf. Copy the file to
       /Library/LaunchDaemons/dev.mp0rta.mqvpn.client.plist
       (owner root:wheel, mode 644).
    3. Start the service:

         sudo launchctl bootstrap system /Library/LaunchDaemons/dev.mp0rta.mqvpn.client.plist

    4. Connect, as an administrator account, without sudo:

         ./mqvpnctl connect --config <SETTINGS.json>
         ./mqvpnctl status
         ./mqvpnctl disconnect

  To stop and remove it:

    sudo launchctl bootout system/dev.mp0rta.mqvpn.client
    sudo rm /Library/LaunchDaemons/dev.mp0rta.mqvpn.client.plist

  desktop.conf contains:

    [ClientManagement]
    Enabled = true
    Persistent = true
    SocketGroup = admin

  If the client stops with an error, launchd starts it again, about every
  10 seconds while it keeps failing (for example, when another mqvpn
  client is already running). Do not run another mqvpn client while the
  service runs.

  Log: /var/log/mqvpn-client.log. When it reaches 1 MiB it is renamed to
  /var/log/mqvpn-client.log.1 (replacing the older one) and a new log
  starts. Errors from before the log file opens, and error messages from
  the system tools mqvpn runs (for example route and networksetup), go to
  /var/log/mqvpn-client.stderr.

  Server certificate: the service checks the server's certificate
  against /etc/ssl, as mqvpn does when you start it with sudo.
  SSL_CERT_FILE or SSL_CERT_DIR set in your own shell does not reach the
  service. For a server whose certificate comes from a private CA, use
  pin in the settings.

Notes and limitations
---------------------
  - Only the client is supported on macOS. The server is Linux-only.
  - macOS assigns utun device names itself: the tunnel comes up as
    utunN (shown in the logs), not as the --tun-name default mqvpn0.
    Pass --tun-name utunN to request a specific unit.

For full documentation: https://github.com/mp0rta/mqvpn
