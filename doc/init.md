Sample init scripts and service configuration for btxd
======================================================

Use the BTX service templates in [contrib/init](../contrib/init):

    contrib/init/btxd.service:        systemd service unit
    contrib/init/btx-miner@.service:  systemd miner template (BindsTo=btxd.service)
    contrib/init/btxd.openrc:         OpenRC init script
    contrib/init/btxd.openrcconf:     OpenRC conf.d file
    contrib/init/btxd.conf:           Upstart job
    contrib/init/btxd.init:           CentOS SysV init script
    contrib/init/org.btx.btxd.plist:  macOS launch agent

If you already run a legacy service, check its configured data directory and
service account before switching. For example, the shipped `bitcoind.service`
uses `/var/lib/bitcoind` and the BTX unit uses `/var/lib/btxd`.

Native Model Network helper (separate process)
----------------------------------------------

If the helper binary is available, `btxd` starts and supervises `btx-modeld`
when compiled with ModelNet support and using `modelnet=1` (the default).
The stock `btxd.service` leaves helper management to `btxd`. Set `modelnet=0`
to disable ModelNet.

To run `btx-modeld` as a separate service or foreground process, set
`modelrpcsocket=<path>` in `btx.conf` and pass the same path to the helper
with `-modelrpcsocket=<path>`. In this mode, `btxd` connects to the socket
and leaves helper startup and shutdown to the operator.

With ModelNet enabled, if the helper is unavailable, model RPCs fail closed
and the monetary node keeps running by default. Setting `modelnetrequired=1`
makes startup fail when the helper cannot initialize.

Example unit (adjust paths): [contrib/modelnet/btx-modeld.service.example](../contrib/modelnet/btx-modeld.service.example).
Bridge settings for `btxd`: [share/examples/modelnet.conf.example](../share/examples/modelnet.conf.example)
and [btx-conf.md](btx-conf.md#native-model-network-btxd-bridge).

Service User
---------------------------------

The systemd, OpenRC and Upstart templates use the `btx` user and group by
default. Create that account and group before installing the service.
The CentOS SysV script delegates startup to the distribution's `daemon`
helper and does not select a service account itself.
The macOS launch agent runs as the current user.

Configuration
---------------------------------

Running `btxd` as a daemon does not require any manual configuration. You may
set the `rpcauth` setting in the `btx.conf` configuration file to override
the default behaviour of using a special cookie for authentication.

This password does not have to be remembered or typed as it is mostly used
as a fixed token that `btxd` and client programs read from the configuration
file, however it is recommended that a strong and secure password be used
as this password is security critical to securing the wallet should the
wallet be enabled.

If `btxd` is run with the "-server" flag (set by default), and no rpcpassword is set,
it will use a special cookie file for authentication. The cookie is generated with random
content when the daemon starts, and deleted when it exits. Read access to this file
controls who can access it through RPC.

By default the cookie is stored in the data directory, but its location can be
overridden with the option `-rpccookiefile`. Default file permissions for the
cookie are "owner" (i.e. user read/writeable) via default application-wide file
umask of `0077`, but these can be overridden with the `-rpccookieperms` option.

This allows for running `btxd` without having to do any manual configuration.

`conf`, `pid`, and `wallet` accept relative paths which are interpreted as
relative to the data directory. `wallet` *only* supports relative paths.

To generate an example configuration file that describes the configuration settings,
see [contrib/devtools/README.md](../contrib/devtools/README.md#gen-btx-node-confsh).

Paths
---------------------------------

### Linux

The systemd, OpenRC and Upstart templates use these paths by default.

    Binary:              /usr/bin/btxd
    Configuration file:  /etc/btx/btx.conf
    Data directory:      /var/lib/btxd
    PID file:            /run/btxd/btxd.pid (OpenRC and systemd) or
                         /var/run/btxd/btxd.pid (Upstart)
    Debug log file:      /var/log/btxd/debug.log (OpenRC)

OpenRC uses `/var/lib/btx/.btx` if that directory already exists and no
`BTXD_DATADIR` override is set. The CentOS SysV script sets its lock file to
`/var/lock/subsys/btxd` and leaves data and configuration paths to the daemon
or its configured options.

The PID directory (if applicable) and data directory should both be owned by the
service user and group. It is advised for security reasons to make the
configuration file and data directory only readable by the service user and
group. Access to `btx-cli` and other RPC clients can then be
controlled by group membership.

NOTE: When using the systemd .service file, the creation of the aforementioned
directories and the setting of their permissions is automatically handled by
systemd. Directories are given a permission of 710, giving the btx group
access to files under it _if_ the files themselves give permission to the
btx group to do so. This does not allow
for the listing of files under the directory.

NOTE: It is not currently possible to override `datadir` in
`/etc/btx/btx.conf` with the current systemd, OpenRC, and Upstart init
files out-of-the-box. This is because the command line options specified in the
init files take precedence over the configurations in
`/etc/btx/btx.conf`. However, some init systems have their own
configuration mechanisms that would allow for overriding the command line
options specified in the init files (e.g. setting `BTXD_DATADIR` for
OpenRC).

### macOS

    Binary:              /usr/local/bin/btxd
    Configuration file:  ~/Library/Application Support/BTX/btx.conf
    Data directory:      ~/Library/Application Support/BTX
    Lock file:           ~/Library/Application Support/BTX/.lock

Installing Service Configuration
-----------------------------------

### systemd

For a local installation, copy `contrib/init/btxd.service` to
`/etc/systemd/system/btxd.service`. Ensure the daemon is installed at
`/usr/bin/btxd` and provide its configuration at `/etc/btx/btx.conf`.

Run `systemctl daemon-reload`, then `systemctl start btxd`. To start the
same service on boot, run `systemctl enable btxd`.

`contrib/init/btxd.service` sets `TimeoutStopSec=3600` so a graceful stop can
finish shielded seal and any in-flight chainstate CompactFull (live archive
nodes use a 1 hour stop timeout). Do not leave this at 600s on fresh installs.

`contrib/init/btx-miner@.service` is a miner worker template with
`BindsTo=btxd.service` and `After=btxd.service`. Live GPU signers that run as
a user unit (`systemctl --user start btx-miner@1`) should drop in the same
`BindsTo=btxd.service` against the user-level `btxd.service`.

### OpenRC

Install `contrib/init/btxd.openrc` as the executable `/etc/init.d/btxd`
and `contrib/init/btxd.openrcconf` as `/etc/conf.d/btxd`. Start it with
`/etc/init.d/btxd start` and enable it at boot with `rc-update add btxd`.

### Upstart

Copy `contrib/init/btxd.conf` to `/etc/init/btxd.conf`. This job requires an explicit
`rpcpassword=` entry in `/etc/btx/btx.conf` and starts the daemon with
`-disablewallet`. Run `service btxd start` to start it now. The job also
starts on runlevels 2 through 5.

NOTE: This script is incompatible with CentOS 5 and Amazon Linux 2014 as they
use old versions of Upstart and do not supply the start-stop-daemon utility.

### CentOS

Install `contrib/init/btxd.init` as the executable `/etc/init.d/btxd`,
then run `service btxd start`. To override the daemon path or arguments,
set `BTXD_BIN` or `BTXD_OPTS` in `/etc/sysconfig/btxd`. The default daemon
argument is `-disablewallet`. The script passes `DAEMONOPTS` to the CentOS
`daemon` helper.

### macOS

Copy `contrib/init/org.btx.btxd.plist` to `~/Library/LaunchAgents/`. The
agent runs `/usr/local/bin/btxd` as the current user at login. To load
it in the current login session, run
`launchctl load ~/Library/LaunchAgents/org.btx.btxd.plist`.

Auto-respawn
-----------------------------------

Auto respawning is currently only configured for Upstart and systemd.
Reasonable defaults have been chosen but YMMV.
