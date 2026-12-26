# The command line

MyMule runs as a background daemon that you control with short commands,
and `mymule top` shows everything live, full screen. The web interface
does the same from a browser; the command line is handy over SSH, in
scripts, or when you prefer a terminal.

![mymule top: live view of downloads, uploads and shared files](top-demo.png)

<sub>`mymule top` with demo data (`mymule top -demo`).</sub>

## Quick start

```sh
mymule servers update        # fetch a server list
mymule start                 # start the engine in the background
mymule search -links ubuntu  # search; -links prints ed2k:// links
mymule add "ed2k://|file|...|/"
mymule top                   # live view (q to quit)
mymule priority <name> high  # high, normal or low: who gets sources first
mymule preview <name> on     # start and end first, then in order (watch it while it downloads)
mymule doctor                # what keeps MyMule from working well, and how to fix it
mymule stop
```

Quote ed2k links: they contain `|`, which shells treat as a pipe.

Run `mymule help` for every command and `mymule <command> -h` for its flags.

The daemon also fetches a server list by itself when it knows none, so
`servers update` is only needed to refresh it.

`mymule top` is a live full-screen view: downloads, uploads, shared files
and the state of the servers and Kad. You can search, pick what to
download and pause, resume or cancel downloads without leaving it.

`mymule doctor` looks for what keeps MyMule from working well (folders,
free space, risky settings, ports, HighID, Kad) and says how to fix each
thing it finds, and whether a newer MyMule is out, with how to update it
the way it was installed (zip, Docker, Homebrew or Scoop). It also runs
when `mymule.conf` has an error, and says which line.

## Backups

```sh
mymule backup                       # asks for a password, writes mymule-backup-DATE.mymule-backup
mymule backup -o /mnt/nas/mymule.mymule-backup
mymule restore mymule-backup-2026-12-01.mymule-backup   # with MyMule stopped
```

A backup holds the settings (`mymule.conf`), your identity on the network
(user hash, key, Kad ID, ed3k key), credits, statistics, the wish list, ratings, the
library and the servers; not partial downloads, the poster cache or the
log. It is encrypted and authenticated with the password you give
(AES-256-GCM, the key derived from it with PBKDF2): without the password
it can be neither read nor changed, and a changed backup is refused. The
password is not kept anywhere; lose it and the backup is useless. For
scripts, put it in `MYMULE_BACKUP_PASSWORD`.

`mymule restore` restores all of it, `mymule.conf` included, so it is the
way to move MyMule to another computer: install MyMule there, restore,
check that the folders in `mymule.conf` exist there, then start it. The
web interface (Settings) makes and restores backups too, but a restore
there keeps who can reach MyMule, its key and the allowed folders as they
are (see WEBUI.md).

## Every command

```

```

Command-line flags (`-port`, `-server`, `-o`...) override `mymule.conf`
for one run; see [Configuration](CONFIG.md).

To run MyMule as a service (systemd, OpenRC, a NAS scheduler), use
`mymule daemon`: see [Running on a server or NAS](INSTALL.md#running-on-a-server-or-nas).
