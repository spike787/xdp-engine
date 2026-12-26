# Installing

There are three ways to install, and all of them lead to `sudo xdp-engine setup`:

| Way | For |
|---|---|
| `get.sh` | Fedora 44 and 45, Ubuntu 22.04, 24.04 and 26.04, Debian 12 and 13 (x86_64), once a release is published |
| The package files from a release | the same systems, if you would rather check a download yourself |
| `make` and `sudo ./install.sh` | any Linux 5.12 or newer with the build dependencies ([development](development.md)) |

Every way puts the same files in the same places:

- `/opt/xdp-engine`: the programs, the dashboard and the nginx snippet;
- `/etc/xdp-engine`: settings;
- `/var/lib/xdp-engine`: data.

Each way also creates the same users and groups. So you can switch
between ways: remove one install (keeping its settings), then install the
other.

## One command

```bash
curl -fsSL https://github.com/spike787/xdp-engine/releases/latest/download/get.sh | sudo bash
```

`get.sh` does four things:

1. It reads `/etc/os-release` and finds the package for your system in the latest release.
2. It checks the download against the release's `SHA256SUMS`.
3. If the GitHub CLI is installed and signed in, it also checks that the release workflow built the file.
4. It installs the package with `dnf` or `apt`.

Options: `... | sudo bash -s -- --setup` also runs `xdp-engine setup`,
which asks its questions on the terminal (`--setup --yes` accepts its plan
unasked, for scripts; with no terminal and no `--yes`, it only installs);
`--version 2.0.3` picks a given release.

## Checking a download yourself

Each release has the packages, `SHA256SUMS`, and a signed build record
for every file. The record is a GitHub artifact attestation, signed
through Sigstore with the identity of the release workflow run. No key is
kept anywhere: a file checks out only if that workflow, in this
repository, built it from the tagged commit.

```bash
sha256sum --check --ignore-missing SHA256SUMS
gh attestation verify xdp-engine_2.0.3-1.ubuntu24.04_amd64.deb --repo spike787/xdp-engine
sudo apt install ./xdp-engine_2.0.3-1.ubuntu24.04_amd64.deb      # or: sudo dnf install ./xdp-engine-2.0.3-1.fc45.x86_64.rpm
```

The package doesn't start anything. Installing it only:

- creates the users, the data folder and `/etc/xdp-engine/xdp-engine.env` (with new random tokens);
- loads the SELinux rule that lets nginx reach the engine, if SELinux is on.

## `xdp-engine setup`

```
sudo xdp-engine setup [--yes] [--dry-run] [--no-nginx] [--iface IFACE]
```

Setup first looks at the host and prints what it found:

- **Interface:** the default route's interface, and whether its driver runs XDP natively. Otherwise the kernel uses generic XDP: slower, but still ahead of the firewall.
- **Kernel:** whether it can run the XDP program (`bouncer-xdp check`). If not, blocks go into nftables (`xdp-engine-nft`) instead.
- **SSH:** whether sshd is installed, and where it logs: `/var/log/secure`, `/var/log/auth.log` or the journal.
- **Web:** nginx's access log (from `nginx -T`), or Apache's. Only one log is read; setup names the others it saw.
- **Inline check:** how many of nginx's `server { }` blocks are missing it. Blocks inside `stream { }` and `mail { }` are not web servers and are skipped.
- **DNS:** dnsmasq's query log, if it logs queries to a file.
- **Settings:** the new `ENGINE_ARGS`. Setup changes only `--auth-log`, `--access-log`, `--dns-log` and `--no-xdp`. Your other options, `--enforce` included, are kept.

Then, after you say yes, it does three things:

1. It writes the settings. The previous file is kept as `xdp-engine.env.before-setup`.
2. It starts and enables the services: `xdp-engine-api`, one bouncer and `xdp-engine`.
3. After asking, it adds one line to each nginx server block that lacks it:
   ```
   include /opt/xdp-engine/nginx/xdp-engine.conf;  # added by xdp-engine setup
   ```

Every nginx file it changes is copied first to
`/var/lib/xdp-engine/nginx-backup/<time>/`. The copies don't go beside the
files, because nginx often includes a whole folder (`sites-enabled/*`)
and would load them too. If `nginx -t` then fails, every file is put
back and the error is shown. A block with its own `auth_request` is left
alone. So is a block whose `{` isn't the last thing on its line: setup
names it so you can add the line by hand.

Running setup again is safe. A new mode starts as detect: alerts only.

`--yes` answers every question with yes (for scripts). `--no-nginx`
leaves nginx alone. `--dry-run` prints the plan and changes nothing.

### `xdp-engine nginx on|off`

`on` adds the inline check to every server block that lacks it, the same
way setup does. `off` removes every include of the snippet, whether setup
added it or you did, then reloads nginx. Removing the package or running
`uninstall.sh` runs `off` before the snippet is deleted, so nginx can
still reload afterwards.

### `xdp-engine status`

Shows:

- which services run;
- the mode;
- each log and whether it is being read (`engine-cli inputs`);
- the dashboard's address.

## Upgrading and removing

| | Upgrade | Remove (keeps data and settings) | Remove everything |
|---|---|---|---|
| RPM | `sudo dnf upgrade ./new.rpm` | `sudo dnf remove xdp-engine` | then `sudo rm -rf /etc/xdp-engine /var/lib/xdp-engine` and `sudo userdel` the three users |
| deb | `sudo apt install ./new.deb` | `sudo apt remove xdp-engine` | `sudo apt purge xdp-engine` |
| source | `git pull`, `make`, `sudo ./install.sh` | `sudo ./uninstall.sh` | `sudo ./uninstall.sh --purge` |

A package upgrade restarts the services that were running. `install.sh`
doesn't restart anything; it prints the command that does.

Settings you edited are kept:

- RPM keeps your file and puts the new default beside it as `.rpmnew`;
- dpkg asks what to do;
- `install.sh` keeps your file and puts the new default beside it as `.new`.

Removing does four things before the files go:

1. It stops the services.
2. It detaches the XDP program and removes its pinned maps.
3. It removes the nftables table.
4. It takes the inline check out of nginx.

## Building the packages

```bash
packaging/build-rpm.sh --deps && packaging/build-rpm.sh     # Fedora: build/packages/*.rpm
packaging/build-deb.sh --deps && packaging/build-deb.sh     # Debian, Ubuntu: build/packages/*.deb
```

Each distribution gets its own build, linked against its own libraries.
The deb version carries the distribution's name (`2.0.3-1~ubuntu24.04`;
the file is named with a `.` there, `xdp-engine_2.0.3-1.ubuntu24.04_amd64.deb`,
since GitHub doesn't keep `~` in file names);
the RPM's carries the Fedora release (`2.0.3-1.fc45`). On Ubuntu 22.04 the
system libbpf is older than 1.0, so the build links in the pinned copy
([ADR-0018](adr/0018-portable-build.md)).

The packages are built with the distribution's hardening flags. On Fedora
that is `%{optflags}` and `%{build_ldflags}`; on Debian and Ubuntu it is
`hardening=+all`. Both reach the build through `make EXTRA_CXXFLAGS=...
LDFLAGS=...`.

CI (`.github/workflows/packages.yml`) builds every package on every pull
request, then:

- takes each one through install, reinstall, remove and purge (`tests/package_test.sh`);
- installs the Ubuntu 24.04 package on a machine with systemd and nginx, runs `xdp-engine setup --yes`, and checks the inline check (`tests/integration/package_e2e.sh`):
  - in detect mode, an SQL injection still gets through (and is recorded);
  - in enforce mode, it is refused with 403;
  - after the purge, nginx is clean.

## Making a release

1. Set `VERSION` to the new version.
2. Merge.
3. Push the tag `vX.Y.Z`.

`.github/workflows/release.yml` then:

- checks the tag against `VERSION`;
- builds and tests every package (the same jobs as above);
- writes `SHA256SUMS`;
- records the signed build provenance;
- publishes the release with `get.sh` attached.

### Fedora COPR

A COPR repository lets Fedora users install and upgrade with
`dnf copr enable spike787/xdp-engine` and `dnf install xdp-engine`. COPR
signs the packages with the project's own key. Setting it up needs a
Fedora account:

1. Create a project at copr.fedorainfracloud.org.
2. Add a package with source type "SCM", clone URL
   `https://github.com/spike787/xdp-engine`, and build method `make_srpm`.
   It runs `.copr/Makefile`, which builds the source RPM with
   `packaging/build-rpm.sh --srpm`.
3. Pick the chroots `fedora-44-x86_64` and `fedora-45-x86_64`.
