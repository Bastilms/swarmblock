English | [Deutsch](README.de.md)

# Packaging

The version is in one place: `packaging/VERSION` (MAJOR.MINOR.PATCH). Release tags are `v<VERSION>`; the build,
the packages and the publish step refuse a tag that does not match it. Each program prints it with `version`,
`--version` or `-version`; every build sets it with `-ldflags "-X main.version=<VERSION>"`.

## Files

- `docker-compose.yml`: master with the keystore passphrase as a Docker secret (`passphrase_file`); the admin API
  only on loopback. Web panel in two variants:
  - A (recommended): the master serves the panel itself. Image `swarmblock-master:panel` (target `master-panel`,
    panel under `/usr/share/swarmblock/panel`), `MASTER_IMAGE=swarmblock-master:panel docker compose up`.
  - B: static nginx panel as service `panel` (profile `nginx-panel`, port 8080 on loopback only); put a TLS
    reverse proxy in front of it.
- `systemd/swarmblock-master.service`: hardened unit (own user `swarmblock-master`, `StateDirectory`, `ProtectSystem=strict`, empty
  capability bounding set, `SystemCallFilter=@system-service`). The passphrase comes from `LoadCredential`. The
  configuration does not expand `$CREDENTIALS_DIRECTORY`, so `master.toml` must contain the fixed path
  `passphrase_file = "/run/credentials/swarmblock-master.service/keystore_passphrase"`. Adjust it if the unit is renamed.
- `systemd/swarmblock-client.service`, `swarmblock-enforcer.service`, `swarmblock-docker-reader.service`: units of the
  client package (see below).
- `examples/client.toml`, `examples/enforcer.toml`: configuration templates. The packages ship them only as documentation.
- `sysusers.d/swarmblock.conf`, `tmpfiles.d/swarmblock.conf`: users and directories for client, enforcer and bouncer
  (also `swarmblock-master` for the master). Installation:
  ```sh
  sudo install -m 0644 packaging/sysusers.d/swarmblock.conf /usr/lib/sysusers.d/swarmblock.conf
  sudo install -m 0644 packaging/tmpfiles.d/swarmblock.conf /usr/lib/tmpfiles.d/swarmblock.conf
  sudo systemd-sysusers swarmblock.conf && sudo systemd-tmpfiles --create swarmblock.conf
  ```
  Users: `swarmblock` (client daemon, group `swarmblock`), `swarmblock-enforcer` (member of group `swarmblock`, socket
  0660 in `/run/swarmblock` 0750), `swarmblock-bouncer`, `swarmblock-docker` (Docker reader, `swarmblock-docker-reader.service`).
  The reader gets the group `docker` at runtime through `SupplementaryGroups=docker`, only while it runs; the package
  adds no permanent membership. Docker must be installed (group `docker` exists) before the reader is started.
  tmpfiles creates `/etc/swarmblock` (root 0755), `master.pub` (root:root 0644), `/var/lib/swarmblock` and
  `/var/lib/swarmblock/keys` (service user 0700), `/var/lib/swarmblock-enforcer` (enforcer user 0700) and
  `/var/lib/swarmblock-bouncer`. `swarmblock-client enroll`, run as root, hands `state_dir` over to `service_user`
  from `client.toml` (default `swarmblock`, changeable with `--owner`); keys stay 0600, directories 0700.
  `master.pub` stays root-owned; otherwise the enforcer rejects it.
- `check-migrations.sh`: ADR-0020 check. Every migration of the newest release tag must exist unchanged in the
  working tree; new files are allowed. Without a release tag that contains `internal/store/migrations` it passes.
  Run by `make migrations`.
- `client/`: client packages (below). `docker/` (in the repository root): container images.

## Client packages (`.deb` and `.rpm`)

The client daemon (`swarmblock-client`, from `cmd/swarmblock-client`) is packaged for x86_64 and aarch64 as
`swarmblock-client` in both formats. The binary is static (`CGO_ENABLED=0`, cross-compiled with `GOOS`/`GOARCH`), so
the packages need no C library and have no glibc floor. The package installs:

- `/usr/bin/swarmblock-client`,
- the units `swarmblock-client.service`, `swarmblock-enforcer.service` and `swarmblock-docker-reader.service`
  in `/usr/lib/systemd/system/`,
- `/usr/lib/sysusers.d/swarmblock.conf` and `/usr/lib/tmpfiles.d/swarmblock.conf` (from `client/sysusers.conf` and
  `client/tmpfiles.conf`: only the client's users and paths, not those of the master or the bouncer),
- example configurations and the license files in `/usr/share/doc/swarmblock-client/`.

The admin CLI `swarmblockctl` (from `cmd/swarmblockctl`) has its own packages, `swarmblockctl` in both formats, for
the same architectures. It is a static binary without dependencies, so it installs alone on an admin workstation
without the client, and next to `swarmblock-client`. It installs only `/usr/bin/swarmblockctl` and the license files in
`/usr/share/doc/swarmblockctl/`: no service, no user, no configuration and no maintainer script. Its metadata (version,
release, maintainer, homepage, license) is the same as the client's. The packages are
available from `v0.2.1`.

It does not install a live `/etc/swarmblock/client.toml` or `enforcer.toml`. The install script creates the users
(`systemd-sysusers`) and directories (`systemd-tmpfiles`) and runs `daemon-reload`. It enables and starts no service.
Upgrades restart only services that are already running (`try-restart`). Removal stops and disables the services and
keeps `/etc/swarmblock`, the state directories `/var/lib/swarmblock*` and the users, because they hold the keys.

Dependencies, declared in `packaging/client/nfpm.yaml`: `systemd` (for `systemd-sysusers`, `systemd-tmpfiles`,
`systemctl`) in both formats; `nftables` is recommended in both formats (the default enforcer backend). The
iptables/ipset and ufw backends need further tools and are not declared; see `docs/en/CLIENT.md`, section `enforcer.toml`.

### Files in `client/`

- `build.sh <x86_64|aarch64|darwin> [output-dir]`: builds the static binaries of `swarmblock-client` and `swarmblockctl`
  (`go build -trimpath -ldflags "-s -w -X main.version=<VERSION>"`) and then the `.deb` and the `.rpm` of each, four files
  in all, with nfpm. With `darwin` it builds only `swarmblockctl` for macOS, as plain static files without a package:
  `swarmblockctl_<VERSION>_darwin_arm64` and `swarmblockctl_<VERSION>_darwin_amd64` (`CGO_ENABLED=0`; not signed, not
  notarised).
  nfpm is pinned (`NFPM_VERSION` in `build.sh`) and runs as
  `go run github.com/goreleaser/nfpm/v2/cmd/nfpm@<version>`, so it does not enter `go.mod`. The configurations are
  `client/nfpm.yaml` and `ctl/nfpm.yaml`. The placeholders are filled in by the script, because nfpm does not expand
  environment variables. Default output: `dist/client-packages/` (git-ignored). If `RELEASE_TAG` is set, it must equal
  `v<packaging/VERSION>`.
- `install-tools.sh`: installs `rpm`, `rpm2cpio` and `cpio` for the static checks. Nothing else is needed to build.
- `test-packages.sh <dist-dir> <arch>`: static checks of both packages: control and header metadata, exact file list,
  nothing below `/etc` in the packages, the binary is static (no interpreter, no `NEEDED` library), ELF machine type,
  the same binary (MD5) in `.deb` and `.rpm`, and the same maintainer, homepage, version and license in both packages.
  The rpm must not require `group(docker)` or a shared C library. `swarmblockctl` has no dependencies at all.
  With `darwin` it checks the two macOS binaries: 64-bit Mach-O for the right CPU, built for darwin with
  `CGO_ENABLED=0`, and the version string inside. The check runs on Linux; no macOS binary is executed.
- `test-install.sh <dist-dir> <arch>`: install tests with the Docker CLI only. `.deb` in `debian:12-slim`,
  `debian:13-slim`, `ubuntu:24.04` and `ubuntu:26.04`; `.rpm` in `rockylinux:9`. Per system three containers run at
  the same time: client and `swarmblockctl` together with the group `docker`, the same without it, and `swarmblockctl`
  alone. They check users, groups, directories and modes, the units, the examples, the absence of live configuration,
  the usage exit status (2, no arguments), `swarmblockctl --help` (exit 0), reinstall, and removal. The config and
  state markers must survive removal. No test needs a running systemd. Only packages of the host architecture run
  (aarch64 on an aarch64 host; x86_64 is skipped there).
- `publish.sh <dist-dir>`: uploads the eight packages and attaches them, with the two macOS binaries and `SHA256SUMS`,
  to the release (see below).
- `scripts/postinst`, `scripts/prerm`, `scripts/postrm`: maintainer scripts. They serve as Debian maintainer scripts
  and as RPM scriptlets (both argument conventions are handled).
- `sysusers.conf`, `tmpfiles.conf`: the client's users, groups and directories (installed under the names above).
- `tests/deb-install.sh`, `tests/rpm-install.sh`: run inside the test containers.
- `tests/publish-mock-test.sh`, `tests/mock_forgejo.py`: test of `publish.sh` against a local mock (no real server).
- `tests/repo-test.sh`: the repository test (below). `tests/guest.sh` and `tests/repo-api.sh` are its helpers; they run
  inside the guests and the publish container.

### Local build and test (in containers)

Nothing is installed on the host beyond Docker. The Makefile runs the build in `golang:1.27.5-trixie` (the image
tag of the Makefile variable `GO_IMAGE`):

```sh
make client-packages                # .deb and .rpm of swarmblock-client and swarmblockctl, x86_64 and aarch64, and the macOS binaries of swarmblockctl, into dist/client-packages/
make client-packages-test           # static checks for both architectures and the macOS binaries
make client-packages-install-test   # install tests in containers (aarch64 on an aarch64 host)
make client-publish-test            # publish.sh against the local mock
make client-packages-repo-test      # repository test with a real Forgejo and systemd guests (several minutes)
```

`dist/client-packages/` is git-ignored. Older builds in it are ignored by the tests, which select the files of
`packaging/VERSION`.

### Woodpecker pipeline

File: `.woodpecker/client-packages.yml` (Woodpecker 3.x syntax). The steps call the scripts above and nothing else:

| Step | Runs on | Purpose |
|---|---|---|
| `build-x86_64` | `golang:1.27.5-trixie`, pinned by digest | `build.sh x86_64`: binary and packages |
| `build-aarch64` | same | `build.sh aarch64` |
| `build-macos` | same | `build.sh darwin`: the two macOS binaries of `swarmblockctl` |
| `test-packages` | same | `install-tools.sh`, static checks for both architectures and the macOS binaries |
| `publish` | `alpine:3.22`, pinned by digest | `publish.sh`; only for `event: tag` with `ref: refs/tags/v*` |

Triggers: a push to branch `go` or `dev` builds and tests only. A tag `v*` builds, tests and publishes. Pull
requests never run the pipeline (no `pull_request` event in the workflow `when`).

The pipeline uses Woodpecker built-in variables: `CI_FORGE_URL`, `CI_REPO_OWNER`, `CI_REPO_NAME` and
`CI_COMMIT_TAG`. No server, owner or repository is hardcoded.

`publish.sh` works in two phases.

Phase 1 is a check and uploads nothing:

1. Each `.deb` and `.rpm` is looked up in its registry: `GET /api/packages/<owner>/debian/pool/stable/main/<file>`
   and `GET /api/packages/<owner>/rpm/package/<name>/<version>-1/<arch>`, `<name>` being `swarmblock-client` or
   `swarmblockctl` (routes from the Forgejo source,
   not from the user docs). Missing files are queued for upload; existing files are downloaded and their SHA-256 is
   compared with the local file.
2. The release for the tag is looked up (`GET /api/v1/repos/<owner>/<repo>/releases/tags/<tag>`). Its assets are
   compared the same way; each asset is downloaded from its `browser_download_url`, and only if that URL starts with
   `CI_FORGE_URL`.

If any existing file differs from the local build, the script stops, names the file, and uploads nothing. Builds are
not bit-identical, so a re-run after a partial failure must not attach new bytes next to old ones.

Phase 2 uploads and attaches what is missing:

3. The `.deb` files to `PUT /api/packages/<owner>/debian/pool/stable/main/upload`.
4. The `.rpm` files to `PUT /api/packages/<owner>/rpm/upload` (no RPM group).
5. The release, if it does not exist yet (`POST /api/v1/repos/<owner>/<repo>/releases`).
6. The eight packages, the two macOS binaries and `SHA256SUMS` as release assets (`POST .../releases/<id>/assets?name=...`).
   The macOS binaries are not in a registry.

Re-runs with identical files skip everything ("identical SHA-256") and create no duplicates. A failed request (4xx or
5xx) stops the script with the HTTP status. A 409 during an upload means that a file appeared during the run and was
not compared; the script stops and says so.

Security: `CI_FORGE_URL` must be `https://`. `http://` is accepted only for `127.0.0.1` and `localhost` (used by the
mock test). curl never follows redirects, so the token is never sent to a redirect target. The tag must be
`v<MAJOR>.<MINOR>.<PATCH>` (digits and dots only; pre-releases are refused) and must equal `packaging/VERSION`; the
token must not contain control characters. Both are checked before any request.

### Repository test

`make client-packages-repo-test` (`tests/repo-test.sh`) tests the way users get the packages, in Docker only:

1. It builds `packaging/VERSION` and a test-only next patch version from a copy of the tree.
2. It starts Forgejo 15.0.14 (pinned image, SQLite) on an internal Docker network, behind a TLS front that answers for
   `git.ar21.de` with a test CA. It creates a test owner `sebleh` and the repository `swarmblock`, both only in that
   Forgejo. Nothing is sent to git.ar21.de or any other outside service.
3. It publishes the version of the tree with `publish.sh`, in the alpine image of the pipeline.
4. It starts Debian 12, Ubuntu 24.04 and Rocky Linux 9 guests (systemd as PID 1). Each guest trusts the test CA and
   maps `git.ar21.de` to the TLS front. The commands are taken from the English guide (`docs/en/CLIENT.md`, section "Set up the package repository") at
   run time, so the test runs what the guide prints. The German guide must print the same commands; the test checks that.
5. Per guest: a changed signed index (`InRelease`), a changed `Packages` index and a changed `.deb` (apt), or a changed
   `repomd.xml` and a changed `.rpm` (dnf) are refused; the install gives the expected users, groups, directories,
   units and no enabled service; the configuration from the examples and one running service (see the note below); the
   upgrade to 0.3.0 with the commands of the test restarts the running service and nothing else; removal and, on Debian and
   Ubuntu, purge keep the configuration, the state and the users.

Not covered: the private registry with a token and the own CA of appendix C of `docs/en/SETUP.md` (the CA steps are the ones the test uses for
its own CA; the token steps are not run), x86_64 packages at run time, and a real master. The enforcer does not start
without an enrolled client; the test replaces only its `ExecStart` with a drop-in (`sleep infinity`), so that the
package's `try-restart` can be observed. The real enforcer start is not tested here.

Verified with the test: the lookup routes of the Debian pool and the RPM package route return the registry's own
package (a second run skips identical files), uploads, release creation and the asset attachment work, and an existing
release is reused. Not verified: the 409 path of a file that appears during a run.

### Secret and permissions

Create this secret in Woodpecker for the repository, and allow the events `tag` and `push` for it (the `push` event
is needed for the image pushes to `dev`, see "Container images" below):

- Name: `forgejo_token`. Used in the `publish` step, as `FORGEJO_TOKEN`, as an `Authorization: token` header read from
  a curl config on stdin. It is never printed and never on a command line. The image push steps use it as the
  registry password.
- Forgejo: a personal access token of a user with write access to the repository. Scopes needed: `write:package` and
  `read:package` (package registries), `write:repository` and `read:repository` (releases and tags). Use a dedicated account or a token that can be
  revoked, and do not reuse a personal login token.

The publish step runs `publish.sh` from the tagged commit. Whoever may push a `v*` tag can therefore make that step run
any script in the repository and use the token. Protect this:

- Forgejo: protect the tag pattern `v*` (repository settings, protected tags) so that only trusted users can create or
  change such tags.
- Everyone with write access to the repository can get the token: a pushed branch may contain a changed pipeline that asks
  for the secret. Give write access only to people you trust with the token.
- Woodpecker: limit the secret `forgejo_token` to the events `tag` and `push`. Leave its image filter empty: the step
  `publish` runs commands and is not a plugin, so a filter would keep the secret from it.
- Use a token of a dedicated user that has only package write and repository write access, with no other rights and no
  admin rights, and rotate it when people leave the team.

Woodpecker settings: x86_64 runners with a Docker backend. The client-packages pipeline does not need privileged mode or
the Docker socket: the container install tests (`test-install.sh`) are not run in CI and are done locally with
`make client-packages-install-test`. (The image pipeline does need privileged mode, see "Container images".)

## Container images

Dockerfile: `docker/master.Dockerfile` (build context: repository root). Stages:

- `build`: `golang:1.27.5-trixie` on `$BUILDPLATFORM`, cross-compiles `swarmblock-master` for `$TARGETOS`/`$TARGETARCH`
  with `CGO_ENABLED=0`. The state directory `/var/lib/swarmblock` is created with mode 0700.
- `panel-build`: `node:22-bookworm` builds `web/` into `web/dist`.
- `master-base` (distroless `static-debian12:nonroot`, no shell, UID 65532, read-only capable; state in the volume
  `/var/lib/swarmblock`), `master-panel` (adds the panel under `/usr/share/swarmblock/panel`), `master` (default target),
- `panel`: `nginxinc/nginx-unprivileged:1.28-bookworm` serves the panel on port 8080.

Bouncer image: `docker/bouncer.Dockerfile`, target `bouncer`. The `build` stage cross-compiles `swarmblock-bouncer` the same
way (`CGO_ENABLED=0`); the state directory `/var/lib/swarmblock-bouncer` is created with mode 0700 and belongs to UID 65532.
The configuration is not in the image: mount it at `/etc/swarmblock/bouncer.toml` (see `packaging/examples/bouncer.toml`).
Ports: 8443 pull endpoint, 8444 agent endpoint, 8445 agent enrollment; the metrics stay on loopback.

Local build: `make images` builds for the Docker host platform (`IMAGE_PLATFORM`) with `BUILDX` (default
`docker buildx`) and loads the images as `swarmblock-master:latest`, `swarmblock-master:panel`, `swarmblock-panel:latest` and `swarmblock-bouncer:latest`
(`IMAGE_NS` changes the prefix). Both architectures are built by Woodpecker.

File: `.woodpecker/docker-images.yml`. It builds the images and pushes them to the Forgejo container registry
`git.ar21.de/sebleh/`:

| Image | Target | Tags on push to `dev` | Tags on tag `v<version>` |
|---|---|---|---|
| `swarmblock-master` | `master` | `dev` | `<version>`, `latest` |
| `swarmblock-master` | `master-panel` | `dev-panel` | `<version>-panel`, `panel` |
| `swarmblock-panel` | `panel` (nginx) | `dev` | `<version>`, `latest` |
| `swarmblock-bouncer` | `bouncer` | `dev` | `<version>`, `latest` |

`<version>` is the tag without the `v`. The tag must be `v<MAJOR>.<MINOR>.<PATCH>` (no pre-release, as for the client
packages). The step `prepare-tags` checks it before anything else; the push steps read the checked tags from files
(plugin setting `tags_file`), so the tag is never written into a setting.

Triggers:

- A tag `v*` pushes the release tags (and the `-panel` variants of the master).
- A push to branch `dev` pushes the `dev` tags.
- Pushes to other branches (among them `go`) only build (`dry_run`). Pull requests never run this pipeline. These steps
  have no registry login and no secret.

Platforms: `linux/amd64,linux/arm64` (one `variables` entry, `&platform`). The build stages run on the build platform
and cross-compile, so no QEMU emulation is needed.

Builder: the official plugin `woodpeckerci/plugin-docker-buildx`, without a version, so that it matches the entry in the
server's list of privileged plugins (below).

What the operator must configure:

- The secret `forgejo_token` must also be allowed for the event `push`, because dev pushes need it (see "Secret and
  permissions" above).
- The token needs `write:package`.
- Protect the branch `dev` and the tags `v*` in Forgejo. Whoever can push to them can publish images under the owner's account.
- The plugin needs privileged mode (it starts `dockerd`). A server admin allows it once for all repositories in the list
  `WOODPECKER_PLUGINS_PRIVILEGED`, with the entry `woodpeckerci/plugin-docker-buildx`. The entry must match the image in the
  pipeline. The repository does not have to be trusted. Build-only runs are privileged too, so only trusted users
  should be allowed to push branches.

## Checks before a release

Woodpecker is the only CI and builds the packages and images. The checks of the code run locally in containers:

- `make check` (`gofmt`, `go vet`, `go test`), `make race`, `make test-root`, `make vuln`, `make web`, `make migrations`,
  `make bouncer-cross` (FreeBSD and Windows), `make lint-ci`.
- The kernel tests of the enforcer skip unless `SWARMBLOCK_NFT_TEST=1` (nftables) or `SWARMBLOCK_IPSET_TEST=1` (iptables and
  ipset) is set. They need `NET_ADMIN` and the firewall tools.

## Notes and limits

- The group `docker` is not declared in `sysusers.d`, and no membership of `swarmblock-docker` in it is made
  permanent. The RPM builder turns every `m` line into a hard `Requires` on the group, which would block installs on
  hosts without Docker. The Docker socket is root-equivalent, so only the running reader gets the group, through
  `SupplementaryGroups=docker` in its unit. Docker must be installed before the reader is started; if the group does
  not exist, systemd fails the unit start (status 216/GROUP). The post-installation script neither adds a membership
  nor warns about a missing group. The users and directories are created in every case.
- The `.rpm` files are not signed (no `rpmsign` step). Forgejo's generated repo file (`/api/packages/<owner>/rpm.repo`)
  sets `gpgcheck=1`, which makes dnf refuse these packages. The dnf steps in `docs/en/CLIENT.md`, section "Rocky, Alma, RHEL 9 (dnf)", therefore set
  `gpgcheck=0` and `repo_gpgcheck=1` and use the same `baseurl` and `gpgkey` as the generated file. Not yet tested: the
  metadata signature check with a published package. Never switch off both checks at once.
- nfpm writes only the dependencies declared in `nfpm.yaml`; no automatic detection runs on the build host.
- `sysusers.d/swarmblock.conf` also contains the users of the remote bouncer (`swarmblock-bouncer`) and the docker
  reader. A later separate bouncer package would ship the same file, which would conflict. Split the file only then.
- The compose file and the master examples refer to admin settings (`admin_listen`, `admin_panel_dir`, ...) that the
  Go master configuration does not read yet. Check them when the admin configuration of the Go master is built.
- The pull endpoint of the remote bouncer uses an ordinary PEM certificate (`cert_file`, `key_file`), because consumers such
  as curl, nginx or Traefik cannot verify ML-DSA-65 certificates. Its key exchange is `X25519MLKEM768` only and TLS 1.3 is the
  only version, with no classical fallback. This is the documented exception to the ML-DSA-65 rule for own paths (ADR-0028).
- The bouncer agent derives the default gateways itself from the host's routing table; `never_block` needs only the other
  addresses.
- On Windows the bouncer agent runs in one process (fetch and apply together), because the privilege separation needs peer
  credentials, which Windows does not provide.
