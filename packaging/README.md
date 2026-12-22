English | [Deutsch](README.de.md)

# Packaging

- `docker-compose.yml`: Master (keystore passphrase via Docker secret, `passphrase_file`); admin API only on loopback. Web panel in two variants:
  - A (recommended): The master serves the panel itself. Image `swarmblock-master:panel` (target `master-panel`, panel under `/usr/share/swarmblock/panel`), `MASTER_IMAGE=swarmblock-master:panel docker compose up`. In `master.toml`: `admin_panel_dir = "/usr/share/swarmblock/panel"`, `admin_listen = "0.0.0.0:8443"` with a matching `admin_allowed_networks` (Docker network; in the container the peer is not loopback), and `admin_allowed_origins = ["https://<Host>:8443"]` (the origin of the panel is the admin API itself; without a matching entry, write requests are rejected). Panel user: `docker compose run --rm master user create ... --config /etc/swarmblock/master.toml`.
  - B: static nginx panel as service `panel` (profile `nginx-panel`, port 8080 on loopback only); put a TLS reverse proxy in front of it and enter its origin in `admin_allowed_origins`.
- `systemd/swarmblock-master.service`: hardened unit (DynamicUser, `StateDirectory`, `ProtectSystem=strict`, empty capability bounding set, `SystemCallFilter=@system-service`). The passphrase is provided via `LoadCredential`. **Important:** the configuration does not expand `$CREDENTIALS_DIRECTORY` or `${CREDENTIALS_DIRECTORY}`; therefore `master.toml` must contain the fixed path: `[keystore] passphrase_file = "/run/credentials/swarmblock-master.service/keystore_passphrase"`. It must match the unit name (adjust it if the unit is renamed).
- Units for client and bouncer: `crates/swarmblock-client/packaging/systemd/`, `crates/swarmblock-bouncer/packaging/systemd/`.
- Images: `docker/` (build context: workspace root), built locally with `make images`; dev image with `make dev-image`.
- `sysusers.d/swarmblock.conf`, `tmpfiles.d/swarmblock.conf`: users and directories for client, enforcer and bouncer (the master uses `DynamicUser`). Installation:
  ```sh
  sudo install -m 0644 packaging/sysusers.d/swarmblock.conf /usr/lib/sysusers.d/swarmblock.conf
  sudo install -m 0644 packaging/tmpfiles.d/swarmblock.conf /usr/lib/tmpfiles.d/swarmblock.conf
  sudo systemd-sysusers swarmblock.conf && sudo systemd-tmpfiles --create swarmblock.conf
  ```
  Users: `swarmblock` (daemon, group `swarmblock`), `swarmblock-enforcer` (member of group `swarmblock`, socket 0660 in the directory `/run/swarmblock` 0750), `swarmblock-bouncer`, `swarmblock-docker` (Docker reader, `swarmblock-docker-reader.service`; the unit gets the group `docker` at runtime through `SupplementaryGroups=docker`, only while the reader runs; there is no permanent membership, and the package does not add one). Docker must be installed (group `docker` exists) before the reader is started. tmpfiles creates `/etc/swarmblock` (root 0755), `master.pub` (root:root 0644), `/var/lib/swarmblock` and `/var/lib/swarmblock/keys` (service user 0700), `/var/lib/swarmblock-enforcer` (enforcer user 0700; if `User=root` is set in the unit, change it to root:root) and `/var/lib/swarmblock-bouncer`. `swarmblock-client enroll` run as root then hands `state_dir` over to `service_user` from `client.toml` (default `swarmblock`, changeable with `--owner <user>`; keys 0600, directories 0700); `master.pub` stays root-owned, otherwise the enforcer rejects it. Without root, `enroll` warns that neither is correct.

## Client packages (`.deb` and `.rpm`)

The client daemon (`swarmblock-client`, crate `crates/swarmblock-client`) is packaged for x86_64 and
aarch64 as `swarmblock-client` in both formats. The package installs:

- `/usr/bin/swarmblock-client`,
- the units `swarmblockd.service`, `swarmblock-enforcer.service`, `swarmblock-docker-reader.service`
  in `/usr/lib/systemd/system/`,
- `/usr/lib/sysusers.d/swarmblock.conf` and `/usr/lib/tmpfiles.d/swarmblock.conf` (from this folder),
- example configurations and the license files in `/usr/share/doc/swarmblock-client/`.

It does not install a live `/etc/swarmblock/client.toml` or `enforcer.toml`. The install script creates
the users (`systemd-sysusers`) and directories (`systemd-tmpfiles`) and runs `daemon-reload`. It does not
enable or start any service. Upgrades restart only services that are already running (`try-restart`).
Removal stops and disables the services and keeps `/etc/swarmblock`, the state directories
`/var/lib/swarmblock*` and the users, because they contain the client's keys.

Dependencies (declared explicitly in `crates/swarmblock-client/Cargo.toml`, not detected automatically, so
they do not depend on the build host): `libc6 (>= 2.28)` in the `.deb`, `glibc >= 2.28` in the `.rpm`, and
`systemd` (for `systemd-sysusers`, `systemd-tmpfiles`, `systemctl`) in both. The binary needs only
`libc.so.6`, `libm.so.6`, `libpthread.so.0`, `libdl.so.2` and the dynamic loader, all provided by glibc.
`nftables` is a recommended package (default enforcer backend). The iptables/ipset and ufw backends need further tools
and are not declared; see `docs/en/SETUP.md`, section 8.4.

### Files in this folder

- `install-tools.sh`: installs the pinned tools (zig 0.15.2 with checksum check, cargo-zigbuild 0.25.1,
  cargo-deb 3.8.0, cargo-generate-rpm 0.21.1) and the system packages (protoc, cmake, clang, rpm,
  rpm2cpio, cpio, binutils). Installs only into `SWB_TOOLS_DIR`. `--system-only` installs only the system packages.
- `build.sh <x86_64|aarch64> [output-dir]`: builds the binary with `cargo zigbuild --release --locked
  --target <triple>.2.28` (the same glibc floor and flags as `.github/workflows/release.yml`), then the
  `.deb` and the `.rpm`. Default output: `dist/client-packages/` (git-ignored). If `RELEASE_TAG` is set,
  it must equal `v<crate version>`.
- `test-packages.sh <dist-dir> <arch>`: static checks: control and header metadata, exact file list,
  nothing below `/etc` in the packages, ELF machine type, highest GLIBC symbol version (must be <= 2.28),
  and the same binary (MD5) in `.deb` and `.rpm`.
- `test-install.sh <dist-dir> <arch>`: install tests with the Docker CLI only: `.deb` in
  `debian:12-slim`, `.rpm` in `rockylinux:9`, each with and without the group `docker`. Install,
  users, directories, `--version`, reinstall, remove. The config and state markers must survive removal.
  Only packages of the host architecture run (aarch64 on an aarch64 host; x86_64 is skipped there).
- `publish.sh <dist-dir>`: uploads the packages and attaches them with `SHA256SUMS` to the release (see
  below). Requires the CI variables and `FORGEJO_TOKEN`.
- `scripts/postinst`, `scripts/prerm`, `scripts/postrm`: maintainer scripts. They serve as Debian
  maintainer scripts and as RPM scriptlets (both argument conventions are handled).
- `tests/deb-install.sh`, `tests/rpm-install.sh`: run inside the test containers.

### Local build and test (in containers)

Nothing is installed on the host. The build runs in `swarmblock-dev`, the same image as the other
targets, with the tools in the `swarmblock-tools` volume and build output in `swarmblock-target`:

```sh
make dev-image                  # once
make client-packages            # builds x86_64 and aarch64 .deb/.rpm into dist/client-packages/
make client-packages-test       # static checks for both architectures
make client-packages-install-test   # install tests in containers (aarch64 on an aarch64 host)
```

`make client-packages-*` runs one architecture per container run. The output directory
`dist/client-packages/` is git-ignored. On a Docker volume with little free space, delete the build
output of `/target/pkg` with the Docker CLI after the run (the Makefile does not do this).

### Woodpecker pipeline

File: `.woodpecker/client-packages.yml` (Woodpecker 3.x syntax). The steps only call the scripts above:

| Step | Runs on | Purpose |
|---|---|---|
| `build-x86_64` | `rust:1.100.1-trixie` | install tools, build x86_64 binary and packages |
| `build-aarch64` | same | aarch64 binary and packages (cross-compiled with zig) |
| `test-packages` | same | static checks for both architectures |
| `publish` | `alpine:3.22` | `publish.sh`; only for `event: tag` with `ref: refs/tags/v*` |

Triggers: a push to branch `dev` builds and tests only. A tag `v*` builds, tests and publishes. Pull
requests never run the pipeline (no `pull_request` event in the workflow `when`).

The pipeline uses Woodpecker built-in variables: `CI_FORGE_URL`, `CI_REPO_OWNER`, `CI_REPO_NAME` and
`CI_COMMIT_TAG`. No server, owner or repository is hardcoded. The Rust image is pinned to the version
of the dev image; zig and the cargo tools are pinned in `install-tools.sh`.

`publish.sh` works in two phases.

Phase 1 is a check and uploads nothing:

1. Each `.deb` and `.rpm` is looked up in its registry: `GET /api/packages/<owner>/debian/pool/stable/main/<file>`
   and `GET /api/packages/<owner>/rpm/package/swarmblock-client/<version>-1/<arch>` (routes from the Forgejo
   source, not from the user docs). Missing files are queued for upload; existing files are downloaded
   and their SHA-256 is compared with the local file.
2. The release for the tag is looked up (`GET /api/v1/repos/<owner>/<repo>/releases/tags/<tag>`). Its
   assets are compared the same way; each asset is downloaded from its `browser_download_url`, and only if
   that URL starts with `CI_FORGE_URL`.

If any existing file differs from the local build, the script stops, names the file, and uploads nothing.
Builds are not bit-identical, so a re-run after a partial failure must not attach new bytes next to old
ones.

Phase 2 uploads and attaches what is missing:

3. The `.deb` files to `PUT /api/packages/<owner>/debian/pool/stable/main/upload`.
4. The `.rpm` files to `PUT /api/packages/<owner>/rpm/upload` (no RPM group).
5. The release, if it does not exist yet (`POST /api/v1/repos/<owner>/<repo>/releases`).
6. The four packages and `SHA256SUMS` as release assets (`POST .../releases/<id>/assets?name=...`).

Re-runs with identical files skip everything ("identical SHA-256") and create no duplicates. A failed
request (4xx or 5xx) stops the script with the HTTP status. A 409 during an upload means that a file
appeared during the run and was not compared; the script stops and says so.

Security: `CI_FORGE_URL` must be `https://`. `http://` is accepted only for `127.0.0.1` and `localhost`
(used by the mock test). curl never follows redirects, so the token is never sent to a redirect target.
The tag must be `v<MAJOR>.<MINOR>.<PATCH>` (digits and dots only; pre-releases are refused), and the token
must not contain control characters; both are checked before any request.

Not verified against a live Forgejo 17 instance: the download route of the `.rpm` version string
(`<version>-1`) and whether an existing package is found by these routes. If the RPM lookup returns 404
for a package that exists, the upload returns 409 and the script stops; the message says so.

### Secret and permissions

Create this secret in Woodpecker for the repository, and allow the events `tag` and `push` for it (the
`push` event is needed for the image pushes to `dev`, see "Container images" below):

- Name: `forgejo_token`. Used in the `publish` step, as `FORGEJO_TOKEN`, as an `Authorization: token`
  header read from a curl config on stdin. It is never printed and never on a command line. The image
  push steps use it as the registry password.
- Forgejo: a personal access token of a user with write access to the repository. Scopes needed:
  `write:package` (container and package registries) and repository write (releases). Use a dedicated account or a token that
  can be revoked, and do not reuse a personal login token.

The publish step runs `publish.sh` from the tagged commit. Whoever may push a `v*` tag can therefore make
that step run any script in the repository and use the token. Protect this:

- Forgejo: protect the tag pattern `v*` (repository settings, protected tags) so that only trusted users
  can create or change such tags.
- Woodpecker: restrict the secret `forgejo_token` to the events `tag` and `push`, and, if the Woodpecker
  version supports it, to the images `alpine:3.22` (publish step) and `woodpeckerci/plugin-docker-buildx`
  (image push steps) only.
- Use a token of a dedicated user that has only package write and repository write access, with no other
  rights and no admin rights, and rotate it when people leave the team.

Woodpecker settings: x86_64 runners with a Docker backend (the build cross-compiles aarch64 with zig).
The client-packages pipeline does not need privileged mode or the Docker socket: the container install tests
(`test-install.sh`) are not run in CI and are done locally with `make client-packages-install-test`.
(The image pipeline does need privileged mode, see "Container images".)

### Container images (Woodpecker)

File: `.woodpecker/docker-images.yml`. It builds the four images from `docker/` (build context: workspace
root) and pushes them to the Forgejo container registry `git.ar21.de/sebleh/`:

| Image | Dockerfile, target | Tags on push to `dev` | Tags on tag `v<version>` |
|---|---|---|---|
| `swarmblock-master` | `docker/master.Dockerfile`, `master` | `dev` | `<version>`, `latest` |
| `swarmblock-master` | `docker/master.Dockerfile`, `master-panel` | `dev-panel` | `<version>-panel`, `panel` |
| `swarmblock-panel` | `docker/master.Dockerfile`, `panel` (nginx) | `dev` | `<version>`, `latest` |
| `swarmblock-bouncer` | `docker/bouncer.Dockerfile` | `dev` | `<version>`, `latest` |

`<version>` is the tag without the `v`. The tag must be `v<MAJOR>.<MINOR>.<PATCH>` (no pre-release, as for
the client packages). The step `prepare-tags` checks it before anything else; the push steps read the
checked tags from files (plugin setting `tags_file`), so the tag is never written into a setting.

Triggers:

- A tag `v*` pushes the release tags (and the `-panel` variants of the master).
- A push to branch `dev` pushes the `dev` tags.
- Pushes to other branches only build (`dry_run`). Pull requests never run this pipeline (no `pull_request` event in the workflow `when`), so no privileged step runs for foreign code. These steps have no registry login and
  no secret.

Platform: `linux/amd64` (the Woodpecker runners are x86_64). It is set once, in the `variables` block of the
file, so that arm64 can be added later.

Builder: the official plugin `woodpeckerci/plugin-docker-buildx`, pinned to version 6.1.2 and to the digest
of its multi-arch index (read from the registry API).

What the operator must configure:

- The secret `forgejo_token` must also be allowed for the event `push`, because dev pushes need it (see
  "Secret and permissions" above).
- The token needs `write:package`.
- Protect the branch `dev` and the tags `v*` in Forgejo. Whoever can push to them can publish images under
  the owner's account.
- The plugin runs in privileged mode (it starts `dockerd`). Woodpecker allows privileged mode only for trusted
  repositories, so the repository must be trusted in the Woodpecker project settings. Build-only runs
  also run privileged, so only trusted users should be allowed to push branches. If the admin has changed the list of privileged plugins
  (`WOODPECKER_PLUGINS_PRIVILEGED`), add `woodpeckerci/plugin-docker-buildx:6.1.2`; the entry must match the
  image reference including the tag. The Woodpecker documentation lists no default for this setting, so the
  plugin is not on a default list that could be verified here.

### Notes and limits

- The group `docker` is not declared in `sysusers.d`, and no membership of `swarmblock-docker` in it is
  made permanent. The RPM builder turns every `m` line into a hard `Requires` on the group, which would
  block installs on hosts without Docker. The Docker socket is root-equivalent, so only the running reader
  gets the group, through `SupplementaryGroups=docker` in its unit. Docker must be installed before the
  reader is started; if the group does not exist, systemd fails the unit start (status 216/GROUP). The
  post-installation script neither adds a membership nor warns about a missing group. The users and
  directories are created in every case.
- The `.rpm` files are not signed (no `rpmsign` step). Forgejo's generated repo file
  (`/api/packages/<owner>/rpm.repo`) sets `gpgcheck=1`, which makes dnf refuse these packages. The dnf steps in
  `docs/en/SETUP.md` 8.0 therefore set `gpgcheck=0` and `repo_gpgcheck=1` (signed repository metadata, which lists the
  checksum of every package) and use the same `baseurl` and `gpgkey` as the generated file. Verified on a live
  Forgejo 17 server: the repo file, its `baseurl` and `gpgkey`, and the key URL. Not yet tested: the metadata
  signature check with a published package. Never switch off both checks at once.
- `build.sh` uses `--auto-req disabled` for the `.rpm`: the requirements are the explicit ones in
  `Cargo.toml`. Automatic detection depends on the build host (`ldd`, `find-requires`) and gave wrong results
  for another architecture.
- `sysusers.d/swarmblock.conf` also contains the users of the remote bouncer (`swarmblock-bouncer`) and
  the docker reader. A later separate bouncer package would ship the same file, which would conflict.
  Split the file only then.
