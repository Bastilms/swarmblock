English | [Deutsch](README.de.md)

# swarmblock – Deployment with Ansible

This playbook sets up a complete swarmblock installation: the **master** in Docker with the web panel, and any number
of **clients** from the package repository. You enter IP addresses and a few settings. The playbook does the rest.
The manual steps it replaces are in [QUICKSTART](../../docs/en/QUICKSTART.md), [MASTER-DOCKER](../../docs/en/MASTER-DOCKER.md)
and [CLIENT](../../docs/en/CLIENT.md).

## Requirements

- **Control machine:** Linux or macOS with `ansible-core` (tested with 2.21). No collection is needed.
- **Master host:** Debian 13 or Ubuntu 24.04 (Debian 12 has no Docker Compose v2 package and is refused with a message).
  Docker and Compose v2 are installed from the distribution if they are missing.
- **Client hosts:** Debian 12 or 13, Ubuntu 24.04, Rocky Linux 9 or Alma Linux 9.
- **SSH:** a user with a key that can log in on all hosts and can run `sudo` without a password prompt
  (or with the password prompt, if you run with `--ask-become-pass`). Host key checking stays on: confirm each new host
  key once (`ssh <host>` from the control machine).
- **Network:** the clients reach the master on TCP 7443 (clients) and 7444 (enrollment). The master is not opened to
  the public. The admin API (8443) listens only on the master host and is reached through an SSH tunnel.
  The playbook does not change any firewall. Docker publishes ports 7443 and 7444 itself, and ufw or the INPUT rules do
  not filter them. Restrict them in the DOCKER-USER chain or with a firewall in front of the host.
- **Name:** a DNS name for the master that matches its certificate. A client that cannot resolve it gets an
  `/etc/hosts` line for it, marked `# swarmblock ansible`; the playbook corrects only that line.

## 1. Enter the IP addresses

```sh
cd deploy/ansible
cp inventory/hosts.example.ini inventory/hosts.ini
```

Edit `inventory/hosts.ini` (git-ignored). Exactly one master, any number of clients. The master may also be a client:
list its address under `[clients]` as well.

```ini
[master]
192.0.2.10

[clients]
192.0.2.11
192.0.2.12
```

## 2. Set three values

Edit `inventory/group_vars/all.yml`:

- `swarmblock_master_host`: the name under which the clients reach the master, for example `master.example.org`. Required.
- `swarmblock_allowlist`: your own networks, for example `["192.0.2.0/24"]`. Required: clients never block these.
  The address of the machine you run ansible from and the master address are added automatically.
- `swarmblock_version`: the release (`0.4.2`). Leave it unless you want another version.

Keep `swarmblock_dry_run: true` for now (see step 6).

## 3. Run

```sh
ansible-playbook site.yml
```

The run goes in order: settings check, master (Docker, certificate, passphrase, admin token, zone, scenarios),
then the clients (package, enrollment, approval, enforcer). A missing setting stops the run before any host is contacted.
At the end the playbook prints the passphrase backup note and the commands for the panel users.

**Back up the passphrase now.** The file `/opt/swarmblock-master/secrets/keystore_passphrase` on the master host is
the key of the database and of all keys. Copy it to your password manager. It is not copied to the control machine.

## 4. Check

```sh
ansible-playbook site.yml          # a second run must report changed=0
```

On the master host (as root):

```sh
cd /opt/swarmblock-master && docker compose ps            # master: running
swarmblockctl client list --zone default                  # every client: active
swarmblockctl decision list --zone default                # blocks (empty is normal)
```

The admin token for `swarmblockctl` (`/root/.config/swarmblock/admin.token` on the master host, valid 30 days) is
renewed on a run when it expires within 7 days. A run after a longer pause still repairs it: an expired token is replaced
through the bootstrap way, and the old token is revoked.

## 5. Panel users

The playbook creates no panel user: password and TOTP are personal. On the master host, as root, the commands are
printed at the end of the run. The panel is at `https://localhost:8443` on the master host, or through an SSH tunnel:
`ssh -L 8443:127.0.0.1:8443 <user>@<master>`, then `https://localhost:8443` in your browser.

## 6. Switch off the dry run

`swarmblock_dry_run: true` means: the clients calculate the blocks and log them, but **set no firewall rule**.
Check the planned blocks first (`swarmblockctl decision list --zone default` on the master host). Then:

```sh
ansible-playbook site.yml -e swarmblock_dry_run=false
```

or set `swarmblock_dry_run: false` in `all.yml`. The clients then set real blocks. The enforcer and the daemon restart
on the clients where the setting changed; nothing else is touched.

## 7. Add a client later

Add its address under `[clients]` in `inventory/hosts.ini` and run `ansible-playbook site.yml` again. The new client is
enrolled and approved by its own ID. The other clients and the master are not changed (`changed=0`, no restart).
To run only the new host: `ansible-playbook site.yml -l 192.0.2.13`.

The approval is bound to the client's address in `inventory/hosts.ini`. If the client reaches the master from another
address (for example behind NAT), the master refuses the approval and the run stops for that host with a message. Check the
client, approve it by hand on the master (`swarmblockctl client approve <ID> --zone default --trust 0.9`), and run again.

## 8. Update

Change `swarmblock_version` in `all.yml` and run `ansible-playbook site.yml`. The master is updated first:
before the image changes, its volume is archived to `/opt/swarmblock-master/backup/` (mode `0600`, root only; the archive
contains the keys: keep it as secret as the passphrase). Then the new image starts. The clients get the matching package.
Zone, clients and blocks are kept.

## 9. Backup

The backup of an update is a backup of the volume only. Make a copy of the archive off the master host, encrypted.
Restore steps: [MASTER-DOCKER](../../docs/en/MASTER-DOCKER.md), section 13.

## What the playbook does not do

- It does not change firewalls, DNS or the SSH setup of the hosts.
- It does not create panel users or change users, roles or certificates you have replaced by hand.
- It does not remove anything: no clients, no backups, no blocks.
- `--check` evaluates the steps that do not change the host. Steps that install packages, start Docker or write
  the master's secrets are skipped and shown as skipped, so the check output is incomplete for a new host.

## Settings reference

| Setting | Default | Meaning |
|---|---|---|
| `swarmblock_version` | `0.4.2` | release of master image and packages |
| `swarmblock_master_host` | empty (required) | DNS name of the master |
| `swarmblock_zone` | `default` | zone of the clients |
| `swarmblock_allowlist` | empty (required) | networks never blocked |
| `swarmblock_dry_run` | `true` | calculate and log only |
| `swarmblock_journald_units` | empty | SSH units to read; empty = `ssh.service` (Debian, Ubuntu) or `sshd.service` (RHEL family) |

Hosts: `inventory/hosts.ini`, group `[master]` with one address, group `[clients]` with any number.
