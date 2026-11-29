# Ansible mesh deployment from desk

Run Ansible from this repository on `desk`. Install `ansible-core` on desk
with your package manager or `pipx install ansible-core`.

| Host | Connection | Bundle |
| --- | --- | --- |
| desk | Local, current user | peer-1 |
| deb | SSH alias, user tech | relay |
| t490 | SSH alias and configured user | peer-2 |
| fz55 | SSH alias and configured user | peer-3 |
| f8 | SSH alias and configured user | peer-4 |

Remote hosts use your existing OpenSSH configuration, including hostnames,
ports, identity files and proxy settings. Host key verification stays enabled.
Each remote host needs Python 3 compatible with the installed Ansible version.
No Ansible agent is installed remotely. All hosts need sudo for installation.

## Check and stage

```sh
ansible-inventory -i deploy/inventory.yml --graph
ansible-playbook -i deploy/inventory.yml deploy/install.yml --syntax-check
ansible -i deploy/inventory.yml mesh -m ansible.builtin.ping
ansible-playbook -i deploy/inventory.yml deploy/stage.yml
```

Add `--ask-vault-pass` to commands that load your encrypted host variables.

`stage.yml` checks bundles under `mesh-test/` and copies each host's assigned
directory to a private directory under the target login user's
`~/.local/state/utun/staging/`. This avoids RAM-backed /tmp filesystems, which
are too small for large OTP bundles. Set `staging_root` in inventory or with
`-e staging_root=/path/on/large/disk` to choose another target directory; ensure
the login user can create it. The home filesystem must have sufficient free
space, and may itself be RAM-backed on unusual hosts. Only the relay directory is
sent to deb: no endpoint OTP keys are sent to the VPS. No sudo, installer,
networking or service changes occur. Each run creates a new staging directory.
To stage only desk, use `--limit desk` with stage.yml.

The reported staging directories contain secrets and counter snapshots. Remove
them when finished. They persist across reboot and are not safe rollback
backups. Generated scripts retain executable modes; directories remain private.
Secret copies and installer output are suppressed from Ansible logs.

With four endpoints and `KEY_BYTES=1000000000`, each endpoint bundle contains
6 GB of OTP keys and the generated fleet contains 24 GB of key copies. Allow
space for staging, installed keys, and Ansible's transfer workspace (normally
`~/.ansible/tmp/`). Each retry creates another staging directory and copies the
bundle again. Random key material does not compress effectively.

Staging is not deleted automatically, even after success. After a successful
deployment, remove the specific staging paths reported on each host, including
old failed attempts under /tmp. Do not delete `/etc/utun/keys/`: those are live
keys and counters. Removing staging does not affect running services.

## Install and activate

Build and install wstunnel yourself at `/usr/local/bin/wstunnel` on every mesh
host, including the relay, before deployment. Ansible checks that this path is
an executable file and aborts if it is missing or not executable. It never
downloads, installs or replaces wstunnel.

On Debian/Ubuntu systemd hosts, Ansible installs transport packages automatically.
Missing utun-node is built natively on each endpoint from an explicit list of
repository source files, using build-essential and libssl-dev; existing
executable binaries are retained. The relay does not receive endpoint source or
OTP material. Build workspaces are removed afterward. Package installation
needs network access.

Python 3 and sudo must already work. Other operating systems currently require
separate provisioning support. This playbook supports the default
wg1 interface and binary paths. Networkd must be the sole manager of wg1:
disable wg-quick@wg1 and remove conflicting network configuration/drop-ins.
Firewall requirements remain as documented in the repository README.

SSH management connectivity must work independently of the mesh. Stop any
manually started OTP processes before deployment; the playbook manages systemd
services only.

For a first installation with no existing /etc/utun:

```sh
ansible-playbook -i deploy/inventory.yml deploy/install.yml \
  --ask-become-pass --ask-vault-pass
```

The installation playbook:

1. Checks sudo, existing endpoint state and wstunnel availability, then installs
   missing packages, builds missing endpoint binaries and ensures active UFW
   permits incoming OTP transport on each endpoint.
2. Stages and validates all bundles before stopping any services.
3. Stops managed OTP services on every endpoint.
4. Installs and activates deb's relay transport and IPv4 forwarding.
5. Installs and activates all endpoints and checks their services.

It writes systemd/networkd configuration and endpoint OTP state, enables services
and activates wg1. Failures stop subsequent phases; changes already made remain
in place. Service activity does not prove WireGuard handshakes or mesh connectivity.
Installation rejects --limit so a partial inventory selection cannot accidentally
rotate only part of the configured mesh. Keep the inventory complete.

Unit validation uses temporary copies with Exec commands replaced by /usr/bin/true.
This allows a first install before utun-setup and utun-wait-transport exist and
keeps WSS tokens out of validation diagnostics. Real executable checks and shell
syntax checks run separately; the generated installer installs the helper scripts.
Provisioning may change packages/binaries before bundle validation fails, but
managed mesh services are stopped only after all staged bundles validate.

## Endpoint firewall maintenance

Deployment ensures active UFW firewalls on endpoints permit incoming UDP 9000
on wg1 from 10.1.0.0/24. This prevents new OTP flows from being dropped until
the receiving endpoint first sends traffic. The rule is persistent and repeated
runs do not duplicate it. UFW is never installed, enabled, disabled or reset by
these tasks; absent/inactive UFW is reported and other firewall managers remain
your responsibility. Relay forwarding policies are unchanged.

Apply just the endpoint firewall rule to a running fleet without rekeying,
copying bundles or restarting services:

```sh
ansible-playbook -i deploy/inventory.yml deploy/firewall.yml \
  --ask-become-pass --ask-vault-pass
```

Override `mesh_interface`, `mesh_transport_network`, or `mesh_otp_port` in
inventory when using non-default mesh settings. These variables control only
the firewall rule; they must match the generated bundle settings.

## Replace an existing generation

Once any endpoint has used a generation, do not reinstall its original bundle
counters. Existing /etc/utun causes a refusal by default,
including after a failed installation. There is no automatic rollback.

For a coordinated replacement, generate a **fresh, unused generation** covering
all four endpoints, using the real public VPS endpoint. The SSH alias `deb`
does not necessarily resolve on the peers and is not automatically the public
WSS hostname. A public IPv4 address also works. For example (replace the
placeholder with your actual endpoint before running):

```sh
make test-bundles PEERS=4 KEY_BYTES=1000000000 VPS_HOST=YOUR_PUBLIC_VPS_HOST_OR_IP
ansible-playbook -i deploy/inventory.yml deploy/install.yml \
  --ask-become-pass --ask-vault-pass \
  -e replace_with_fresh_generation=true
```

Generation replaces existing mesh-test keys and counters. The flag asserts that
the generation is unused; the playbook cannot establish prior key use. Do not
repeat this command against already-used bundles. Restart services directly
when only a restart is needed.

`KEY_BYTES` is bytes per directional OTP key: 1 GB is 1000000000; 1 GiB is
1073741824. Use smaller keys for quick deployment tests. Keep any custom
generation settings consistent across rekeys, including the firewall variables.
If a run fails during staging/validation before any installer runs, the same
unused generation can be retried. If a peer has started using the new keys,
review recovery before retrying; restoring old counters can reuse OTP material.

`--ask-become-pass` asks for one sudo password shared across selected hosts. If
passwords differ, configure per-host `ansible_become_password` using Ansible Vault
or another secret provider. Never commit plaintext sudo passwords.

After deployment, inspect `sudo wg show wg1` and test overlay pings between
endpoints. Only independent management addresses should be used for SSH.

From desk, test every remote endpoint without first initiating traffic there:

```sh
sudo wg show wg1
ping -c 5 10.50.0.2  # t490
ping -c 5 10.50.0.3  # fz55
ping -c 5 10.50.0.4  # f8
```

## Credentials and Git

For a VPS sudo password different from the peers' shared prompt, create:

```sh
mkdir -p deploy/host_vars
ansible-vault create deploy/host_vars/deb.yml
```

Choose a Vault encryption password and save it separately in a password manager.
In the editor, set `ansible_become_password` to the actual VPS sudo password.
Avoid accidental trailing spaces; they are part of the password. Edit securely
with `ansible-vault edit deploy/host_vars/deb.yml`. Do not print decrypted values
in logs or paste them into chat. The BECOME prompt is the peers' sudo password;
the Vault prompt decrypts the VPS credential file.

Git ignores generated `mesh-test/` bundles, OTP key/counter files, private netdev
files, transport.json, and local deploy/host_vars/ and deploy/group_vars/ files
(including encrypted Vault files). Keep custom generated bundles outside the
repository or add their entire directory to .gitignore: individual filename
patterns do not cover generated WSS tokens in service units or all bundle files.
Keep Vault password files outside the repository and back up credentials
separately. Ignore rules do not protect files already tracked or force-added.

Before committing, check names and contents of staged changes:

```sh
git status --short
git diff --cached --stat
git diff --cached
git check-ignore deploy/host_vars/deb.yml mesh-test/peer-1/node.ini
```

Commit deployment code/templates and documentation only. Inventory host aliases
and usernames are visible in Git; private keys, passwords, WSS tokens, live
counters and generated bundles must remain local. Do not force-add ignored files.
