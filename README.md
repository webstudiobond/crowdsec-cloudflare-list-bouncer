# CrowdSec Cloudflare List Bouncer

[![CI](https://github.com/webstudiobond/crowdsec-cloudflare-list-bouncer/actions/workflows/ci.yml/badge.svg)](https://github.com/webstudiobond/crowdsec-cloudflare-list-bouncer/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/webstudiobond/crowdsec-cloudflare-list-bouncer?label=Release&include_prereleases)](https://github.com/webstudiobond/crowdsec-cloudflare-list-bouncer/releases)
[![GitHub last commit](https://img.shields.io/github/last-commit/webstudiobond/crowdsec-cloudflare-list-bouncer)](https://github.com/webstudiobond/crowdsec-cloudflare-list-bouncer/commits/main)
[![GitHub issues](https://img.shields.io/github/issues/webstudiobond/crowdsec-cloudflare-list-bouncer)](https://github.com/webstudiobond/crowdsec-cloudflare-list-bouncer/issues)
[![GitHub repo size](https://img.shields.io/github/repo-size/webstudiobond/crowdsec-cloudflare-list-bouncer)](https://github.com/webstudiobond/crowdsec-cloudflare-list-bouncer)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

Synchronizes [CrowdSec](https://www.crowdsec.net/) LAPI decisions into [Cloudflare](https://www.cloudflare.com/) Account-level IP Lists to block malicious traffic at the Cloudflare Anycast edge before it reaches origin infrastructure.

## Motivation

* **Tooling Availability:** No actively maintained bouncer exists, at least none that we could find, for synchronizing CrowdSec decisions directly with Cloudflare IP Lists via the REST API.
* **Cloudflare Free Tier Limitations:** The officially supported bouncer relies on Cloudflare Workers. On Free Tier accounts, daily worker request limits are quickly exhausted by bot traffic and scanners, risking broken site access or lost protection once the limit is reached.

## Architecture Highlights

* **Edge Firewall Integration:** Evaluates traffic at line rate with zero latency overhead and zero request quota consumption using Cloudflare Account-level IP Lists and a single WAF rule: `ip.src in $crowdsec`.
* **Zero External Dependencies:** Built exclusively with the Go standard library, eliminating third-party supply-chain risks and producing a minimal, self-contained static binary.
* **Server-Side LAPI Filtering & Streaming:** Pushes decision origin filters directly to CrowdSec LAPI (`?origins=...`, automatically omitted when any target uses `"*"` or `"null"`) and streams JSON decisions incrementally via Go's `encoding/json/v2` + `jsontext` without materializing full response slices in memory.
* **Multi-Target Routing, Priorities & Aggregation:** Supports ordered `allowed_origins` priorities, `"*"` wildcard and `"null"` empty-origin matching, `/v1/decisions` priority overlays, deterministic `max_list_items` capping, always-on overlapping prefix subsumption, and opt-in `merge_subnets` sibling CIDR aggregation.
* **Stateful Reconciliation & UUID Caching:** Performs authoritative startup reconciliation against Cloudflare (`ListItems`, then `DeleteItems` before `AddItems`), maintains a per-target `IP -> UUID` cache with bulk-delete storm protection (`> 10` unknown UUIDs switch to a single `ListItems` pass), and polls asynchronous Cloudflare bulk operations to completion.
* **Bounded Memory Footprint:** Enforces `max_response_body_mb` / `MAX_RESPONSE_BODY_MB` (`16`–`512` MiB), stores active decisions in compact slot-indexed state with string interning and automatic compaction, and truncates item comments UTF-8-safely to `500` bytes.
* **Address Validation & Normalization:** Enforces Cloudflare IP List bounds (IPv4 `/8`–`/32`, IPv6 `/12`–`/64`), collapses narrow IPv6 (`/65`–`/128`) to `/64`, unmaps IPv4-in-IPv6 prefixes, and rejects non-public/bogon ranges.
* **Rate Limiting & Cooldowns:** Honors HTTP `Retry-After`, avoids retrying Cloudflare quota errors (`10040`) or long windows inline, and enforces per-target and per-account exponential cooldowns (`30s` up to `1h`, or server `Retry-After`).
* **Hardened Security Profile:** Enforces strict least-privilege file permissions and full systemd service sandboxing.
* **Pre-flight Verification:** Validates configuration syntax, API tokens, and list accessibility before starting the daemon.

---

<details>
<summary><strong>Production Directory Structure</strong></summary>

```text
/
├── etc/
│   ├── default/
│   │   └── crowdsec-cloudflare-list-bouncer             # Environment file with secrets - 0400
│   ├── crowdsec/
│   │   └── bouncers/
│   │       ├── crowdsec-cloudflare-list-bouncer.yaml    # Main daemon configuration - 0400
│   │       └── cloudflare-list-targets.d/               # Target configurations directory - 0700
│   │           └── main.yaml                            # Target configuration - 0400
│   └── systemd/
│       └── system/
│           └── crowdsec-cloudflare-list-bouncer.service # Systemd service unit - 0644
└── usr/
    └── bin/
        └── crowdsec-cloudflare-list-bouncer             # Static binary - 0500
```

</details>

---

<details>
<summary><strong>Deployment &amp; Setup</strong></summary>

### Prerequisites

#### Cloudflare
* **API Token:** Create a custom token at [API Tokens](https://dash.cloudflare.com/profile/api-tokens) with `Account Filter Lists:Edit` permission scoped to your account.
* **Account ID:** Found in the dashboard URL `https://dash.cloudflare.com/<ACCOUNT_ID>/...` or the zone overview sidebar.
* **List ID:** Create an IP list named `crowdsec` with `IP addresses` content type under **Manage Account** > **Configurations** > **Lists** and copy its 32-character ID.

#### CrowdSec
Generate a Local API key on your CrowdSec server:

```bash
sudo cscli bouncers add cloudflare-list-bouncer
```

---

### Installation

#### Package Repository (Recommended)

Add the official repository to receive seamless updates via standard system package managers.

**Debian / Ubuntu:**

```bash
sudo install -m 0755 -d /etc/apt/keyrings
curl -fsSL https://webstudiobond.github.io/crowdsec-cloudflare-list-bouncer/webstudiobond.asc | sudo tee /etc/apt/keyrings/webstudiobond.asc > /dev/null
echo "deb [signed-by=/etc/apt/keyrings/webstudiobond.asc] https://webstudiobond.github.io/crowdsec-cloudflare-list-bouncer/deb stable main" | sudo tee /etc/apt/sources.list.d/crowdsec-cloudflare-list-bouncer.list
sudo apt update
sudo apt install crowdsec-cloudflare-list-bouncer
```

**RHEL / Fedora / CentOS / AlmaLinux:**

```bash
sudo tee /etc/yum.repos.d/crowdsec-cloudflare-list-bouncer.repo << 'EOF'
[crowdsec-cloudflare-list-bouncer]
name=CrowdSec Cloudflare List Bouncer
baseurl=https://webstudiobond.github.io/crowdsec-cloudflare-list-bouncer/rpm/
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=https://webstudiobond.github.io/crowdsec-cloudflare-list-bouncer/webstudiobond.asc
EOF
sudo dnf install crowdsec-cloudflare-list-bouncer
```

#### Automated Script

Run the automated installer script to detect your platform architecture, verify SHA256 checksums from GitHub Releases, and install the package:

```bash
curl -fSsL https://raw.githubusercontent.com/webstudiobond/crowdsec-cloudflare-list-bouncer/main/scripts/install.sh | sudo bash
```

#### Manual Download & Verification

Download the latest package from [Releases](https://github.com/webstudiobond/crowdsec-cloudflare-list-bouncer/releases), verify its SHA256 digest from the GitHub API, and install:

Debian / Ubuntu:

```bash
curl -fSsLO https://github.com/webstudiobond/crowdsec-cloudflare-list-bouncer/releases/latest/download/crowdsec-cloudflare-list-bouncer_<version>_<arch>.deb
EXPECTED_HASH=$(curl -fSs https://api.github.com/repos/webstudiobond/crowdsec-cloudflare-list-bouncer/releases/latest | jq -r '.assets[] | select(.name == "crowdsec-cloudflare-list-bouncer_<version>_<arch>.deb") | .digest' | sed 's/sha256://')
echo "${EXPECTED_HASH}  crowdsec-cloudflare-list-bouncer_<version>_<arch>.deb" | sha256sum -c -
sudo dpkg -i crowdsec-cloudflare-list-bouncer_<version>_<arch>.deb
```

RHEL / Fedora / AlmaLinux:

```bash
curl -fSsLO https://github.com/webstudiobond/crowdsec-cloudflare-list-bouncer/releases/latest/download/crowdsec-cloudflare-list-bouncer-<version>.<arch>.rpm
EXPECTED_HASH=$(curl -fSs https://api.github.com/repos/webstudiobond/crowdsec-cloudflare-list-bouncer/releases/latest | jq -r '.assets[] | select(.name == "crowdsec-cloudflare-list-bouncer-<version>.<arch>.rpm") | .digest' | sed 's/sha256://')
echo "${EXPECTED_HASH}  crowdsec-cloudflare-list-bouncer-<version>.<arch>.rpm" | sha256sum -c -
sudo rpm -Uvh crowdsec-cloudflare-list-bouncer-<version>.<arch>.rpm
```

For manual binary installation or building from source, refer to [DEVELOPMENT](DEVELOPMENT.md).

---

### Configuration

Configuration files are installed with `0400` permissions. Full syntax and options are documented in the repository templates under [`config/`](config/).

#### 1. Secrets Environment File
Define `CS_LAPI_KEY`, `CF_API_TOKEN`, `CF_ACCOUNT_ID`, and `CF_BAN_LIST_ID` in `/etc/default/crowdsec-cloudflare-list-bouncer`. Reference template: [`config/crowdsec-cloudflare-list-bouncer.default`](config/crowdsec-cloudflare-list-bouncer.default).

```bash
sudo nano /etc/default/crowdsec-cloudflare-list-bouncer
```

#### 2. Main Daemon Configuration
Configure daemon parameters such as `api_url`, `poll_interval`, `max_response_body_mb`, and logging in `/etc/crowdsec/bouncers/crowdsec-cloudflare-list-bouncer.yaml`. Reference template: [`config/crowdsec-cloudflare-list-bouncer.yaml`](config/crowdsec-cloudflare-list-bouncer.yaml).

```bash
sudo nano /etc/crowdsec/bouncers/crowdsec-cloudflare-list-bouncer.yaml
```

#### 3. Target Configuration
Configure Cloudflare list targets, allowed origins (ordered from highest to lowest priority, supporting `"*"` and `"null"`), decision types, and optional `max_list_items` / `merge_subnets` tuning in `/etc/crowdsec/bouncers/cloudflare-list-targets.d/main.yaml`. Reference template: [`config/cloudflare-list-targets.d/example.yaml`](config/cloudflare-list-targets.d/example.yaml).

> **Note:** Dedicate each configured `cf_list_id` exclusively to this bouncer. On startup reconciliation, any stale, duplicate, non-canonical, or externally added entries not present in CrowdSec are authoritatively removed.

```bash
sudo nano /etc/crowdsec/bouncers/cloudflare-list-targets.d/main.yaml
```

To connect an additional Cloudflare account or list, duplicate this file:

```bash
sudo cp /etc/crowdsec/bouncers/cloudflare-list-targets.d/main.yaml /etc/crowdsec/bouncers/cloudflare-list-targets.d/secondary.yaml
sudo chmod 0400 /etc/crowdsec/bouncers/cloudflare-list-targets.d/*.yaml
```

---

### Service Management

On fresh `.deb`/`.rpm` installation, the post-install script only reloads systemd without enabling or starting the service so you can populate secrets and target configs first. Subsequent package upgrades reload systemd and automatically restart the service if it is active or enabled.

The systemd service unit runs automated pre-flight validation before starting:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now crowdsec-cloudflare-list-bouncer.service
sudo systemctl status crowdsec-cloudflare-list-bouncer.service
```

Monitor live service logs:

```bash
sudo journalctl -u crowdsec-cloudflare-list-bouncer.service -f
```

> **Note (Cloud VMs with link-local DNS):** The systemd unit sets `IPAddressDeny=link-local multicast` to block access to cloud metadata endpoints (`169.254.169.254`). If `/etc/resolv.conf` points directly to a link-local DNS resolver (for example, `169.254.169.253` on AWS EC2 without a local `systemd-resolved` stub), DNS resolution will be blocked. Create a persistent drop-in override with `sudo systemctl edit crowdsec-cloudflare-list-bouncer.service` (prefer allowing only the resolver IP so metadata remains blocked):
>
> ```ini
> [Service]
> IPAddressAllow=169.254.169.253/32
> ```
>
> Alternatively, to drop `link-local` from `IPAddressDeny` entirely:
>
> ```ini
> [Service]
> IPAddressDeny=
> IPAddressDeny=multicast
> ```
>
> Then restart the service with `sudo systemctl restart crowdsec-cloudflare-list-bouncer.service`.

---

### Uninstallation

#### Debian / Ubuntu

Remove the service and binary while preserving configuration files:

```bash
sudo dpkg -r crowdsec-cloudflare-list-bouncer
```

Purge the package and remove all configuration files:

```bash
sudo dpkg -P crowdsec-cloudflare-list-bouncer
```

#### RHEL / Fedora / AlmaLinux

Remove the package:

```bash
sudo rpm -e crowdsec-cloudflare-list-bouncer
```

</details>

---

<details>
<summary><strong>Docker deployment & Setup</strong></summary>

## Docker Compose

Deploy the bouncer in a rootless, hardened container with a dedicated system user and Docker Secrets for secure credential storage.

### 1. Create System User and Group

```bash
APP_USER=crowdsec-bouncer
APP_UID=<CHOSEN_UID>

getent passwd ${APP_UID}
getent group ${APP_UID}
```

If neither command produces output, create the system user and matching group with a disabled login shell:

```bash
sudo useradd -M -d /home/${APP_USER} -s /usr/sbin/nologin -u ${APP_UID} -U ${APP_USER}
```

### 2. Create Directory Structure

```bash
sudo install -d -m 0700 -o ${APP_USER} -g ${APP_USER} /home/${APP_USER}
sudo -u ${APP_USER} mkdir -p /home/${APP_USER}/{config/cloudflare-list-targets.d,secrets}
```

### 3. Download Configuration and Compose Files

```bash
REPO="https://raw.githubusercontent.com/webstudiobond/crowdsec-cloudflare-list-bouncer/main"

sudo -u ${APP_USER} curl -fsSL ${REPO}/docker/docker-compose.yaml -o /home/${APP_USER}/docker-compose.yaml
sudo -u ${APP_USER} curl -fsSL ${REPO}/docker/.env.example -o /home/${APP_USER}/.env
sudo -u ${APP_USER} curl -fsSL ${REPO}/config/crowdsec-cloudflare-list-bouncer.yaml -o /home/${APP_USER}/config/crowdsec-cloudflare-list-bouncer.yaml
sudo -u ${APP_USER} curl -fsSL ${REPO}/config/cloudflare-list-targets.d/example.yaml -o /home/${APP_USER}/config/cloudflare-list-targets.d/main.yaml
sudo sed -i "s/^APP_UID=.*/APP_UID=${APP_UID}/" /home/${APP_USER}/.env
sudo sed -i "s/^APP_GID=.*/APP_GID=${APP_UID}/" /home/${APP_USER}/.env
```

### 4. Store Secrets via Docker Secrets

Generate a CrowdSec LAPI key and create each secret file using an interactive editor (do not use shell echo commands to avoid storing credentials in shell history):

```bash
sudo cscli bouncers add cloudflare-list-bouncer
```

Paste each credential into its corresponding file:

```bash
sudo -u ${APP_USER} nano /home/${APP_USER}/secrets/cs_lapi_key.txt
sudo -u ${APP_USER} nano /home/${APP_USER}/secrets/cf_api_token.txt
sudo -u ${APP_USER} nano /home/${APP_USER}/secrets/cf_account_id.txt
sudo -u ${APP_USER} nano /home/${APP_USER}/secrets/cf_ban_list_id.txt
```

### 5. Set Secure File Permissions

Restrict file permissions so only the bouncer service user can access configuration files and secrets:

```bash
sudo chmod 0700 /home/${APP_USER}
sudo chmod 0700 /home/${APP_USER}/config /home/${APP_USER}/config/cloudflare-list-targets.d /home/${APP_USER}/secrets
sudo chmod 0600 /home/${APP_USER}/docker-compose.yaml
sudo chmod 0644 /home/${APP_USER}/.env
sudo chmod 0400 /home/${APP_USER}/config/crowdsec-cloudflare-list-bouncer.yaml
sudo chmod 0400 /home/${APP_USER}/config/cloudflare-list-targets.d/main.yaml
sudo chmod 0400 /home/${APP_USER}/secrets/*.txt
```

### 6. Configure Network and CrowdSec Connection

Adjust `CS_LAPI_URL` in `/home/${APP_USER}/.env` based on your architecture:

* **Scenario A — CrowdSec on Host (systemd) listening on default `127.0.0.1:8080`:**
  Because `127.0.0.1` is strictly bound to the host loopback interface, bridge containers cannot route to it directly. Add `network_mode: host` to `docker-compose.yaml` (and remove `extra_hosts`), then set in `.env`:
  ```bash
  CS_LAPI_URL=http://127.0.0.1:8080/
  ```
* **Scenario B — CrowdSec on Host listening on `0.0.0.0:8080` or Docker bridge gateway:**
  Keep the default bridge network with `extra_hosts` in `docker-compose.yaml`, then set in `.env`:
  ```bash
  CS_LAPI_URL=http://host.docker.internal:8080/
  ```
* **Scenario C — CrowdSec running in Docker on the same host:**
  Attach the bouncer service to CrowdSec's Docker network (e.g., `networks: [crowdsec-net]`), then set in `.env`:
  ```bash
  CS_LAPI_URL=http://crowdsec:8080/
  ```
* **Scenario D — Remote CrowdSec LAPI:**
  Set the remote URL directly in `.env`:
  ```bash
  CS_LAPI_URL=https://crowdsec.example.com:8080/
  ```
* **Optional Tuning (`MAX_RESPONSE_BODY_MB`):**
  Streaming LAPI decoding avoids full-slice allocation spikes, and `MAX_RESPONSE_BODY_MB` caps the response body size (default: `16`, min: `16`, max: `512`). For very large synchronized lists (e.g., 100k+ entries in Cloudflare), increase `MAX_RESPONSE_BODY_MB` and raise `mem_limit` in `docker-compose.yaml` accordingly.

### 7. Start the Bouncer

```bash
sudo docker compose -f /home/${APP_USER}/docker-compose.yaml up -d
```

To view logs:

```bash
sudo docker compose -f /home/${APP_USER}/docker-compose.yaml logs -f
```

</details>

---

<details>
<summary><strong>Cloudflare WAF Rule Configuration</strong></summary>

Create a WAF Custom Rule in your zone (**Security** > **WAF** > **Custom rules**):

* **Rule name:** `CrowdSec`
* **Expression:** `ip.src in $crowdsec`
* **Action:** `Block` or `Managed Challenge`

Click **Deploy** to activate edge enforcement.

</details>

---

## Development & Testing

For instructions on building from source, running the test suite, and local verification gates, refer to [DEVELOPMENT](DEVELOPMENT.md).
