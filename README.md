# Sensor Update Enforcer

> [!CAUTION]
> This project is a work in prog-mess. I haven't had the chance to fully battle test this code yet and it's likely missing some things, so **please don't use this in production**. If you do, it's at your own risk -- the code may behave in unexpected ways. I'm hoping to have everything fully complete and tested in the next 2-3 weeks. For now I'm putting this out there just to get something on the internet.

A [CrowdStrike Falcon Foundry](https://www.crowdstrike.com/en-us/platform/next-gen-siem/falcon-foundry/) app that ensures hosts stay up-to-date with their sensor update policy, even when they're only online during blackout windows.

Built with Falcon Foundry Functions (Python) and Foundry Collections for state management. A bundled Foundry workflow runs everything on a schedule, and a **Sensor Release Tracker** UI page (the app's homepage in the Falcon console) shows release standings and update history -- no external infrastructure required.

## The Problem

You have a sensor update policy with a maintenance window (e.g., no updates between 9AM-5PM). Some users are only online during those business hours -- their laptops are closed outside of work. These hosts never hit the maintenance window and fall behind on sensor versions indefinitely.

## The Solution

This app gives hosts a configurable grace period after a new sensor build reaches the policy's target standing. If a host hasn't updated by the time the grace period expires, it gets added to a "force update" host group whose policy pushes the update on the next cloud connection -- regardless of time of day.

Once the host is updated, the app automatically removes it from the force group.

```mermaid
flowchart LR
    SRC["<b>Source Group</b><br/>Policy: N-2<br/>Blackout: 9AM-5PM<br/>All managed hosts"]
    FORCE["<b>Force Group</b><br/>Policy: N-2<br/>No blackout<br/>Only stragglers"]

    SRC -- "Host misses maintenance<br/>window for 3+ days<br/><i>(Phase B)</i>" --> FORCE
    FORCE -- "Host reaches target version<br/><i>(Phase A)</i>" --> SRC
```

## How It Works

Two Foundry Functions run on a bundled scheduled workflow (every 4 hours):

### 1. update-sensor-tracker

Polls the CrowdStrike sensor builds API and keeps one record per build in a Foundry Collection: its current release standing (N, N-1, N-2, or untagged once it ages out), when it was first seen, when it reached its current standing, and its standing history. The "reached its current standing" timestamp is what the grace period counts from.

### 2. enforce-grace-period

Reads the source host group's sensor update policy to determine the target standing (e.g., N-2), then runs in two phases. If several policies are attached to the source group for a platform, the highest-precedence **enabled** one is used -- the one those hosts actually receive. If that policy pins a specific build (no standing), the platform is skipped unless `TARGET_STANDING` is set.

**Phase A - Cleanup (always runs):** Checks hosts in the force update group. If a host's sensor version now meets the source policy's target, it gets removed from the force group -- back to the normal maintenance-window-only policy.

**Phase B - Enforcement (after grace period):** Looks up when the current build at the target standing was promoted to that standing. If the grace period has expired, finds hosts in the source group that are still behind and adds them to the force update group in batches. Hosts that report no usable sensor version are logged and skipped, never forced.

Two safeguards apply to Phase B:

- **Host limit:** at most `MAX_HOSTS_PER_RUN` hosts (default 500) move per run, farthest behind first. The rest wait for later runs and are reported as `hosts_deferred`.
- **Force policy check:** a platform is skipped, with an entry in `errors`, unless the force group has an enabled policy that ranks above the source policy and targets the same build.

### Sensor Release Tracker UI

The app also includes a **Sensor Release Tracker** page (set as the app homepage in the Falcon console, with a nav link) that visualizes the collection: current builds per release standing, per platform, and when each version first appeared. See its own [README](ui/pages/Sensor%20Release%20Tracker/README.md) for development details.

See [ARCHITECTURE.md](ARCHITECTURE.md) for a detailed flow diagram.

---

## Setup Guide

### Prerequisites

You need two CrowdStrike sensor update policies and two host groups. If you already have a maintenance-window policy and host group, you only need to create the force-update side.

### Step 1: Create the Force Update Policy

1. Go to **Host setup and management > Sensor update policies**
2. Create a new policy (e.g., "Force Update - Windows")
3. Set the **target standing** to the **same standing** as your existing source policy (e.g., N-2)
4. **Do not set a maintenance window** -- this policy should update hosts on any cloud connection
5. Set the **precedence higher** (lower number) than your existing source policy -- this ensures when a host is in both groups, the force policy wins

### Step 2: Create the Force Update Host Group

1. Go to **Host setup and management > Host groups**
2. Create a new **static** host group (e.g., "Force Update Hosts")
3. Attach the force update policy from Step 1 to this group
4. Leave the group empty -- the app manages its membership automatically
5. Copy the **Host Group ID** from the group details

### Step 3: Get the Source Host Group ID

1. Find your existing host group that has the maintenance-window sensor update policy attached
2. Copy its **Host Group ID**

### Step 4: Configure Environment Variables

In `manifest.yml`, set the environment variables under the `enforce-grace-period` function. **The committed manifest contains values from my dev environment (including group IDs and `DEBUG_MODE: "true"`) -- replace them with your own:**

```yaml
environment_variables:
  SOURCE_GROUP_ID: "your-source-group-id-here"
  FORCE_UPDATE_GROUP_ID: "your-force-group-id-here"
  GRACE_PERIOD_DAYS: "3"
  MAX_HOSTS_PER_RUN: "500"
  PLATFORMS: "windows"
  DEBUG_MODE: "false"
```

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `SOURCE_GROUP_ID` | Yes | | Host group ID with the maintenance-window policy |
| `FORCE_UPDATE_GROUP_ID` | Yes | | Host group ID with the force-update policy (no blackout) |
| `GRACE_PERIOD_DAYS` | No | `3` | Days to wait after a build reaches the target standing before forcing updates (0-90). An invalid value fails the run instead of falling back to the default |
| `MAX_HOSTS_PER_RUN` | No | `500` | Most hosts moved into the force group per run, across all platforms (0-100000). `0` removes the limit |
| `PLATFORMS` | No | `windows` | Comma-separated platforms to enforce: `windows`, `mac`, `linux` (case-insensitive) |
| `TARGET_STANDING` | No | | Override the standing detected from the source policy (`n`, `n-1`, `n-2`). Needed when the source policy pins a specific build |
| `DEBUG_MODE` | No | `false` | Enable verbose debug logging |

### Step 5: Build the UI and Deploy

The manifest deploys the UI's `dist/` output as-is, so build it first:

From the repository root:

```bash
cd "ui/pages/Sensor Release Tracker"
pnpm install && pnpm build
cd ../../..
foundry apps deploy --change-type Patch --change-log "description of changes"
```

`--change-type` and `--change-log` are required -- omitting them causes a 500 error.

### Step 6: Scheduled Workflow (automatic)

The app bundles a scheduled workflow (`workflows/workflow.yml`) that provisions on install -- no manual workflow setup needed. Every 4 hours it:

1. Runs `update-sensor-tracker` for all platforms (`windows`, `mac`, `linux`)
2. Sleeps 10 minutes
3. Runs `enforce-grace-period` (uses the env var config)

The schedule's timezone is `America/Los_Angeles`; edit `workflows/workflow.yml` before deploying if you want a different cadence or timezone.

### Step 7: Verify with Dry Run

Test what enforcement would do without actually moving hosts:

```json
POST /enforce-grace-period
{
  "dry_run": true
}
```

---

## Usage

### Dry Run

See what would happen without making changes:

```json
POST /enforce-grace-period
{
    "dry_run": true
}
```

### Override Grace Period

Accepts `0`-`90`. Setting `grace_period_days` to `0` triggers immediate enforcement -- useful for testing:

```json
POST /enforce-grace-period
{
    "grace_period_days": 0
}
```

### Override Platforms

```json
POST /enforce-grace-period
{
    "platforms": ["windows", "mac"]
}
```

### Track All Platforms

```json
POST /update-sensor-tracker
{
    "platforms": ["windows", "mac", "linux"]
}
```

`update-sensor-tracker` also accepts an optional `stage` parameter (default `"prod"`) to query a different sensor build stage.

---

## Response Examples

### update-sensor-tracker

```json
{
    "success": true,
    "timestamp": 1711756800,
    "summary": {
        "total_api_records": 13,
        "new_entries_created": 1,
        "entries_updated": 2,
        "existing_entries_skipped": 10,
        "errors": 0
    },
    "new_entries": [...],
    "updated_entries": [...],
    "skipped_entries": [...],
    "errors": []
}
```

### enforce-grace-period

```json
{
    "success": true,
    "dry_run": false,
    "timestamp": 1711756800,
    "grace_period_days": 3,
    "policy_targets": {
        "windows": "n-2"
    },
    "cleanup": {
        "hosts_evaluated": 5,
        "hosts_removed": 2,
        "removed_hosts": [
            {"device_id": "abc123", "hostname": "LAPTOP-1", "platform": "Windows", "agent_version": "7.14.20407"}
        ]
    },
    "enforcement": {
        "platforms_checked": 1,
        "platforms_expired": 1,
        "hosts_added": 3,
        "platform_details": [{
            "platform": "windows",
            "target_standing": "n-2",
            "target_version": "7.14.20407",
            "grace_period_expired": true,
            "days_since_release": 4.2,
            "stale_hosts_found": 3,
            "hosts_added": 3,
            "hosts_deferred": 0
        }],
        "added_hosts": [
            {"device_id": "def456", "hostname": "LAPTOP-2", "platform": "Windows", "agent_version": "7.13.20103"}
        ]
    },
    "errors": []
}
```

---

## API Scopes

The app requires these OAuth scopes (configured in `manifest.yml`):

| Scope | Purpose |
|-------|---------|
| `sensor-update-policies:read` | Detect source policy target standing and fetch sensor builds |
| `devices:read` | Query host details and sensor versions |
| `host-group:read` | Query group membership |
| `host-group:write` | Add/remove hosts from the force update group |

### Restrict Who Can Use the App

As committed, every artifact has `permissions: []`, so any Falcon console user in your CID can open the page and read **and write** the collection. The enforcer trusts the timestamps stored there. To limit access to one role:

1. Create the permission and its role with the Foundry CLI (it generates the IDs in `manifest.yml`):

   ```bash
   foundry auth permissions create --key "sensor-enforcer:access" \
     --name "Sensor Update Enforcer Access" --description "Access to Sensor Update Enforcer" \
     --role-name "Sensor Update Enforcer Operator" --role-description "Operates Sensor Update Enforcer" \
     --no-prompt
   ```

2. Add `"sensor-enforcer:access"` to the `permissions` list of the collection, the UI page, its navigation link and both functions.
3. Deploy, then assign the role to yourself and your operators in the console **before** releasing, so you don't lock yourselves out.
4. Release, then trigger the scheduled workflow once and confirm both functions still succeed.

---

## Pre-Production Checklist

- [ ] Source host group has a sensor update policy with a maintenance window
- [ ] Force host group has a sensor update policy with **no** maintenance window
- [ ] Both policies target the **same standing** (e.g., N-2)
- [ ] Force policy has **higher precedence** (lower number) than the source policy
- [ ] `SOURCE_GROUP_ID` is set to the correct host group ID
- [ ] `FORCE_UPDATE_GROUP_ID` is set to the correct host group ID
- [ ] UI built (`pnpm build`) and app deployed with `foundry apps deploy --change-type ... --change-log ...`
- [ ] `update-sensor-tracker` has been run at least once (collection has data)
- [ ] Access restricted to a role (see [Restrict Who Can Use the App](#restrict-who-can-use-the-app))
- [ ] Dry run of `enforce-grace-period` returns expected results
- [ ] The bundled scheduled workflow ("Sensor Update Enforcer - Scheduled") is active

---

## Troubleshooting

**Phase B never runs / "No version found in collection"**
- Run `update-sensor-tracker` first to populate the collection
- Verify the source group's policy has a tagged build string (not untagged) -- or set the `TARGET_STANDING` env var to specify the standing manually

**Hosts aren't being added to the force group**
- Check that `GRACE_PERIOD_DAYS` has elapsed since the target build was promoted to its standing (`days_since_release` in the response's `platform_details`)
- Use `dry_run: true` to see what the app would do
- Verify `SOURCE_GROUP_ID` points to the correct group
- Check that the source policy is actually attached to the source group
- If `hosts_deferred` is above 0, the run hit `MAX_HOSTS_PER_RUN`; the remaining hosts move in later runs
- A `check-force-policy` entry in `errors` means the force group's policy is missing, disabled, outranked by the source policy, or targets a different build

**Hosts aren't being removed after updating**
- Phase A cleanup runs every cycle -- it will catch up on the next scheduled run
- Verify the host's `agent_version` actually meets the target (check the response)
- Hosts on platforms not listed in `PLATFORMS` are skipped

**A platform is skipped with "pinned to build ... with no release standing"**
- The highest-precedence enabled policy on the source group pins a specific build, so there is no standing to enforce. Set `TARGET_STANDING` if you want to enforce one anyway

**Response shows 207 (partial success)**
- Some API operations failed. Check the `errors` array in the response -- each entry carries the Falcon API's own status and message
- Only hosts whose add/remove call succeeded are listed in `added_hosts` / `removed_hosts`
- Common cause: rate limiting on very large batch operations (thousands of hosts)

**Response is a 4xx/5xx instead of 200/207**
- 400: a setting is missing or invalid (the message names it)
- Any other status from reading the source policy or force group is the Falcon API's own error, passed through unchanged

---

## Development

Run each function's tests in a virtual environment (CI uses Python 3.14):

```bash
python3 -m venv .venv
.venv/bin/pip install -r functions/enforce-grace-period/requirements.txt pytest
(cd functions/enforce-grace-period && ../../.venv/bin/python -m pytest -q)
(cd functions/update-sensor-tracker && ../../.venv/bin/python -m pytest -q)
```

A repo-root `.venv` is never deployed. `__pycache__/` directories left by test runs are excluded through the manifest's `ignored` list.

CI (`.github/workflows/ci.yml`) runs both test suites, builds the UI, and fails if the committed `src/dist` doesn't match the source.

---

## Project Structure

```
.
├── manifest.yml                           # Foundry app manifest
├── README.md
├── ARCHITECTURE.md                        # Detailed flow diagram (Mermaid)
├── collections/
│   └── sensor_release_tracker.json        # Foundry Collection schema
├── functions/
│   ├── update-sensor-tracker/             # Foundry Function: version tracking
│   │   ├── main.py
│   │   ├── test_main.py
│   │   ├── requirements.txt
│   │   ├── request_schema.json
│   │   └── response_schema.json
│   └── enforce-grace-period/              # Foundry Function: grace period enforcement
│       ├── main.py
│       ├── test_main.py
│       ├── requirements.txt
│       ├── request_schema.json
│       └── response_schema.json
├── ui/
│   └── pages/
│       └── Sensor Release Tracker/        # UI page: release standings dashboard (React + Vite)
├── workflows/
│   └── workflow.yml                       # Bundled scheduled workflow (provisions on install)
└── .github/workflows/ci.yml               # Tests + UI build check
```
