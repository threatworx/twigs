# twigs azure-cspm: Azure cloud security posture checks

`twigs azure-cspm` checks Azure subscriptions and Microsoft Entra ID tenants for
security misconfigurations: 231 checks across 30 services, including
14 Azure CycleCloud checks. It replaces the deprecated `twigs azure_cis` mode.

The checks are ThreatWorx's own. They are written from Microsoft's public
guidance: the Microsoft cloud security benchmark (MCSB), Azure Policy built-in
definitions, Defender for Cloud recommendations and the Microsoft Learn
security baselines. Each check links to the Microsoft documentation it is
based on and lists the MCSB controls it maps to. The check text is not taken
from any CIS benchmark.

See [Standards](#standards) for the mapping to CIS, NIST, PCI DSS and others.

## Usage

```bash
az login --service-principal -u <appId> -p "$TWIGS_SP_SECRET" --tenant <tenant-id>

twigs -v --handle <handle> --token <token> --instance <instance> azure-cspm
twigs ... azure-cspm --subscriptions "prod,3f1c...e2"   # only these subscriptions (IDs or names)
```

`azure_cspm` (with an underscore) is accepted as an alias.

There are no credential options. twigs uses the existing Azure CLI login: a
user, a service principal with a secret or certificate, or a managed identity.
It scans every enabled subscription that `az account list --refresh` returns
for that login, across all tenants in the CLI profile. Use `--subscriptions`
to scan only some of them.

## What gets reported

| Asset | Asset ID | Name | Attack surface label | Issues |
|---|---|---|---|---|
| One per subscription | subscription ID | subscription name | `Cloud::Azure::Subscription` | all subscription and resource checks, including CycleCloud |
| One per Entra ID tenant (only if the Graph checks could run) | tenant ID | `<organisation> (Microsoft Entra ID)` | `Cloud::Azure::Tenant` | `azure-cspm-entra-*` checks |

Asset tags are `Azure`, `CSPM`, plus `Azure Subscription`, `Microsoft Entra ID`
or `CycleCloud` (added to subscriptions where a CycleCloud server or cluster
nodes were found).

Each finding is a configuration issue with these fields:

- `twc_id`: the check ID (`azure-cspm-<service>-<nnn>`).
- `type`: `Azure CSPM`.
- `rating`: 1 = Info, 2 = Low, 3 = Medium, 4 = High, 5 = Critical, set per check.
- `object_id`: the lowercased ARM resource ID. Settings that are not resources
  get a stable ID instead, for example
  `/subscriptions/<id>/providers/microsoft.security/pricings/storageaccounts`
  or `/tenants/<id>/policies/authorizationpolicy`. Several findings for the
  same resource and check are merged into one issue.
- `details`: category, subscription or tenant, resource, description,
  related controls, rationale, the evidence found, remediation, references and
  severity.

### Migrating from `twigs azure_cis`

`azure_cis` reported one asset per tenant, with the ID you chose in
`--assetid`. `azure-cspm` reports one asset per subscription. The two
therefore don't overwrite each other:

1. Run `azure-cspm` on the same schedule that `azure_cis` used.
2. Stop the `azure_cis` job.
3. Retire the old `azure_cis` asset in ThreatWorx.

The CycleCloud checks are reimplemented in `azure-cspm` with new IDs
(`azure-cspm-cyclecloud-001` to `-014` replace `azure-cyclecloud-cc-1` to
`-14`, in the same order) and type `Azure CSPM`, and are reported on the
subscription assets.

## How it works

1. **Discovery.** Runs `az cloud show` (so Azure Government and Azure China
   work), then `az account list --refresh`. If the refresh fails, it falls back
   to the subscription list cached at login. Disabled, deleted and expired
   subscriptions are skipped.
2. **Per tenant.** `az rest` uses the token of the active subscription's
   tenant, so twigs switches the CLI context once per tenant (`az account set`,
   verified with `az account show`). It scans the login's own tenant first, and
   restores the original subscription at the end.
3. **Inventory.** Uses Azure Resource Graph through `az rest`, so no CLI
   extension is needed. One paged query covers the common resource types in
   every subscription of the tenant, with smaller queries for role
   assignments, policy assignments, backup items and management group
   ancestry.
4. **Settings Resource Graph doesn't return.** These are read with ARM REST:
   Defender plans, security contacts, diagnostic settings, firewall rules,
   auditing, TDE, App Service configuration, blob service properties, budgets,
   quotas and AKS versions. Requests are batched through the ARM `/batch`
   endpoint where possible, and sent one at a time if that isn't available.
5. **Microsoft Graph** for the Entra ID checks and for resolving role
   assignment principals. **Key Vault data plane** for key, secret and
   certificate expiry.
6. **CycleCloud.** The CycleCloud server (marketplace image), cluster nodes
   (`CycleCloudCluster` / `ClusterId` tags) and locker storage accounts (in the
   server's resource group) are found in the same inventory, and only
   subscriptions that have them get CycleCloud findings. So that each problem
   is reported once, the generic checks for encryption at host, SSH/RDP
   exposure, storage account settings and GPU quota skip the resources and
   regions that a CycleCloud check covers.

A typical scan makes a few dozen to a few hundred `az` calls, depending on the
number of tenants, subscriptions and resources with child settings. Throttled
requests (HTTP 429) are retried with exponential backoff.

### Not evaluated vs. passed

A check that can't run is never reported as passing. This happens, for
example, when a permission is missing, an API isn't available for the
subscription's offer type, or a key vault firewall blocks the scanner. Such
checks are:

- **Not evaluated** (the whole check, for example the Entra checks without
  Graph permission): listed as warnings at the end of the run.
- **Partially evaluated** (some resources or subscriptions couldn't be read):
  counted at INFO level and listed with `-vv`.

A subscription whose tenant can't be used (for example `az account set` fails,
or Resource Graph is denied) is not scanned and produces **no asset**, so its
existing issues stay open rather than being closed by an empty report. Within
a scanned subscription, ThreatWorx replaces the full issue list. If a check
was not evaluated for that run, open issues from it will close until the check
can run again. Watch the warnings.

twigs exits with an error only if no subscription could be scanned.

## Permissions

| Scope | Role / permission | Needed for |
|---|---|---|
| Tenant Root Group (or each subscription) | **Reader** | everything except the rows below |
| Tenant Root Group | **Key Vault Reader** (RBAC-mode vaults); for vaults using access policies, a policy with *List* on keys, secrets and certificates | `azure-cspm-keyvault-006/007/008` (expiry). Reads metadata only, never secret values |
| Microsoft Graph application permissions, with admin consent | **Policy.Read.All** and **Directory.Read.All** | `azure-cspm-entra-*`, `azure-cspm-governance-005/006` |
| Microsoft Graph application permission, with admin consent (optional) | **AuditLog.Read.All**, and Microsoft Entra ID P1 | `azure-cspm-entra-016/017/018` (inactive users, users without MFA) |
| Microsoft Graph application permission, with admin consent (optional) | **RoleManagement.Read.Directory**, and Microsoft Entra ID P2 | `azure-cspm-entra-014` (permanent admin roles) |
| Network | outbound HTTPS to `management.azure.com`, `graph.microsoft.com`, `*.vault.azure.net` (or the sovereign cloud equivalents) | Key Vault data plane checks need network access to each vault |

No check needs write access, `listKeys` or any other action that returns
secrets. If a permission is missing, the affected checks show up as not
evaluated. The rest of the scan is unaffected.

### Service principal setup

twigs scans exactly the subscriptions that `az account list` shows for the
logged-in identity. A service principal sees only the enabled subscriptions
of its own tenant on which it has an Azure role (directly or through a
management group above them). The log line `Found N enabled subscription(s)
in M tenant(s): ...` shows what will be scanned.

The steps below create a service principal that sees every subscription in a
tenant. Run them as a tenant administrator.

**Prerequisite.** Assigning a role at the Tenant Root Group needs Owner or
User Access Administrator at that scope, which no one has by default. A Global
Administrator can grant it to themselves temporarily (Entra ID > Properties >
"Access management for Azure resources" = Yes, or the command below), then
log out and in again. Remove it again at the end.

```bash
az rest --method post --url "/providers/Microsoft.Authorization/elevateAccess?api-version=2016-07-01"
```

**1. Create the service principal.**

```bash
TENANT=<tenant-id>
ROOT_MG=/providers/Microsoft.Management/managementGroups/$TENANT   # Tenant Root Group
az ad sp create-for-rbac --name twigs-azure-cspm --years 1
#   Store the password (secret) in a vault; it can't be read back later.
APPID=<appId from the output>
```

**2. Azure roles at the Tenant Root Group.**

```bash
az role assignment create --assignee $APPID --role "Reader" --scope $ROOT_MG
# Optional, for key / secret / certificate expiry (metadata only, never values):
az role assignment create --assignee $APPID --role "Key Vault Reader" --scope $ROOT_MG
#   Vaults using access policies need a policy per vault:
#   az keyvault set-policy --name <vault> --spn $APPID \
#      --key-permissions list --secret-permissions list --certificate-permissions list
```

**3. Microsoft Graph permissions** (optional, for the Entra ID checks and
`governance-005/006`):

```bash
# 00000003-0000-0000-c000-000000000000 = Microsoft Graph
# 246dd0d5-5bd0-4def-940b-0421030a5b68 = Policy.Read.All (application)
# 7ab1d382-f21e-4acd-a863-ba3e13f7da61 = Directory.Read.All (application)
az ad app permission add --id $APPID \
   --api 00000003-0000-0000-c000-000000000000 \
   --api-permissions 246dd0d5-5bd0-4def-940b-0421030a5b68=Role 7ab1d382-f21e-4acd-a863-ba3e13f7da61=Role
az ad app permission admin-consent --id $APPID
```

For `entra-014` also grant `RoleManagement.Read.Directory`. Look up its ID and
add it the same way:

```bash
ROLE=$(az ad sp show --id 00000003-0000-0000-c000-000000000000 \
   --query "appRoles[?value=='RoleManagement.Read.Directory'].id" -o tsv)
az ad app permission add --id $APPID --api 00000003-0000-0000-c000-000000000000 --api-permissions $ROLE=Role
az ad app permission admin-consent --id $APPID
```

**4. Log in and verify.**

```bash
az login --service-principal -u $APPID -p "$TWIGS_SP_SECRET" --tenant $TENANT
az account list --refresh -o table           # every subscription listed is scanned
az role assignment list --assignee $APPID --all -o table
```

Role assignments can take a few minutes to take effect. If a subscription is
missing, check that it is in this tenant, under the Tenant Root Group and
enabled, then log in again.

**5. Remove the elevated access** from the prerequisite step:

```bash
az role assignment delete --assignee <your-user-object-id> --role "User Access Administrator" --scope /
```

**Scanning more than one tenant.** Make the app multi-tenant
(`az ad app update --id $APPID --sign-in-audience AzureADMultipleOrgs`). In
each other tenant an administrator creates its service principal
(`az ad sp create --id $APPID`) and repeats steps 2 and 3. Then `az login`
once per tenant before running twigs; all their subscriptions are scanned in
one run.

**Secrets.** Read the secret from an environment variable or secret store
rather than typing it on the command line. Rotate it before it expires
(`az ad app credential reset --id $APPID --years 1`): once it has expired,
`az login` fails and nothing is scanned. To use a certificate instead, create
the service principal with `--create-cert` and log in with
`az login --service-principal -u $APPID --certificate <pem-file> --tenant $TENANT`.

## Detecting abuse early

The `azure-cspm-threat-*` checks look for signs that someone is misusing the
subscription, for example for crypto mining. They report changes from the last
7 days, so run `azure-cspm` often (hourly if possible) where this matters. A
finding closes by itself once the change is older than 7 days, so investigate
it before then.

- They only see what happened up to the last scan. Use Azure alerts for
  real-time warning; `logging-013/014` report when those are missing.
- They need only Reader. The activity log is read directly from Azure, so it
  doesn't have to be exported.
- `threat-001` treats machines with CycleCloud tags as cluster nodes. Someone
  who copies the tags, or submits mining jobs to a real cluster, is not found
  by it. `threat-002` and `threat-003` do include cluster nodes.
- `threat-003` compares against 30 days of activity. If a subscription has too
  many events to read, it is logged as partially evaluated.
- `threat-005` doesn't see quota requests made through a support ticket.

### Spending checks

`cost-005` and `cost-006` compare the last 7 days with the 28 days before.
A spike must be well above the usual daily cost and above the regular busy
days, so weekly cluster jobs don't trigger it. Adjust the limits with
environment variables (amounts are in the billing currency):

| Variable | Default | Meaning |
|---|---|---|
| `TWIGS_AZURE_COST_SPIKE_FACTOR` | 3 | times the usual daily cost |
| `TWIGS_AZURE_COST_SPIKE_MIN` | 100 | minimum amount above the usual daily cost |
| `TWIGS_AZURE_COST_NEW_MIN` | 50 | minimum 7-day cost of a new region or service |

Cost data often arrives 8 to 24 hours late. Reader is normally enough, but a
partner or Enterprise Agreement administrator can hide costs; the checks are
then logged as partially evaluated. The cost API allows few requests, so scans
of many subscriptions can slow down here.

## Standards

Each finding has a "Related controls" section after its description. Every
check lists its Microsoft cloud security benchmark (MCSB) controls. Where they
apply, these are added:

| Standard | Source of the mapping |
|---|---|
| NIST SP 800-53 Rev. 5, NIST CSF 2.0, PCI DSS 4.0.1, SOC 2, GDPR | Microsoft's regulatory compliance initiatives in Azure Policy |
| HIPAA | Same; Microsoft maps to HITRUST CSF control references, not to sections of the HIPAA rule |
| NIS2 | Same; only Articles 21 and 23, because the other articles don't address companies |
| ISO/IEC 27001:2022 | Microsoft's initiative for the 2013 edition, converted to 2022 Annex A numbers |
| CIS Microsoft Azure Foundations Benchmark | v3.0.0 and v2.0.0 from Microsoft's initiatives (v1.4.0 if nothing newer matches); v6.0.0 looked up in the open source Prowler project |

- The mapping is a cross-reference. It is **not** a compliance assessment: a
  standard has many controls that no Azure scan can check, and a subscription
  without findings is not automatically compliant.
- Microsoft's mapping is broad, especially for PCI DSS and GDPR. Let an auditor
  decide which controls apply to you.
- The four MFA checks (`entra-001/002/017/018`) are mapped by ThreatWorx,
  because Microsoft retired the policies for them.
- Checks without a counterpart, such as most cost, threat and CycleCloud
  checks, only list MCSB.

Only control numbers are included, no text of the standards. `cis.py` contains
the CIS numbers. `standards_data.py` contains the others, and is regenerated
with `python3 -m twigs.azure_cspm.standards_update`.

## Known limitations

- **Just-in-time access** (`network-017`) is only checked where Defender for
  Servers is enabled, because the feature needs it.
- **Defender for SQL on machines** (`defender-018`) only knows about SQL Server
  VMs registered with the SQL IaaS Agent extension or Azure Arc.
- **VM updates** (`compute-009`) relies on Azure Update Manager assessments. A
  stopped VM without a recent assessment is logged as partially evaluated.
  Uniform scale sets are covered by `compute-008` instead.
- **Endpoint protection** (`compute-010`) is judged from VM extensions and
  Defender for Cloud data. A product installed only inside the operating
  system can't be seen and is reported as not detected.
- **Resource locks** (`governance-008`) covers key vaults, storage accounts,
  backup vaults and database servers. Azure doesn't say which resources are
  critical, so it checks all of them.
- **Activity log retention** (`logging-012`) can't be determined when the log
  only goes to an event hub or partner solution, or when a destination isn't
  readable. It is then logged as partially evaluated.
- **Network exposure** (`network-001/002`):
  - Covered: NIC and subnet NSG rules for VMs and scale sets with instance
    public IPs.
  - Not covered: load balancer inbound NAT and load-balancing rules,
    application security groups, destination address prefixes in rules, Azure
    Firewall DNAT rules and NVA routing.
  - A deny rule scoped by destination address is treated as applying to the
    target, so results lean towards reporting exposure.
- **Activity log alerts** count only when they are enabled, have an action
  group and are scoped to the whole subscription. Alerts managed by Microsoft
  Sentinel analytics rules are not detected.
- **Management group role and policy assignments** are evaluated when Resource
  Graph returns them for the scanning identity (Reader at the Tenant Root Group
  gives this).
- **Language runtime end of life** (`appservice-007`) uses a built-in table of
  upstream end-of-life dates for Python, Node.js, PHP and .NET. Java and
  custom containers are not evaluated.
- **Entra ID:**
  - Conditional Access evaluation recognises the usual "all users / all apps
    require MFA" and "block legacy authentication" policy shapes. Policies
    split across many groups may be reported as missing.
  - Tenants without an Entra ID P1 licence are evaluated against security
    defaults.
  - Global Administrator counts include only active assignments, not
    PIM-eligible ones.
- **Not covered (operating system level):** guest OS hardening, installed
  agents and in-cluster Kubernetes configuration. twigs host and Kubernetes
  scans cover these.

## Tests

Offline tests run twigs against a fake `az` that serves simulated tenants. One
tenant is set up so that every check fails, and one so that none do. The tests
also cover paging, throttling, missing batch support, denied permissions,
tenant switching and the twigs CLI end to end:

```bash
python3 -m unittest tests.azure_cspm.test_azure_cspm -v
```

After adding or changing checks, regenerate the catalog below with
`python3 -m twigs.azure_cspm.catalog` and paste it between the markers. A test
fails if a check is missing from this file.

## Check catalog

<!-- catalog:start -->
### Compute

| ID | Severity | Check | MCSB | CIS Azure | Needs |
|---|---|---|---|---|---|
| `azure-cspm-compute-001` | Low (2) | VM disks and cache are not encrypted at host | DP-4 |  |  |
| `azure-cspm-compute-002` | Low (2) | VM uses unmanaged disks | DP-4 | v2.0.0: 7.2 |  |
| `azure-cspm-compute-003` | Info (1) | VM does not use Trusted Launch | PV-3 | v3.0.0: 8.11 |  |
| `azure-cspm-compute-004` | Low (2) | Secure Boot or vTPM disabled on a Trusted Launch VM | PV-3 | v3.0.0: 8.11 |  |
| `azure-cspm-compute-005` | Medium (3) | Linux VM allows password authentication | IM-6 |  |  |
| `azure-cspm-compute-006` | Low (2) | VM is not backed up | BR-1 |  |  |
| `azure-cspm-compute-007` | Info (1) | Managed disk can be exported from any network | NS-2 | v3.0.0: 8.5 |  |
| `azure-cspm-compute-008` | Info (1) | Scale set automatic OS image upgrades are disabled | PV-6 |  |  |
| `azure-cspm-compute-009` | Medium (3) | VM is missing security updates or is not assessed for them | PV-6 | v2.0.0: 2.1.13 |  |
| `azure-cspm-compute-010` | Medium (3) | No endpoint protection detected on the VM | ES-1, ES-2 | v1.4.0: 7.6 |  |
| `azure-cspm-compute-011` | Low (2) | VM is not scanned for vulnerabilities | PV-5 |  |  |

### Storage

| ID | Severity | Check | MCSB | CIS Azure | Needs |
|---|---|---|---|---|---|
| `azure-cspm-storage-001` | Medium (3) | Storage account accepts unencrypted HTTP requests | DP-3 | v6.0.0: 9.3.4; v3.0.0: 4.1; v2.0.0: 3.1 |  |
| `azure-cspm-storage-002` | Medium (3) | Storage account allows TLS versions older than 1.2 | DP-3 | v6.0.0: 9.3.6; v3.0.0: 4.15; v2.0.0: 3.15 |  |
| `azure-cspm-storage-003` | High (4) | Storage account permits anonymous blob access | DP-2, NS-2 | v6.0.0: 9.3.8; v2.0.0: 3.7 |  |
| `azure-cspm-storage-004` | Low (2) | Storage account allows shared key authorization | IM-1 | v6.0.0: 9.3.1.3 |  |
| `azure-cspm-storage-005` | Medium (3) | Storage account is reachable from all networks | NS-2 | v6.0.0: 9.3.2.2, 9.3.2.3; v3.0.0: 4.7; v2.0.0: 3.8 |  |
| `azure-cspm-storage-006` | Low (2) | Blob soft delete is not enabled | BR-1 | v6.0.0: 9.2.1 |  |
| `azure-cspm-storage-007` | Low (2) | Container soft delete is not enabled | BR-1 | v6.0.0: 9.2.2 |  |
| `azure-cspm-storage-008` | Low (2) | Storage account allows cross-tenant object replication | DP-2 | v6.0.0: 9.3.7 |  |
| `azure-cspm-storage-009` | Info (1) | Storage account key expiration policy is not set | IM-8 | v6.0.0: 9.3.1.1 |  |
| `azure-cspm-storage-010` | Info (1) | Blob versioning is not enabled | BR-1 | v6.0.0: 9.2.3 |  |
| `azure-cspm-storage-011` | Low (2) | File share soft delete is not enabled | BR-1 | v6.0.0: 9.1.1 |  |
| `azure-cspm-storage-012` | Info (1) | File shares accept older SMB versions or encryption | DP-3 | v6.0.0: 9.1.2, 9.1.3 (for SMB version and encryption respectively) |  |

### Key Vault

| ID | Severity | Check | MCSB | CIS Azure | Needs |
|---|---|---|---|---|---|
| `azure-cspm-keyvault-001` | Low (2) | Key Vault uses access policies instead of Azure RBAC | PA-7 | v6.0.0: 8.3.6; v3.0.0: 3.3.6; v2.0.0: 8.6 |  |
| `azure-cspm-keyvault-002` | Medium (3) | Key Vault purge protection is not enabled | DP-8, BR-2 | v6.0.0: 8.3.5; v3.0.0: 3.3.5; v2.0.0: 8.5 |  |
| `azure-cspm-keyvault-003` | Medium (3) | Key Vault soft delete is disabled | DP-8 | v3.0.0: 3.3.5; v2.0.0: 8.5 |  |
| `azure-cspm-keyvault-004` | Medium (3) | Key Vault is reachable from all networks | NS-2 | v6.0.0: 8.3.7 |  |
| `azure-cspm-keyvault-005` | Low (2) | Key Vault audit logging is not enabled | LT-3 | v6.0.0: 6.1.1.4; v3.0.0: 6.1.4; v2.0.0: 5.1.5 |  |
| `azure-cspm-keyvault-006` | Low (2) | Key Vault keys without an expiration date | DP-6 | v6.0.0: 8.3.1, 8.3.2; v3.0.0: 3.3.1, 3.3.2; v2.0.0: 8.1, 8.2 (which one depends on whether the vault uses Azure RBAC) | Key Vault Reader (data plane metadata) and network access to the vault |
| `azure-cspm-keyvault-007` | Low (2) | Key Vault secrets without an expiration date | IM-8 | v6.0.0: 8.3.3, 8.3.4; v3.0.0: 3.3.3, 3.3.4; v2.0.0: 8.3, 8.4 (which one depends on whether the vault uses Azure RBAC) | Key Vault Reader (data plane metadata) and network access to the vault |
| `azure-cspm-keyvault-008` | Medium (3) | Key Vault certificates expired or expiring soon | DP-7 |  | Key Vault Reader (data plane metadata) and network access to the vault |
| `azure-cspm-keyvault-009` | Info (1) | Key Vault keys are not rotated automatically | DP-6 | v6.0.0: 8.3.9; v2.0.0: 8.8 |  |

### Network

| ID | Severity | Check | MCSB | CIS Azure | Needs |
|---|---|---|---|---|---|
| `azure-cspm-network-001` | Critical (5) | Virtual machine management ports reachable from the Internet | NS-1, NS-2 | v6.0.0: 7.1, 7.2; v2.0.0: 6.1, 6.2 (for RDP and SSH respectively) |  |
| `azure-cspm-network-002` | High (4) | High-risk service ports reachable from the Internet | NS-1 |  |  |
| `azure-cspm-network-003` | High (4) | NSG allows all inbound ports from the Internet | NS-1 | v6.0.0: 7.1, 7.2, 7.4; v2.0.0: 6.1, 6.2 |  |
| `azure-cspm-network-004` | Low (2) | Subnet in use without a network security group | NS-1 | v6.0.0: 7.11 |  |
| `azure-cspm-network-005` | Low (2) | Network Watcher is not enabled in a region with virtual networks | LT-4 | v6.0.0: 7.6; v3.0.0: 7.6; v2.0.0: 6.6 |  |
| `azure-cspm-network-006` | Low (2) | Virtual network traffic is not captured by flow logs | LT-4 | v6.0.0: 6.1.1.5, 6.1.1.6; v2.0.0: 5.1.6 |  |
| `azure-cspm-network-007` | Info (1) | Flow log retention shorter than 90 days | LT-6 | v6.0.0: 7.5, 7.8 (for NSG and VNet flow logs respectively) |  |
| `azure-cspm-network-008` | Info (1) | Internet-facing virtual network without DDoS protection | NS-5 | v6.0.0: 8.5 |  |
| `azure-cspm-network-009` | Medium (3) | Internet-facing Application Gateway without a web application firewall | NS-6 | v6.0.0: 7.10 |  |
| `azure-cspm-network-010` | Medium (3) | Web application firewall is disabled or in detection mode | NS-6 |  |  |
| `azure-cspm-network-011` | Info (1) | Unattached public IP address | AM-3 |  |  |
| `azure-cspm-network-012` | Medium (3) | Application Gateway TLS policy allows TLS 1.0 or 1.1 | DP-3 | v6.0.0: 7.12 |  |
| `azure-cspm-network-013` | Low (2) | Azure Firewall threat intelligence filtering is off | NS-3 |  |  |
| `azure-cspm-network-014` | Medium (3) | Front Door endpoint without a web application firewall | NS-6 |  |  |
| `azure-cspm-network-015` | Low (2) | VM network interface has IP forwarding enabled | NS-3 |  |  |
| `azure-cspm-network-016` | Medium (3) | Point-to-site VPN accepts users without Microsoft Entra ID | IM-1, IM-6 | v6.0.0: 7.9 |  |
| `azure-cspm-network-017` | Low (2) | VM management ports stay open without just-in-time access | PA-2, NS-1 |  |  |

### Logging and Monitoring

| ID | Severity | Check | MCSB | CIS Azure | Needs |
|---|---|---|---|---|---|
| `azure-cspm-logging-001` | Medium (3) | Subscription activity log is not exported | LT-3, LT-5 | v6.0.0: 6.1.1.1 |  |
| `azure-cspm-logging-002` | Low (2) | Activity log export is missing security relevant categories | LT-3 | v6.0.0: 6.1.1.2; v2.0.0: 5.1.2 |  |
| `azure-cspm-logging-003` | Info (1) | Log Analytics workspace retains data for less than 90 days | LT-6 |  |  |
| `azure-cspm-logging-004` | Low (2) | No activity log alert for policy assignment changes | LT-1 | v6.0.0: 6.1.2.1, 6.1.2.2; v3.0.0: 6.2.1, 6.2.2; v2.0.0: 5.2.1, 5.2.2 |  |
| `azure-cspm-logging-005` | Low (2) | No activity log alert for network security group changes | LT-1 | v6.0.0: 6.1.2.3, 6.1.2.4; v2.0.0: 5.2.3, 5.2.4 |  |
| `azure-cspm-logging-006` | Low (2) | No activity log alert for role assignment changes | LT-1 |  |  |
| `azure-cspm-logging-007` | Low (2) | No activity log alert for SQL server firewall rule changes | LT-1 | v6.0.0: 6.1.2.7, 6.1.2.8; v2.0.0: 5.2.7, 5.2.8 |  |
| `azure-cspm-logging-008` | Info (1) | No activity log alert for public IP address changes | LT-1 | v6.0.0: 6.1.2.9, 6.1.2.10 |  |
| `azure-cspm-logging-009` | Info (1) | No Service Health alert | IR-2 | v6.0.0: 6.1.2.11 |  |
| `azure-cspm-logging-010` | Low (2) | Resource logs are not collected for a security relevant service | LT-3 | v6.0.0: 6.1.4; v2.0.0: 5.4 |  |
| `azure-cspm-logging-011` | Low (2) | No activity log alert for security solution and security policy changes | LT-1 | v6.0.0: 6.1.2.5, 6.1.2.6; v2.0.0: 5.2.5, 5.2.6 (for security solution changes) |  |
| `azure-cspm-logging-012` | Low (2) | Activity log is kept for less than one year | LT-6 |  |  |
| `azure-cspm-logging-013` | Low (2) | No alert for new virtual machines | LT-1, IR-3 |  |  |
| `azure-cspm-logging-014` | Low (2) | No alert for quota changes | LT-1, IR-3 |  |  |

### Defender for Cloud

| ID | Severity | Check | MCSB | CIS Azure | Needs |
|---|---|---|---|---|---|
| `azure-cspm-defender-001` | Medium (3) | Microsoft Defender for Servers is not enabled | LT-1 | v6.0.0: 8.1.3.1; v3.0.0: 3.1.3.1; v2.0.0: 2.1.1 |  |
| `azure-cspm-defender-002` | Medium (3) | Microsoft Defender for Storage is not enabled | LT-1 | v6.0.0: 8.1.5.1; v3.0.0: 3.1.5.1; v2.0.0: 2.1.7 |  |
| `azure-cspm-defender-003` | Medium (3) | Microsoft Defender for Azure SQL Databases is not enabled | LT-1 | v6.0.0: 8.1.7.3; v3.0.0: 3.1.7.3; v2.0.0: 2.1.3, 2.1.4 |  |
| `azure-cspm-defender-004` | Low (2) | Microsoft Defender for App Service is not enabled | LT-1 | v6.0.0: 8.1.6.1; v3.0.0: 3.1.6.1; v2.0.0: 2.1.2 |  |
| `azure-cspm-defender-005` | Medium (3) | Microsoft Defender for Key Vault is not enabled | LT-1 | v6.0.0: 8.1.8.1; v3.0.0: 3.1.8.1; v2.0.0: 2.1.10 |  |
| `azure-cspm-defender-006` | Medium (3) | Microsoft Defender for Containers is not enabled | LT-1 | v6.0.0: 8.1.4.1; v3.0.0: 3.1.4.1; v2.0.0: 2.1.8 |  |
| `azure-cspm-defender-007` | Low (2) | Microsoft Defender for Resource Manager is not enabled | LT-1 | v6.0.0: 8.1.9.1; v3.0.0: 3.1.9.1; v2.0.0: 2.1.12 |  |
| `azure-cspm-defender-008` | Low (2) | Microsoft Defender for open-source relational databases is not enabled | LT-1 | v6.0.0: 8.1.7.2; v3.0.0: 3.1.7.2; v2.0.0: 2.1.3, 2.1.6 |  |
| `azure-cspm-defender-009` | Low (2) | Microsoft Defender for Azure Cosmos DB is not enabled | LT-1 | v6.0.0: 8.1.7.1; v3.0.0: 3.1.7.1; v2.0.0: 2.1.3, 2.1.9 |  |
| `azure-cspm-defender-010` | Low (2) | Microsoft Defender for AI services is not enabled | LT-1 |  |  |
| `azure-cspm-defender-011` | Low (2) | Microsoft Defender for APIs is not enabled | LT-1 | v6.0.0: 8.1.2.1 |  |
| `azure-cspm-defender-012` | Medium (3) | No security contact email for Defender for Cloud | IR-2 | v6.0.0: 8.1.13; v2.0.0: 2.1.19 |  |
| `azure-cspm-defender-013` | Low (2) | Defender for Cloud alert notifications are disabled or limited to High severity | IR-2 |  |  |
| `azure-cspm-defender-014` | Info (1) | Subscription owners are not notified of Defender for Cloud alerts | IR-2 | v6.0.0: 8.1.12 |  |
| `azure-cspm-defender-015` | Low (2) | Defender for Endpoint integration is disabled | ES-1 | v1.4.0: 2.9 |  |
| `azure-cspm-defender-016` | Info (1) | Defender for Cloud Apps integration is disabled | LT-1 | v1.4.0: 2.10 |  |
| `azure-cspm-defender-017` | Info (1) | Microsoft Defender CSPM is not enabled | LT-1 | v6.0.0: 8.1.1.1 |  |
| `azure-cspm-defender-018` | Medium (3) | Microsoft Defender for SQL servers on machines is not enabled | LT-1 | v6.0.0: 8.1.7.4; v3.0.0: 3.1.7.4; v2.0.0: 2.1.3, 2.1.5 |  |
| `azure-cspm-defender-019` | Low (2) | No notifications for attack paths | IR-2, PV-5 | v6.0.0: 8.1.15 |  |
| `azure-cspm-defender-020` | High (4) | Container images have known vulnerabilities | PV-5, PV-6 |  |  |

### Governance

| ID | Severity | Check | MCSB | CIS Azure | Needs |
|---|---|---|---|---|---|
| `azure-cspm-governance-001` | Low (2) | Too many Owner role assignments on the subscription | PA-1 | v6.0.0: 5.7 |  |
| `azure-cspm-governance-002` | Info (1) | Subscription has fewer than two Owners | PA-1 | v6.0.0: 5.7 |  |
| `azure-cspm-governance-003` | Medium (3) | Custom role grants all actions (*) | PA-7 | v6.0.0: 5.4; v2.0.0: 1.23 |  |
| `azure-cspm-governance-004` | Low (2) | Custom role can manage role assignments | PA-7 |  |  |
| `azure-cspm-governance-005` | Info (1) | Role assignment for a deleted identity | PA-4 |  | Microsoft Graph Directory.Read.All (application) |
| `azure-cspm-governance-006` | High (4) | Guest user holds a privileged Azure role | PA-1 | v6.0.0: 5.3.2; v2.0.0: 1.5 | Microsoft Graph Directory.Read.All (application) |
| `azure-cspm-governance-007` | Low (2) | No Azure Policy assignment applies to the subscription | PV-1 |  |  |
| `azure-cspm-governance-008` | Low (2) | Data or key store has no resource lock | AM-3 | v6.0.0: 6.2 |  |
| `azure-cspm-governance-009` | Low (2) | No policy limits regions or VM sizes | AM-2, PV-1 |  |  |

### Cost Control

| ID | Severity | Check | MCSB | CIS Azure | Needs |
|---|---|---|---|---|---|
| `azure-cspm-cost-001` | Low (2) | Subscription has no cost budget with alerting | GS-2 |  |  |
| `azure-cspm-cost-002` | Low (2) | HPC / GPU vCPU quota far exceeds usage | GS-2 |  |  |
| `azure-cspm-cost-003` | Info (1) | Unattached managed disk | AM-3 |  |  |
| `azure-cspm-cost-004` | Info (1) | VM stopped but not deallocated | AM-3 |  |  |
| `azure-cspm-cost-005` | High (4) | Daily cost is far above normal | LT-1, GS-2 |  |  |
| `azure-cspm-cost-006` | Medium (3) | New spending in a region or service not used before | LT-1, AM-2 |  |  |
| `azure-cspm-cost-007` | Medium (3) | Cost is over budget or forecast to exceed it | GS-2 |  |  |
| `azure-cspm-cost-008` | Low (2) | Budget would not warn in time | GS-2 |  |  |
| `azure-cspm-cost-009` | Low (2) | No cost anomaly alert | LT-1, GS-2 |  |  |

### Azure SQL

| ID | Severity | Check | MCSB | CIS Azure | Needs |
|---|---|---|---|---|---|
| `azure-cspm-sql-001` | Medium (3) | Azure SQL server has no Microsoft Entra administrator | IM-1 | v2.0.0: 4.1.4 |  |
| `azure-cspm-sql-002` | Low (2) | Azure SQL server allows SQL authentication | IM-1 |  |  |
| `azure-cspm-sql-003` | Critical (5) | Azure SQL firewall allows the entire Internet | NS-2 | v2.0.0: 4.1.2 |  |
| `azure-cspm-sql-004` | Low (2) | Azure SQL firewall allows all Azure services | NS-2 |  |  |
| `azure-cspm-sql-005` | Low (2) | Azure SQL server public network access is enabled | NS-2 |  |  |
| `azure-cspm-sql-006` | Medium (3) | Azure SQL allows TLS versions older than 1.2 | DP-3 |  |  |
| `azure-cspm-sql-007` | Medium (3) | Azure SQL server auditing is disabled | LT-3 | v3.0.0: 5.1.1; v2.0.0: 4.1.1 |  |
| `azure-cspm-sql-008` | Medium (3) | Azure SQL database transparent data encryption is disabled | DP-4 | v3.0.0: 5.1.5; v2.0.0: 4.1.5 |  |
| `azure-cspm-sql-009` | Medium (3) | SQL Managed Instance public data endpoint is enabled | NS-2 |  |  |
| `azure-cspm-sql-010` | Low (2) | Azure SQL vulnerability assessment is not enabled | PV-5 | v2.0.0: 4.2.2 |  |
| `azure-cspm-sql-011` | Low (2) | Azure SQL audit logs are kept for less than 90 days | LT-6 | v3.0.0: 5.1.6; v2.0.0: 4.1.6 |  |

### Azure Database for PostgreSQL / MySQL

| ID | Severity | Check | MCSB | CIS Azure | Needs |
|---|---|---|---|---|---|
| `azure-cspm-dbflex-001` | Low (2) | Flexible server public network access is enabled | NS-2 |  |  |
| `azure-cspm-dbflex-002` | Critical (5) | Flexible server firewall allows the entire Internet | NS-2 |  |  |
| `azure-cspm-dbflex-003` | Low (2) | Flexible server firewall allows all Azure services | NS-2 | v3.0.0: 5.2.5; v2.0.0: 4.3.7 (PostgreSQL servers only) |  |
| `azure-cspm-dbflex-004` | High (4) | Flexible server does not require encrypted connections | DP-3 | v2.0.0: 4.3.1, 4.4.1 (for PostgreSQL and MySQL respectively) |  |
| `azure-cspm-dbflex-005` | Medium (3) | Flexible server allows TLS versions older than 1.2 | DP-3 | v1.4.0: 4.4.2 (MySQL servers only) |  |
| `azure-cspm-dbflex-006` | Info (1) | Flexible server does not use Microsoft Entra authentication | IM-1 |  |  |
| `azure-cspm-dbflex-007` | Info (1) | Flexible server backups are not geo-redundant | BR-1 |  |  |
| `azure-cspm-dbflex-008` | Low (2) | Flexible server does not log connections | LT-3 | v2.0.0: 4.3.3, 4.3.4 (PostgreSQL servers only) |  |

### Azure Cosmos DB

| ID | Severity | Check | MCSB | CIS Azure | Needs |
|---|---|---|---|---|---|
| `azure-cspm-cosmos-001` | Low (2) | Cosmos DB account allows key-based authentication | IM-1 | v2.0.0: 4.5.3 |  |
| `azure-cspm-cosmos-002` | Medium (3) | Cosmos DB account is reachable from all networks | NS-2 | v2.0.0: 4.5.1 |  |
| `azure-cspm-cosmos-003` | Low (2) | Cosmos DB firewall allows all Azure datacenters | NS-2 |  |  |
| `azure-cspm-cosmos-004` | Medium (3) | Cosmos DB allows TLS versions older than 1.2 | DP-3 |  |  |
| `azure-cspm-cosmos-005` | Info (1) | Cosmos DB keys can change account metadata | PA-7 |  |  |

### Azure Cache for Redis

| ID | Severity | Check | MCSB | CIS Azure | Needs |
|---|---|---|---|---|---|
| `azure-cspm-redis-001` | High (4) | Redis cache non-TLS port is enabled | DP-3 |  |  |
| `azure-cspm-redis-002` | Medium (3) | Redis cache allows TLS versions older than 1.2 | DP-3 |  |  |
| `azure-cspm-redis-003` | Low (2) | Redis cache public network access is enabled | NS-2 |  |  |
| `azure-cspm-redis-004` | Info (1) | Redis cache allows access key authentication | IM-1 |  |  |

### App Service

| ID | Severity | Check | MCSB | CIS Azure | Needs |
|---|---|---|---|---|---|
| `azure-cspm-appservice-001` | Medium (3) | App Service app accepts plain HTTP | DP-3 | v3.0.0: 9.1; v2.0.0: 9.2 |  |
| `azure-cspm-appservice-002` | Medium (3) | App Service app allows TLS versions older than 1.2 | DP-3 | v3.0.0: 9.4; v2.0.0: 9.3 |  |
| `azure-cspm-appservice-003` | Medium (3) | App Service app allows unencrypted FTP | DP-3 | v3.0.0: 9.3; v2.0.0: 9.10 |  |
| `azure-cspm-appservice-004` | Medium (3) | App Service remote debugging is enabled | PV-2 | v3.0.0: 9.12 |  |
| `azure-cspm-appservice-005` | Info (1) | App Service app has no managed identity | IM-3 | v2.0.0: 9.5 |  |
| `azure-cspm-appservice-006` | Low (2) | App Service basic authentication publishing is enabled | IM-1 |  |  |
| `azure-cspm-appservice-007` | Medium (3) | App Service app runs an end-of-life language runtime | PV-6 | v2.0.0: 9.6, 9.7, 9.8 (for PHP, Python and Java respectively) |  |
| `azure-cspm-appservice-008` | Low (2) | App Service CORS allows all origins | PV-2 |  |  |
| `azure-cspm-appservice-009` | Info (1) | App Service built-in authentication is not used | IM-1 | v3.0.0: 9.2; v2.0.0: 9.1 |  |
| `azure-cspm-appservice-010` | High (4) | App identity has a privileged role over the whole subscription | PA-7 |  |  |
| `azure-cspm-appservice-011` | Low (2) | Function app is reachable from all networks | NS-2 |  |  |

### AKS

| ID | Severity | Check | MCSB | CIS Azure | Needs |
|---|---|---|---|---|---|
| `azure-cspm-aks-001` | Medium (3) | AKS API server is publicly reachable from any address | NS-2 |  |  |
| `azure-cspm-aks-002` | Low (2) | AKS cluster is not integrated with Microsoft Entra ID | IM-1 |  |  |
| `azure-cspm-aks-003` | High (4) | AKS Kubernetes RBAC is disabled | PA-7 | v1.4.0: 8.7 |  |
| `azure-cspm-aks-004` | Low (2) | AKS local accounts are enabled | IM-1 |  |  |
| `azure-cspm-aks-005` | Low (2) | AKS cluster has no network policy engine | NS-1 |  |  |
| `azure-cspm-aks-006` | Low (2) | AKS automatic upgrades are not configured | PV-6 |  |  |
| `azure-cspm-aks-007` | Medium (3) | AKS cluster runs an unsupported Kubernetes version | PV-6 |  |  |
| `azure-cspm-aks-008` | Info (1) | AKS Azure Policy add-on is not enabled | PV-2 |  |  |
| `azure-cspm-aks-009` | Medium (3) | AKS node pool assigns public IPs to nodes | NS-1 |  |  |
| `azure-cspm-aks-010` | Low (2) | AKS node operating system is not updated automatically | PV-6 |  |  |

### Container Registry

| ID | Severity | Check | MCSB | CIS Azure | Needs |
|---|---|---|---|---|---|
| `azure-cspm-acr-001` | Medium (3) | Container registry admin user is enabled | IM-1 |  |  |
| `azure-cspm-acr-002` | Low (2) | Container registry is reachable from all networks | NS-2 |  |  |
| `azure-cspm-acr-003` | High (4) | Container registry allows anonymous pull | DP-2 |  |  |

### Messaging

| ID | Severity | Check | MCSB | CIS Azure | Needs |
|---|---|---|---|---|---|
| `azure-cspm-messaging-001` | Low (2) | Messaging service allows shared access key authentication | IM-1 |  |  |
| `azure-cspm-messaging-002` | Low (2) | Messaging service is reachable from all networks | NS-2 |  |  |
| `azure-cspm-messaging-003` | Medium (3) | Messaging service allows TLS versions older than 1.2 | DP-3 |  |  |

### AI

| ID | Severity | Check | MCSB | CIS Azure | Needs |
|---|---|---|---|---|---|
| `azure-cspm-ai-001` | Low (2) | AI service allows API key authentication | IM-1 |  |  |
| `azure-cspm-ai-002` | Medium (3) | AI service is reachable from all networks | NS-2 |  |  |
| `azure-cspm-ai-003` | Info (1) | Azure OpenAI account does not use a customer-managed key | DP-5 |  |  |
| `azure-cspm-ai-004` | Low (2) | Azure Machine Learning workspace is publicly accessible without network isolation | NS-2 |  |  |
| `azure-cspm-ai-005` | Medium (3) | Chat model deployment does not block jailbreak attempts | PV-1 |  |  |

### Backup

| ID | Severity | Check | MCSB | CIS Azure | Needs |
|---|---|---|---|---|---|
| `azure-cspm-backup-001` | Medium (3) | Backup vault soft delete is disabled | BR-2 |  |  |
| `azure-cspm-backup-002` | Info (1) | Backup vault immutability is not enabled | BR-2 |  |  |
| `azure-cspm-backup-003` | Info (1) | Geo-redundant backup vault without cross region restore | BR-1 |  |  |
| `azure-cspm-backup-004` | Low (2) | Backups are kept for less than 30 days | BR-1 |  |  |

### Data Platform

| ID | Severity | Check | MCSB | CIS Azure | Needs |
|---|---|---|---|---|---|
| `azure-cspm-data-001` | Low (2) | Databricks workspace clusters use public IPs | NS-2 | v6.0.0: 2.1.9 |  |
| `azure-cspm-data-002` | Info (1) | Databricks workspace front end is publicly accessible | NS-2 | v6.0.0: 2.1.10 |  |
| `azure-cspm-data-003` | High (4) | Synapse workspace firewall allows the entire Internet | NS-2 |  |  |
| `azure-cspm-data-004` | Info (1) | Synapse workspace does not use a managed virtual network | NS-1 |  |  |
| `azure-cspm-data-005` | Low (2) | Synapse workspace allows SQL authentication | IM-1 |  |  |
| `azure-cspm-data-006` | Info (1) | Data Factory is publicly accessible | NS-2 |  |  |

### API Management

| ID | Severity | Check | MCSB | CIS Azure | Needs |
|---|---|---|---|---|---|
| `azure-cspm-apim-001` | Medium (3) | API Management allows insecure protocols or ciphers | DP-3 |  |  |
| `azure-cspm-apim-002` | Low (2) | API Management does not block old control plane API versions | PA-7 |  |  |
| `azure-cspm-apim-003` | Medium (3) | API Management does not validate backend certificates | DP-3, IM-4 |  |  |
| `azure-cspm-apim-004` | Low (2) | API Management secrets are not stored in Key Vault | IM-8 |  |  |
| `azure-cspm-apim-005` | Low (2) | API Management subscription gives access to all APIs | PA-7 |  |  |

### Microsoft Entra ID

| ID | Severity | Check | MCSB | CIS Azure | Needs |
|---|---|---|---|---|---|
| `azure-cspm-entra-001` | Critical (5) | Multifactor authentication is not required for all users | IM-6 | v1.4.0: 1.2 | Microsoft Graph Policy.Read.All and Directory.Read.All (application) |
| `azure-cspm-entra-002` | Critical (5) | Multifactor authentication is not required for administrators | IM-6, PA-1 | v1.4.0: 1.1 | Microsoft Graph Policy.Read.All and Directory.Read.All (application) |
| `azure-cspm-entra-003` | High (4) | Legacy authentication is not blocked | IM-6 |  | Microsoft Graph Policy.Read.All and Directory.Read.All (application) |
| `azure-cspm-entra-004` | Medium (3) | Too many Global Administrators | PA-1 |  | Microsoft Graph Policy.Read.All and Directory.Read.All (application) |
| `azure-cspm-entra-005` | Low (2) | Fewer than two Global Administrators | PA-5 |  | Microsoft Graph Policy.Read.All and Directory.Read.All (application) |
| `azure-cspm-entra-006` | Low (2) | Guest invitations are not limited to administrators | PA-4 | v1.4.0: 1.13 | Microsoft Graph Policy.Read.All and Directory.Read.All (application) |
| `azure-cspm-entra-007` | Medium (3) | Guest users have the same directory access as members | PA-7 | v1.4.0: 1.12 | Microsoft Graph Policy.Read.All and Directory.Read.All (application) |
| `azure-cspm-entra-008` | Low (2) | Users can register applications | PA-7 | v1.4.0: 1.11 | Microsoft Graph Policy.Read.All and Directory.Read.All (application) |
| `azure-cspm-entra-009` | Medium (3) | Users can consent to any application | IM-3 | v1.4.0: 1.9 | Microsoft Graph Policy.Read.All and Directory.Read.All (application) |
| `azure-cspm-entra-010` | Info (1) | Users can create Microsoft Entra tenants | PA-7 |  | Microsoft Graph Policy.Read.All and Directory.Read.All (application) |
| `azure-cspm-entra-011` | Low (2) | Application client secret valid for more than two years | IM-8 |  | Microsoft Graph Policy.Read.All and Directory.Read.All (application) |
| `azure-cspm-entra-012` | Info (1) | Application credentials are expired or about to expire | IM-3 |  | Microsoft Graph Policy.Read.All and Directory.Read.All (application) |
| `azure-cspm-entra-013` | Medium (3) | Application holds powerful Microsoft Graph permissions | PA-7, IM-3 |  | Microsoft Graph Policy.Read.All and Directory.Read.All (application) |
| `azure-cspm-entra-014` | Low (2) | Privileged directory role is assigned permanently | PA-2 |  | Microsoft Graph RoleManagement.Read.Directory (application); Microsoft Entra ID P2 |
| `azure-cspm-entra-015` | Low (2) | Weak sign-in methods are allowed | IM-6 |  | Microsoft Graph Policy.Read.All and Directory.Read.All (application) |
| `azure-cspm-entra-016` | Low (2) | Inactive user accounts are still enabled | PA-3, PA-4 |  | Microsoft Graph AuditLog.Read.All and Directory.Read.All (application); Microsoft Entra ID P1 |
| `azure-cspm-entra-017` | High (4) | Administrator has not set up multifactor authentication | IM-6, PA-1 | v6.0.0: 5.1.3 | Microsoft Graph AuditLog.Read.All and Directory.Read.All (application); Microsoft Entra ID P1 |
| `azure-cspm-entra-018` | Medium (3) | Users have not set up multifactor authentication | IM-6 | v6.0.0: 5.1.3 | Microsoft Graph AuditLog.Read.All and Directory.Read.All (application); Microsoft Entra ID P1 |
| `azure-cspm-entra-019` | Info (1) | Guest users can look up other users and groups | PA-7 | v1.4.0: 1.12 | Microsoft Graph Policy.Read.All and Directory.Read.All (application) |

### Automation

| ID | Severity | Check | MCSB | CIS Azure | Needs |
|---|---|---|---|---|---|
| `azure-cspm-automation-001` | Medium (3) | Automation account has unencrypted variables | DP-4, IM-8 |  |  |
| `azure-cspm-automation-002` | Low (2) | Automation account is reachable from all networks | NS-2 |  |  |
| `azure-cspm-automation-003` | Low (2) | Automation account allows access key authentication | IM-1 |  |  |

### Container Apps

| ID | Severity | Check | MCSB | CIS Azure | Needs |
|---|---|---|---|---|---|
| `azure-cspm-containerapps-001` | Low (2) | Container app is reachable from the Internet without IP restrictions | NS-2 |  |  |
| `azure-cspm-containerapps-002` | Medium (3) | Container app accepts plain HTTP | DP-3 |  |  |
| `azure-cspm-containerapps-003` | Info (1) | Container app has no managed identity | IM-3 |  |  |

### App Configuration

| ID | Severity | Check | MCSB | CIS Azure | Needs |
|---|---|---|---|---|---|
| `azure-cspm-appconfig-001` | Low (2) | App Configuration store allows access key authentication | IM-1 |  |  |
| `azure-cspm-appconfig-002` | Low (2) | App Configuration store is reachable from all networks | NS-2 |  |  |

### SignalR and Web PubSub

| ID | Severity | Check | MCSB | CIS Azure | Needs |
|---|---|---|---|---|---|
| `azure-cspm-signalr-001` | Low (2) | SignalR or Web PubSub allows access key authentication | IM-1 |  |  |
| `azure-cspm-signalr-002` | Low (2) | SignalR or Web PubSub server and management endpoints are public | NS-2 |  |  |

### Batch

| ID | Severity | Check | MCSB | CIS Azure | Needs |
|---|---|---|---|---|---|
| `azure-cspm-batch-001` | Low (2) | Batch account allows shared key authentication | IM-1 |  |  |
| `azure-cspm-batch-002` | Low (2) | Batch account is reachable from all networks | NS-2 |  |  |

### IoT Hub

| ID | Severity | Check | MCSB | CIS Azure | Needs |
|---|---|---|---|---|---|
| `azure-cspm-iot-001` | Low (2) | IoT hub service APIs allow shared access keys | IM-1 |  |  |
| `azure-cspm-iot-002` | Info (1) | IoT hub is reachable from all networks | NS-2 |  |  |

### Service Fabric

| ID | Severity | Check | MCSB | CIS Azure | Needs |
|---|---|---|---|---|---|
| `azure-cspm-servicefabric-001` | Medium (3) | Service Fabric node traffic is not encrypted and signed | DP-3 |  |  |
| `azure-cspm-servicefabric-002` | Low (2) | Service Fabric cluster does not use Microsoft Entra ID for clients | IM-1 |  |  |

### Azure CycleCloud

| ID | Severity | Check | MCSB | CIS Azure | Needs |
|---|---|---|---|---|---|
| `azure-cspm-cyclecloud-001` | High (4) | CycleCloud server identity has a privileged role over the whole subscription | PA-7, IM-3 |  |  |
| `azure-cspm-cyclecloud-002` | Medium (3) | CycleCloud server has no managed identity | IM-3 |  |  |
| `azure-cspm-cyclecloud-003` | Medium (3) | CycleCloud server has a public IP address | NS-1, NS-2 |  |  |
| `azure-cspm-cyclecloud-004` | Critical (5) | CycleCloud server management ports reachable from the Internet | NS-1, NS-2 | v6.0.0: 7.1, 7.2; v2.0.0: 6.1, 6.2 (only if RDP or SSH is reachable) |  |
| `azure-cspm-cyclecloud-005` | Medium (3) | CycleCloud cluster node has a public IP address | NS-1, NS-2 |  |  |
| `azure-cspm-cyclecloud-006` | Critical (5) | CycleCloud cluster node reachable from the Internet | NS-1, NS-2 | v6.0.0: 7.1, 7.2; v2.0.0: 6.1, 6.2 (only if RDP or SSH is reachable) |  |
| `azure-cspm-cyclecloud-007` | High (4) | CycleCloud cluster node identity has a privileged role over the whole subscription | PA-7, IM-3 |  |  |
| `azure-cspm-cyclecloud-008` | High (4) | CycleCloud locker storage account permits anonymous blob access | DP-2, NS-2 | v6.0.0: 9.3.8; v2.0.0: 3.7 |  |
| `azure-cspm-cyclecloud-009` | Medium (3) | CycleCloud locker storage account is reachable from all networks | NS-2 | v6.0.0: 9.3.2.2, 9.3.2.3; v3.0.0: 4.7; v2.0.0: 3.8 |  |
| `azure-cspm-cyclecloud-010` | Low (2) | CycleCloud locker storage account allows shared key authorization | IM-1 | v6.0.0: 9.3.1.3 |  |
| `azure-cspm-cyclecloud-011` | Low (2) | CycleCloud VM does not use encryption at host | DP-4 |  |  |
| `azure-cspm-cyclecloud-012` | Medium (3) | CycleCloud locker storage account permits insecure transport | DP-3 | v6.0.0: 9.3.4, 9.3.6; v3.0.0: 4.1, 4.15; v2.0.0: 3.1, 3.15 (for plain HTTP and old TLS versions respectively) |  |
| `azure-cspm-cyclecloud-013` | Medium (3) | CycleCloud cluster resource group has no cost budget with alerting | GS-2 |  |  |
| `azure-cspm-cyclecloud-014` | Low (2) | HPC / GPU vCPU quota far exceeds usage in a CycleCloud region | GS-2 |  |  |

### Threat Detection

| ID | Severity | Check | MCSB | CIS Azure | Needs |
|---|---|---|---|---|---|
| `azure-cspm-threat-001` | High (4) | New GPU or HPC machine outside a CycleCloud cluster | LT-1, IR-3 |  |  |
| `azure-cspm-threat-002` | High (4) | New compute in a region the subscription did not use before | LT-1, IR-3 |  |  |
| `azure-cspm-threat-003` | High (4) | VMs created or changed by a new identity | LT-1, LT-2 |  |  |
| `azure-cspm-threat-004` | Medium (3) | Privileged role assigned recently | PA-1, LT-2 |  |  |
| `azure-cspm-threat-005` | Medium (3) | Quota increase requested recently | LT-2, GS-2 |  |  |
| `azure-cspm-threat-006` | High (4) | Security monitoring or guardrail removed recently | LT-1, LT-3 |  |  |
<!-- catalog:end -->
