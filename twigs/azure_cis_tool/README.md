# Azure CIS and Azure CycleCloud checks: required permissions

> **Deprecated:** `twigs azure_cis` is deprecated and will be removed in a future release. Use
> [`twigs azure-cspm`](../azure_cspm/README.md), which covers far more of Azure, reports one asset per
> subscription and also runs the CycleCloud checks described below.

`twigs azure_cis` runs the Azure CIS benchmark checks for **every subscription
visible to the logged-in Azure CLI identity** (`az account list`).
In each subscription that contains Azure CycleCloud, it also runs the Azure
CycleCloud misconfiguration checks. The command line is the same in both cases:

```
twigs -v --handle <handle> --token <token> --instance <instance> \
      azure_cis --assetid <asset id> [--assetname <asset name>]
```

All checks read configuration through the Azure CLI (`az`), so they run as
whoever `az login` signed in: a user, a service principal or a managed
identity. Nothing is changed in the subscription.

> **A missing permission does not cause an error.** When a query is denied,
> the check is reported as `UNKNOWN` (CIS) or skipped (CycleCloud). Only
> `Failed` results become issues. With too few permissions, the scan
> **under-reports** and looks clean. Run `twigs` with `-v` and look for
> `Exception in check..` / `AuthorizationFailed` messages in the log.

---

## TL;DR: recommended role setup

For step-by-step commands, see [Service principal setup](#service-principal-setup).

| Scope | Role / permission | Needed for |
|---|---|---|
| Tenant Root Group (or each subscription) | **Reader** (built-in) | Almost all CIS checks and **all** CycleCloud checks |
| Tenant Root Group (or each subscription) | **Key Vault Reader** (built-in, for RBAC-mode vaults), or a `List` access policy on keys and secrets (for access-policy-mode vaults) | CIS 8.1, 8.2 |
| Tenant Root Group (or each subscription) | Custom role with `Microsoft.Storage/storageAccounts/listkeys/action` (or the built-in **Reader and Data Access** role) | CIS 3.7 only (optional, see note) |
| Tenant Root Group (or each subscription) | Custom role with `Microsoft.Network/networkWatchers/queryFlowLogStatus/action` | CIS 6.4 only |
| Microsoft Entra ID (tenant) | **Directory Readers** role, or Microsoft Graph application permission `User.Read.All` | CIS 1.3 (guest users) |

> **Note on CIS 3.7:** listing storage account keys gives **full read/write
> access to all data** in every storage account. Grant it only if you need
> check 3.7. The CycleCloud storage checks (CC-8 to CC-12) don't need it;
> they read the ARM account properties instead.

> **Scope:** grant the Azure roles at the **Tenant Root Group** (the top
> management group, whose ID is the tenant ID). Every current and future
> subscription in the tenant then inherits them. Roles granted on a single
> subscription cover only that subscription.

---

## Service principal setup

twigs scans **exactly the subscriptions that `az account list` shows** for
the logged-in identity. A service principal login
(`az login --service-principal ... --tenant <tenant-id>`) does **not**
automatically see every subscription in the tenant. It sees only:

- subscriptions in **that one tenant**,
- where the service principal has an **Azure role** on the subscription or on
  a management group above it,
- that are **enabled** and in the current Azure cloud.

twigs refreshes the subscription list from Azure at the start of each run
(`az account list --refresh`), so subscriptions the service principal is
given access to after `az login` are picked up. If the refresh fails, for
example because the secret has expired, twigs logs a warning and falls back to
the list cached at login. The log line `Found N enabled subscription(s) in M
tenant(s): ...` shows exactly which subscriptions will be scanned.

The steps below set up a service principal that sees every subscription in
the tenant. Run them as an administrator of the tenant.

### Prerequisite: permission to assign roles at the Tenant Root Group

Assigning a role at the Tenant Root Group needs **Owner** or **User Access
Administrator** at that scope. Nobody has this by default, including Global
Administrators. A Global Administrator can grant it to themselves temporarily:

```bash
# As a Global Administrator (or: Entra ID > Properties >
# "Access management for Azure resources" = Yes)
az rest --method post \
   --url "/providers/Microsoft.Authorization/elevateAccess?api-version=2016-07-01"
# log out and in again so the new access is picked up
```

Remove this elevated access when you're done (see step 6).

### 1. Create the service principal

```bash
TENANT=<tenant-id>
ROOT_MG=/providers/Microsoft.Management/managementGroups/$TENANT   # Tenant Root Group

# Creates the app registration + service principal + a client secret (no role yet)
az ad sp create-for-rbac --name twigs-azure-cis --years 1
#   Output: appId, password (the secret), tenant. Store the secret in a vault;
#   it can't be read back later (reset it with: az ad app credential reset --id <appId>).

APPID=<appId from the output above>
```

### 2. Azure roles at the Tenant Root Group

```bash
# Reader: almost all CIS checks and all CycleCloud checks (CC-1 - CC-14)
az role assignment create --assignee $APPID --role "Reader" --scope $ROOT_MG

# Key Vault Reader: key / secret expiry metadata (CIS 8.1, 8.2), RBAC-mode vaults.
# Doesn't grant access to secret values.
az role assignment create --assignee $APPID --role "Key Vault Reader" --scope $ROOT_MG
#   Vaults using access policies instead of Azure RBAC need a policy per vault:
#   az keyvault set-policy --name <vault> --spn $APPID \
#      --key-permissions list --secret-permissions list
```

### 3. Optional: custom role for CIS 6.4 (and 3.7)

```bash
cat > twigs-cis-extra.json <<EOF
{
  "Name": "ThreatWorx twigs CIS extra read",
  "IsCustom": true,
  "Description": "Additional actions needed by twigs Azure CIS checks 6.4 (and optionally 3.7)",
  "Actions": [
    "Microsoft.Network/networkWatchers/queryFlowLogStatus/action"
  ],
  "AssignableScopes": [ "$ROOT_MG" ]
}
EOF
# To enable CIS 3.7, also add "Microsoft.Storage/storageAccounts/listkeys/action"
# to Actions. This gives full access to data in every storage account (see note above).
az role definition create --role-definition twigs-cis-extra.json
az role assignment create --assignee $APPID \
   --role "ThreatWorx twigs CIS extra read" --scope $ROOT_MG
```

### 4. Microsoft Entra ID read access (CIS 1.3, guest users)

Azure roles don't cover Entra ID. Grant the Microsoft Graph application
permission `User.Read.All` and give admin consent:

```bash
# 00000003-0000-0000-c000-000000000000 = Microsoft Graph
# df021288-bdef-4463-88db-98f22de89214 = User.Read.All (application)
az ad app permission add --id $APPID \
   --api 00000003-0000-0000-c000-000000000000 \
   --api-permissions df021288-bdef-4463-88db-98f22de89214=Role
az ad app permission admin-consent --id $APPID
```

Alternatively, assign the **Directory Readers** Entra role to the service
principal (Entra ID > Roles and administrators > Directory Readers > Add
assignments).

### 5. Log in and verify

```bash
# -u takes the appId (client ID), not the display name
az login --service-principal -u $APPID -p "$TWIGS_SP_SECRET" --tenant $TENANT

# Every subscription listed here is scanned by twigs azure_cis
az account list --refresh -o table

# Confirm the role assignments
az role assignment list --assignee $APPID --all -o table
```

If a subscription is missing from `az account list`:
- check that it's in this tenant (`az account list` only shows the tenant you logged in to),
- check that it's under the Tenant Root Group hierarchy and not disabled,
- log in again: role assignments can take a few minutes to take effect, and
  the CLI caches the subscription list at login.

Then run twigs:

```bash
twigs -v --handle <handle> --token <token> --instance <instance> \
      azure_cis --assetid <asset id> --assetname "<tenant name>"
```

### 6. Remove the elevated access

```bash
# As the Global Administrator who elevated in the prerequisite step
az role assignment delete --assignee <your-user-object-id> \
   --role "User Access Administrator" --scope /
```

(or set "Access management for Azure resources" back to **No** in Entra ID >
Properties).

### Scanning more than one tenant

A service principal belongs to one tenant. To scan several tenants with the
same identity:

1. Make the app multi-tenant:
   `az ad app update --id $APPID --sign-in-audience AzureADMultipleOrgs`
2. In each other tenant, an administrator creates the service principal for the
   app (`az ad sp create --id $APPID`, or the admin consent URL), then repeats
   steps 2 – 4 for that tenant's Tenant Root Group.
3. Before running twigs, log in once per tenant. Each login adds that tenant's
   subscriptions to the CLI profile:
   ```bash
   az login --service-principal -u $APPID -p "$TWIGS_SP_SECRET" --tenant <tenant-1>
   az login --service-principal -u $APPID -p "$TWIGS_SP_SECRET" --tenant <tenant-2>
   az account list -o table      # should show subscriptions from both tenants
   ```

Alternatively, use one service principal and one twigs run (with a separate
`--assetid`) per tenant.

### Secret handling

- Avoid putting the secret on the command line on shared machines: it shows up
  in shell history and the process list. Read it from an environment variable
  or a secret store, as above.
- `--years 1` sets the secret to expire after a year. Rotate it with
  `az ad app credential reset --id $APPID --years 1` before it expires. Once it
  has expired, `az login` fails and twigs scans nothing.
- To use a certificate instead of a secret, create the service principal with
  `az ad sp create-for-rbac --name twigs-azure-cis --create-cert` and log in
  with `az login --service-principal -u $APPID --certificate <pem-file> --tenant $TENANT`.

### Network access

The checks call `management.azure.com` (ARM), `graph.microsoft.com` and, for
CIS 3.7 / 8.x, the **data-plane endpoints** of each storage account
(`*.blob.core.windows.net`) and key vault (`*.vault.azure.net`). If a vault or
storage account has its firewall restricted to selected networks or a private
endpoint, the data-plane checks for it come back `UNKNOWN` unless twigs runs
from an allowed network.

---

## Azure CIS checks: per-check detail

| Check | What it reads | Azure CLI / API call | Permission | Included in Reader? |
|---|---|---|---|---|
| (all) | Subscription list | `az account list` | Any role on the subscription | Yes |
| 1.1 | Role definitions and assignments | ARM `Microsoft.Authorization/roleDefinitions`, `roleAssignments` | `Microsoft.Authorization/*/read` | Yes (check currently reports `UNKNOWN`: not supported via CLI) |
| 1.2, 1.4 – 1.22 | – | Not automatable with the Azure CLI; always `UNKNOWN` | – | – |
| 1.3 | Guest users | `az ad user list` | Graph `User.Read.All` / Entra **Directory Readers** | **No** (Entra ID) |
| 1.23 | Custom subscription-owner roles | `az role definition list` | `Microsoft.Authorization/roleDefinitions/read` | Yes |
| 2.1, 3.4, 3.5 | – | Not automatable with the Azure CLI; always `UNKNOWN` | – | – |
| 2.2 – 2.19 | Defender for Cloud / Security Center policies | ARM `Microsoft.Security/policies` (2015-06-01-preview API) | `Microsoft.Security/*/read` | Yes (Security Reader also works) |
| 3.1, 3.2, 3.6 | Storage account HTTPS / encryption settings | `az storage account list` | `Microsoft.Storage/storageAccounts/read` | Yes |
| 3.3 | Storage key regeneration in activity log (last 90 days) | `az monitor activity-log list` | `Microsoft.Insights/eventtypes/values/read` | Yes |
| 3.7 | Public access level on blob containers | `az storage account keys list`, `az storage container list` | `Microsoft.Storage/storageAccounts/listkeys/action` + data-plane network access | **No** |
| 4.1.x | SQL server auditing, threat detection, Entra admin | ARM `Microsoft.Sql/servers` | `Microsoft.Sql/servers/read` | Yes |
| 4.2.x | SQL DB auditing, threat detection, TDE | `az sql server list`, `az sql db list`, `az sql db audit-policy show`, `threat-policy show`, `tde show` | `Microsoft.Sql/servers/*/read` | Yes |
| 5.1, 5.2 | Activity log profile / retention | `az monitor log-profiles list` | `Microsoft.Insights/logprofiles/read` | Yes |
| 5.3 – 5.12 | Activity log alerts | `az monitor activity-log alert list` | `Microsoft.Insights/activityLogAlerts/read` | Yes |
| 5.13 | Key Vault diagnostic settings | `az keyvault list`, `az monitor diagnostic-settings list` | `Microsoft.KeyVault/vaults/read`, `Microsoft.Insights/diagnosticSettings/read` | Yes |
| 6.1, 6.2 | NSG rules exposing RDP / SSH | `az network nsg list`, `az network nic list` | `Microsoft.Network/*/read` | Yes |
| 6.3 | SQL server firewall rules | `az sql server firewall-rule list` | `Microsoft.Sql/servers/firewallRules/read` | Yes |
| 6.4 | NSG flow log retention | `az network watcher flow-log show --nsg` | `Microsoft.Network/networkWatchers/queryFlowLogStatus/action` | **No** |
| 6.5 | Network Watcher enabled | `az network watcher list` | `Microsoft.Network/networkWatchers/read` | Yes |
| 7.x | VM agent and extensions, OS / data disk encryption | `az vm list`, `az vm show`, `az vm encryption show` | `Microsoft.Compute/virtualMachines/*/read` | Yes |
| 8.1, 8.2 | Key / secret expiry | `az keyvault key list`, `az keyvault secret list` | Data plane: **Key Vault Reader** (RBAC vaults) or `List` key and secret access policy | **No** |
| 8.3 | Resource locks | `az lock list` | `Microsoft.Authorization/locks/read` | Yes |

Notes:
- CIS 2.2 – 2.19 use the legacy `Microsoft.Security/policies` API. On subscriptions
  where that API is retired, the check reports `UNKNOWN` whatever the
  permissions.
- CIS 6.4 uses the NSG-based flow-log command. Recent Azure CLI releases and
  VNet flow logs may not support it. Expect `UNKNOWN` there.
- The CIS checks run against the CLI's active subscription. twigs switches by
  subscription ID, waits for the switch to finish and confirms it with
  `az account show`. If the switch fails, that subscription is skipped and
  logged. Don't share the CLI profile with another process that changes the
  active subscription while twigs runs.
- A failure in one subscription doesn't stop the run: the error is logged, the
  remaining subscriptions are scanned, and the log ends with
  `Scanned X of Y subscription(s)` and a list of any that were skipped or
  failed. twigs exits with an error only if no subscription could be scanned.
- Each CIS issue's `object_id` is `/subscriptions/<subscription-id>`, and its
  details start with `Subscription: <name> (<id>)`. Subscriptions with the same
  name (e.g. in different tenants) are reported separately.

---

## Azure CycleCloud checks

### How CycleCloud is detected

In each subscription, twigs looks for:

| Component | How it is identified |
|---|---|
| CycleCloud server | VM created from the `azurecyclecloud` Marketplace publisher, or an image offer containing `cyclecloud` |
| Cluster nodes | VMs and VM scale sets that carry the tags CycleCloud adds to every node: `CycleCloudCluster` (CycleCloud 8.2+) or `ClusterId` (older releases) |
| Locker storage account | Storage accounts in the **same resource group as the CycleCloud server** |

If none of these exist, the subscription gets no CycleCloud findings and no
further CycleCloud queries are made. If CycleCloud was installed from a custom
image and has no cluster nodes running, it is not detected.

### Checks

Issues have type **`Azure CycleCloud`** and IDs `azure-cyclecloud-cc-<n>`. Each
issue's `object_id` is the Azure resource ID of the affected VM, scale set or
storage account. The `azure_cis` asset is also tagged `CycleCloud`.

| ID | Rating | Check |
|---|---|---|
| CC-1 | 4 | CycleCloud server managed identity has Owner / Contributor / User Access Administrator / RBAC Administrator at subscription or management group scope |
| CC-2 | 3 | CycleCloud server has no managed identity (it relies on a service principal secret) |
| CC-3 | 3 | CycleCloud server has a public IP |
| CC-4 | 5 | CycleCloud server reachable from the Internet on 22 / 80 / 443 / 3389 / 8080 / 8443 (effective NIC + subnet NSG evaluation) |
| CC-5 | 3 | Cluster node VM / scale set has public IPs |
| CC-6 | 5 | Cluster node reachable from the Internet on 22 / 3389 / Slurm 6817-6819 |
| CC-7 | 4 | Cluster node managed identity has a privileged role at subscription or management group scope |
| CC-8 | 4 | Locker storage account doesn't disallow anonymous blob access |
| CC-9 | 3 | Locker storage account accepts traffic from all networks |
| CC-10 | 2 | Locker storage account allows shared key authorization |
| CC-11 | 2 | CycleCloud server or cluster node without encryption at host |
| CC-12 | 3 | Locker storage account allows HTTP or TLS < 1.2 |
| CC-13 | 3 | Resource group running CycleCloud cluster nodes has no cost budget with alerting (and the subscription has none either) |
| CC-14 | 2 | HPC (H, HB, HC, HX) or GPU (NC, ND, NV, NG) vCPU quota far above use in a region where CycleCloud runs (at least 1000 unused vCPUs and less than 20% in use) |

### Permissions

**Reader** on the subscription covers every CycleCloud check. Nothing else is
needed: no Entra ID / Graph permissions, no storage keys and no CycleCloud
application credentials.

| Azure CLI call | Permission | Used by |
|---|---|---|
| `az vm list`, `az vmss list` | `Microsoft.Compute/virtualMachines/read`, `Microsoft.Compute/virtualMachineScaleSets/read` | Detection, CC-1 – CC-7, CC-11 |
| `az network nic list`, `az network nsg list`, `az network vnet list` | `Microsoft.Network/networkInterfaces/read`, `networkSecurityGroups/read`, `virtualNetworks/read` | CC-3 – CC-6 |
| `az role assignment list --all --include-inherited` | `Microsoft.Authorization/roleAssignments/read` | CC-1, CC-7 |
| `az storage account list` | `Microsoft.Storage/storageAccounts/read` | CC-8 – CC-10, CC-12 |
| `az consumption budget list [-g <rg>]` | `Microsoft.Consumption/budgets/read` | CC-13 |
| `az vm list-usage --location <region>` | `Microsoft.Compute/locations/usages/read` | CC-14 |

Reader includes both cost-related permissions. **Cost Management Reader** also
grants `Microsoft.Consumption/budgets/read` if you prefer a narrower role for budgets.

### Cost control checks (CC-13, CC-14)

- **CC-13 (budgets):** a budget counts only if it has at least one enabled
  notification with a recipient (email, role or action group). A budget with
  all alerts disabled counts as no budget, and the finding lists it. A
  subscription-scope budget covers every resource group. Otherwise each
  resource group that runs cluster nodes needs its own budget. If no cluster
  nodes are running, the CycleCloud server's resource group is checked
  instead. Budget filters (tags, resource types) and management-group or
  billing-account budgets are not evaluated.
- **The budgets API isn't available on every subscription:** some billing
  types (for example some CSP or legacy offers) don't support it. When it
  can't be read, CC-13 is **skipped with a warning** in the log rather than
  reported as "no budget".
- **CC-14 (quota):** looks only at the regions where the CycleCloud server or
  cluster nodes run. `az vm list-usage` shows usage at scan time only, so a
  cluster that was scaled down when the scan ran can look idle. Review CC-14
  findings against peak usage before asking for a quota decrease. The
  thresholds are `QUOTA_MIN_UNUSED_VCPUS` and `QUOTA_MAX_USED_PCT` in
  `az_cc_checks.py`.
- **What these checks don't do:** they report whether cost limits exist, not
  actual spend or usage per user. CycleCloud's `MaxCoreCount` and per-cluster
  budget alerts need CycleCloud API access (see below).

For CC-1 and CC-7 to see role assignments made at a **management group**
scope, the scanning identity needs Reader at that management group (or
above). Otherwise only subscription-level and lower assignments are evaluated.

### Not covered (needs CycleCloud application access)

These need the CycleCloud REST API or CLI, and so CycleCloud credentials, which
the `azure_cis` mode doesn't take:

- Cluster template settings (`IsReturnProxy`, credentials or passwords inline in templates, image pinning)
- CycleCloud web UI authentication (Entra ID SSO vs local accounts), CycleCloud version
- Service principal credentials stored in CycleCloud subscription records
- Autoscaling node arrays without `MaxCoreCount` / `MaxCount`, and clusters without a CycleCloud budget alert
- Scheduler configuration (Slurm / PBS / LSF) on the nodes. Use `twigs host` / host benchmark for these.
