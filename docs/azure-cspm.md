# Azure security posture checks: setup and user guide

`twigs azure-cspm` checks your Azure subscriptions and your Microsoft Entra ID
tenant for security misconfigurations, signs of abuse and missing cost
controls, and reports the results to ThreatWorx.

- **Read-only.** It never changes anything in Azure, installs no agents and
  never reads the values of secrets or keys.
- **Broad.** 231 checks across 30 Azure services.
- **Actionable.** Each finding names the resource, what was found, why it
  matters, how to fix it and which compliance controls it relates to.

## Contents

1. [Setup at a glance](#setup-at-a-glance)
2. [Requirements](#requirements)
3. [Permissions](#permissions)
4. [Create the service principal](#create-the-service-principal): [command line](#option-a-command-line) or [Azure portal](#option-b-azure-portal)
5. [Sign in and verify access](#sign-in-and-verify-access)
6. [Run a scan](#run-a-scan)
7. [Schedule scans](#schedule-scans)
8. [Understand the results](#understand-the-results)
9. [How to...](#how-to)
10. [Troubleshooting](#troubleshooting)
11. [Security and privacy](#security-and-privacy)

## Setup at a glance

| Step | Who | Where |
|---|---|---|
| 1. Install twigs and the Azure CLI | System administrator | Scan machine |
| 2. Create a service principal, assign its roles and grant its permissions | Azure and Entra ID administrators | Any machine with the Azure CLI, Azure Cloud Shell or the Azure portal |
| 3. Sign in as the service principal and verify access | System administrator | Scan machine |
| 4. Run a test scan, then a real one | System administrator | Scan machine |
| 5. Schedule it | System administrator | Scan machine |

**In a hurry?** With only the **Reader** role on a subscription, 207 of the
231 checks can run. You can add the other permissions later.

## Requirements

**Scan machine**

- Linux, macOS or Windows with Python 3.8 or later
- twigs 1.4.5 or later:

  ```bash
  pip install --upgrade twigs
  twigs --version
  ```

- The Azure CLI (`az`):
  [installation instructions](https://learn.microsoft.com/cli/azure/install-azure-cli).
  This guide was checked with version 2.72. No extensions are needed.
- Outbound HTTPS (port 443) to:

  | Host | Used for |
  |---|---|
  | `login.microsoftonline.com` | Signing in to Azure |
  | `management.azure.com` | Reading Azure settings |
  | `graph.microsoft.com` | Entra ID checks |
  | `*.vault.azure.net` | Key, secret and certificate expiry checks |
  | Your ThreatWorx instance, for example `threatworx.io` | Reporting results |

  Azure Government and Azure China use different Microsoft hosts.

**ThreatWorx account**

- The email address, password and instance name you use for ThreatWorx, or an
  API token

**Azure administrators** (for setup only)

| To do this | You need |
|---|---|
| Create the service principal | Permission to register applications in Entra ID, for example the Application Administrator role |
| Assign roles on a subscription | Owner or User Access Administrator on that subscription |
| Assign roles for the whole tenant | Owner or User Access Administrator on the Tenant Root Group. [How to get it temporarily](#temporary-access-to-the-tenant-root-group) |
| Grant the Microsoft Graph permissions | Global Administrator |

## Permissions

Only the first row is required. Each of the others turns on more checks.

| | Permission | Where | Turns on | Also needs |
|---|---|---|---|---|
| **Required** | **Reader** role | Tenant Root Group, or each subscription | 207 checks | |
| Recommended | **Policy.Read.All** and **Directory.Read.All** | Microsoft Graph, *application* permissions | 17 checks: most Entra ID checks, plus guests with privileged roles and leftover role assignments | |
| Recommended | **AuditLog.Read.All** | Microsoft Graph, *application* permission | 3 checks: inactive users, and administrators or users without MFA | Entra ID P1 license, and the two permissions above |
| Optional | **Key Vault Reader** role | Tenant Root Group, or each subscription | 3 checks: expiry of keys, secrets and certificates | Network access to each vault |
| Optional | **RoleManagement.Read.Directory** | Microsoft Graph, *application* permission | 1 check: permanent administrator roles | Entra ID P2 license |

- **Key Vault Reader** shows names and expiry dates. It does not allow reading
  secret values.
- If a permission is missing, only the checks that need it are skipped. twigs
  lists them at the end of the scan and never reports them as passed.
- No write permission is needed. Don't assign Contributor or Owner.

### One subscription or the whole tenant?

twigs scans every enabled subscription that the service principal can see.

| Assign the roles on | What is scanned | Choose this if |
|---|---|---|
| **Tenant Root Group** (recommended) | All current and *future* subscriptions | You want full coverage without maintenance |
| A management group | All subscriptions below it | You want to cover one part of the organization |
| Individual subscriptions | Only those | You want to start small or limit access |

## Create the service principal

A service principal is a non-human account that twigs uses to sign in. Use
**one** of these options:

- [Option A: command line](#option-a-command-line)
- [Option B: Azure portal](#option-b-azure-portal)
- If twigs runs on an Azure virtual machine, a
  [managed identity](#use-a-managed-identity-instead) avoids having a secret
  at all.

### Option A: command line

Run these commands in Bash, for example in
[Azure Cloud Shell](https://shell.azure.com), signed in as an administrator.
Use the same session for all steps, because later steps use the variables set
in earlier ones.

**Step 1. Create the service principal.**

```bash
TENANT=$(az account show --query tenantId -o tsv)
az ad sp create-for-rbac --name twigs-azure-cspm --years 1
```

The output contains `appId`, `password` and `tenant`. Store the password in
your password manager or vault now, because **it can't be shown again**. Then
set:

```bash
APPID=<appId from the output>
```

**Step 2. Choose the scope.** Run **one** of these:

```bash
# The whole tenant (Tenant Root Group)
SCOPE=/providers/Microsoft.Management/managementGroups/$TENANT

# Or a single subscription
SCOPE=/subscriptions/<subscription-id>
```

**Step 3. Assign the roles.** To cover several individual subscriptions,
repeat steps 2 and 3 for each one.

```bash
# Required
az role assignment create --assignee $APPID --role "Reader" --scope $SCOPE

# Optional: expiry of keys, secrets and certificates
az role assignment create --assignee $APPID --role "Key Vault Reader" --scope $SCOPE
```

If you get `AuthorizationFailed` for the whole tenant, see
[Temporary access to the Tenant Root Group](#temporary-access-to-the-tenant-root-group).

**Step 4. Grant the Microsoft Graph permissions** (recommended).

```bash
GRAPH=00000003-0000-0000-c000-000000000000     # Microsoft Graph

# Policy.Read.All, Directory.Read.All and AuditLog.Read.All
az ad app permission add --id $APPID --api $GRAPH --api-permissions \
   246dd0d5-5bd0-4def-940b-0421030a5b68=Role \
   7ab1d382-f21e-4acd-a863-ba3e13f7da61=Role \
   b0afded3-3588-46d8-8b3d-9842eff778da=Role

# Optional, needs Entra ID P2: RoleManagement.Read.Directory
az ad app permission add --id $APPID --api $GRAPH --api-permissions \
   483bed4a-2ad3-4361-a73b-c83ccdbdc53c=Role

# Approve them (as Global Administrator)
az ad app permission admin-consent --id $APPID
```

- `permission add` suggests running `az ad app permission grant`. Ignore that:
  it is for a different kind of permission.
- If `admin-consent` fails right after you created the service principal, wait
  a minute and try again.

Continue with [Sign in and verify access](#sign-in-and-verify-access).

### Option B: Azure portal

Menu names can differ slightly, because Microsoft changes the portal often.

**Step 1. Register the application.**

1. Open the [Azure portal](https://portal.azure.com) and go to
   **Microsoft Entra ID** > **App registrations** > **New registration**.
2. Enter the name `twigs-azure-cspm`, keep the single-tenant option and select
   **Register**.
3. On the **Overview** page, copy the **Application (client) ID** and the
   **Directory (tenant) ID**.

**Step 2. Create a secret.**

1. Go to **Certificates & secrets** > **Client secrets** > **New client
   secret**.
2. Choose an expiry of 12 months or less and select **Add**.
3. Copy the **Value** (not the *Secret ID*) and store it in your password
   manager or vault. It can't be shown again after you leave the page.

**Step 3. Assign the roles.**

1. Open the scope you chose:
   - whole tenant: **Management groups** > **Tenant Root Group**
   - single subscription: **Subscriptions** > your subscription
2. Go to **Access control (IAM)** > **Add** > **Add role assignment**.
3. Select the role **Reader**, then **Next**.
4. Choose **User, group, or service principal**, select **Select members**,
   search for `twigs-azure-cspm` and select it. Applications only appear once
   you type their name.
5. Select **Review + assign**.
6. Optional: repeat for the role **Key Vault Reader**.

**Step 4. Grant the Microsoft Graph permissions** (recommended).

1. Go back to the app registration and open **API permissions** > **Add a
   permission** > **Microsoft Graph**.
2. Choose **Application permissions**, *not* Delegated permissions.
3. Select `Policy.Read.All`, `Directory.Read.All` and `AuditLog.Read.All`. With
   Entra ID P2, also select `RoleManagement.Read.Directory`.
4. Select **Add permissions**, then **Grant admin consent for \<your
   organization\>**. Every permission must show a green **Granted** status.

### Temporary access to the Tenant Root Group

By default nobody can assign roles on the Tenant Root Group, not even a Global
Administrator. A Global Administrator can give themselves this access for the
duration of the setup.

1. **Turn it on:** in the portal, go to **Microsoft Entra ID** >
   **Properties** > **Access management for Azure resources** > **Yes** >
   **Save**. Or run:

   ```bash
   az rest --method post --url "/providers/Microsoft.Authorization/elevateAccess?api-version=2016-07-01"
   ```

2. Sign out and in again, then assign the roles.
3. **Turn it off when you're done.** Set the same switch to **No**, or run:

   ```bash
   az role assignment delete --assignee <your-user-object-id> \
      --role "User Access Administrator" --scope /
   ```

### Key vaults that use access policies

The Key Vault Reader role only works for vaults that use Azure RBAC. For each
vault that still uses access policies, add a policy:

```bash
az keyvault set-policy --name <vault-name> --spn $APPID \
   --key-permissions list --secret-permissions list --certificate-permissions list
```

If a vault has a firewall, also allow the public IP address of the scan
machine, or run twigs from a network that can reach the vault.

## Sign in and verify access

Do this on the scan machine, **as the operating system user that will run
twigs**. The Azure CLI stores its sign-in per user.

**Sign in:**

```bash
read -rs AZ_SECRET      # paste the secret and press Enter; it isn't displayed
az login --service-principal -u <appId> --password="$AZ_SECRET" --tenant <tenant-id>
unset AZ_SECRET
```

On Windows, or if you prefer a prompt, leave out `--password`. The Azure CLI
then asks for it.

**Check the subscriptions.** Every enabled subscription listed here is
scanned:

```bash
az account list --refresh -o table
```

**Check the Microsoft Graph permissions:**

```bash
# Policy.Read.All: prints "authorizationPolicy"
az rest --url "https://graph.microsoft.com/v1.0/policies/authorizationPolicy" --query id -o tsv

# AuditLog.Read.All: prints a number
az rest --url 'https://graph.microsoft.com/v1.0/reports/authenticationMethods/userRegistrationDetails?$top=1' --query "length(value)"
```

New roles and permissions can take several minutes to work. If something is
missing, wait, sign in again and repeat the check.

## Run a scan

**1. Sign in to ThreatWorx** (once):

```bash
twigs login
```

You can also pass `--handle`, `--token` and `--instance` before `azure-cspm`,
or set the environment variables `TW_HANDLE`, `TW_TOKEN` and `TW_INSTANCE`.

**2. Do a test scan.** It doesn't upload any findings, but saves them to a
file that you can review:

```bash
twigs -v --test --sbom azure-findings.json azure-cspm
```

**3. Run the real scan:**

```bash
twigs -v azure-cspm
```

General options such as `-v` and `--test` go **before** `azure-cspm`.

A small subscription takes about a minute. Larger environments take longer,
depending on the number of subscriptions and resources.

**What you should see** (example):

```text
INFO     Running 231 Azure CSPM checks using the current Azure CLI login
INFO     Found 2 enabled subscription(s) in 1 tenant(s): Production (...), Test (...)
INFO     Azure CSPM: 231 check(s), 48 finding(s), 2 of 2 subscription(s) scanned
WARNING  1 check(s) could not be evaluated (missing permission or API unavailable):
WARNING    azure-cspm-entra-014: ...
```

Check that the number of subscriptions is right, and read the list of checks
that could not be evaluated.

## Schedule scans

Run the scan at least daily. The abuse checks, for example for crypto mining,
look at the last 7 days, so run it **hourly** if early warning matters to you.

**Linux and macOS.** First run `twigs login` and `az login` as the user that
owns the job. Find the full paths with `which twigs` and `which az`, then run
`crontab -e` and add:

```cron
PATH=/usr/local/bin:/usr/bin:/bin
# Every day at 02:00
0 2 * * * cd $HOME && twigs -v azure-cspm
```

`PATH` must include the folders of both `twigs` and `az`. The log is written
to `twigs_azure-cspm.log` in the folder where twigs runs, and is replaced on
each run.

twigs can also create the job for you with
`twigs --schedule "0 2 * * *" azure-cspm`. This runs a scan right away, and
**stores your ThreatWorx token in the crontab in plain text**. The manual entry
above avoids that.

**Windows.** Create a task in Task Scheduler that runs `twigs -v azure-cspm` as
the user who ran both logins.

## Understand the results

### Assets in ThreatWorx

| Asset | Name | Contains |
|---|---|---|
| One per subscription | Subscription name | Findings for the subscription and its resources |
| One per Entra ID tenant | `<organization> (Microsoft Entra ID)` | Findings for users, guests, applications and sign-in. Only appears if the Microsoft Graph permissions are granted |

All of them have the tags `Azure` and `CSPM`. Findings have the type
**Azure CSPM**.

### What is checked

| Area | Examples |
|---|---|
| Identity | MFA, guests, inactive users, powerful applications, expiring credentials, too many owners |
| Network and compute | Management ports open to the internet, unencrypted or unpatched VMs |
| Data | Public storage, weak encryption in transit, open database firewalls, Key Vault protection and expiry |
| Apps, containers and AI | App Service, Functions, AKS, container registries, API Management, Azure AI |
| Monitoring | Missing logs and alerts, Microsoft Defender for Cloud coverage |
| Resilience | Backups, recovery options, resource locks |
| Signs of abuse | Unusual VM creation, unexpected regions, quota increases |
| Costs | Missing budgets and alerts, cost spikes, spending in new regions or services |
| Azure CycleCloud | Server, cluster and storage configuration |

The [check catalog](../twigs/azure_cspm/README.md#check-catalog) lists every
check with its severity and the permission it needs.

### Severity

| Severity | Suggested handling |
|---|---|
| Critical, High | Fix first. Often exploitable directly, or gives wide access |
| Medium | Plan a fix |
| Low | Fix as part of regular hardening |
| Info | Good practice. Decide whether it applies to you |

### Compliance references

Findings list related controls from the Microsoft cloud security benchmark
and, where they apply, CIS, NIST SP 800-53, NIST CSF, PCI DSS, SOC 2,
ISO/IEC 27001, HIPAA (HITRUST CSF), NIS2 and GDPR.

Use them as a cross-reference. They are **not** a compliance assessment: a
subscription without findings is not automatically compliant.

### When findings close

- A fixed finding closes after the next scan.
- Signs of abuse are reported for 7 days after the event and then close by
  themselves, so investigate them promptly.
- **If a check can't run, its open findings also close** until it can run
  again. Watch for "could not be evaluated" warnings, for example after a
  permission was removed.
- If a whole subscription can't be scanned, its findings stay as they are.

## How to...

### Scan only some subscriptions

Use names or IDs, separated by commas:

```bash
twigs -v azure-cspm --subscriptions "Production,11111111-2222-3333-4444-555555555555"
```

### Renew the secret before it expires

When the secret expires, scans stop working, so set a reminder. As an
administrator:

```bash
az ad app credential reset --id <appId> --years 1
```

This replaces all existing secrets of the application. Store the new one, then
[sign in again](#sign-in-and-verify-access) on the scan machine.

### Use a certificate instead of a secret

In step 1 of option A, add `--create-cert`:

```bash
az ad sp create-for-rbac --name twigs-azure-cspm --create-cert --years 1
```

The output shows the path of a `.pem` file, which contains the private key. If
you created it in Cloud Shell or on another machine, move it securely to the
scan machine. Make it readable only by the twigs user (`chmod 600`) and keep
it in place, then sign in:

```bash
az login --service-principal -u <appId> --certificate <path-to-pem-file> --tenant <tenant-id>
```

### Use a managed identity instead

If twigs runs on an Azure virtual machine, there is no secret to store or
renew.

1. As an administrator, turn on the identity of the VM and get its object ID:

   ```bash
   az vm identity assign --name <vm-name> --resource-group <resource-group>
   SP=$(az vm show --name <vm-name> --resource-group <resource-group> --query identity.principalId -o tsv)
   ```

2. Set `SCOPE` as in step 2 of [option A](#option-a-command-line) and assign
   the roles:

   ```bash
   az role assignment create --assignee-object-id $SP --assignee-principal-type ServicePrincipal \
      --role "Reader" --scope $SCOPE
   ```

   Optionally repeat this with `"Key Vault Reader"`.

3. Grant the Microsoft Graph permissions. The portal has no screen for this,
   so use the command line in Bash:

   ```bash
   GRAPH=$(az ad sp show --id 00000003-0000-0000-c000-000000000000 --query id -o tsv)
   # Policy.Read.All, Directory.Read.All, AuditLog.Read.All
   for ROLE in 246dd0d5-5bd0-4def-940b-0421030a5b68 \
               7ab1d382-f21e-4acd-a863-ba3e13f7da61 \
               b0afded3-3588-46d8-8b3d-9842eff778da; do
     az rest --method post \
       --url "https://graph.microsoft.com/v1.0/servicePrincipals/$SP/appRoleAssignments" \
       --body "{\"principalId\":\"$SP\",\"resourceId\":\"$GRAPH\",\"appRoleId\":\"$ROLE\"}"
   done
   ```

4. On the VM, sign in with `az login --identity`.

Permission changes for a managed identity can take up to 24 hours to work.

### Scan more than one tenant

The simplest way is a separate service principal per tenant. On the scan
machine, run `az login` once for each. twigs scans all of them in one run.

### Scan Azure Government or Azure China

Select the cloud before you sign in:

```bash
az cloud set --name AzureUSGovernment      # or AzureChinaCloud
```

Some checks may not be available there, and are listed as not evaluated.

### Adjust the cost spike checks

Set these environment variables for the user that runs twigs. Amounts are in
your billing currency.

| Variable | Default | Meaning |
|---|---|---|
| `TWIGS_AZURE_COST_SPIKE_FACTOR` | 3 | How many times the usual daily cost counts as a spike |
| `TWIGS_AZURE_COST_SPIKE_MIN` | 100 | Ignore spikes smaller than this amount |
| `TWIGS_AZURE_COST_NEW_MIN` | 50 | Ignore new regions or services that cost less than this in 7 days |

### Move from `twigs azure_cis`

`azure-cspm` replaces the older `azure_cis` mode and uses separate assets.

1. Set up and schedule `azure-cspm`.
2. Compare the results, then stop the `azure_cis` job.
3. Retire the old `azure_cis` asset in ThreatWorx.

### Remove access

To stop using the feature, remove the scheduled job and run `az logout` on the
scan machine. Then, as an administrator:

```bash
# Repeat for each role and scope that you assigned
az role assignment delete --assignee <appId> --role "Reader" --scope <scope>
az ad app delete --id <appId>
```

## Troubleshooting

Start with more detail: `twigs -vv --test azure-cspm`.

| Message or symptom | Cause and solution |
|---|---|
| `Azure CLI is not logged in` | Run `az login` as the same operating system user that runs twigs |
| `Unable to run Azure CLI (az)` | `az` is not installed or not in the `PATH`. In cron, set `PATH` as shown in [Schedule scans](#schedule-scans) |
| `No subscriptions found` during `az login`, or a subscription is missing | The service principal has no role there, the role is only minutes old, or the subscription is disabled. Check the role assignment, then sign in again |
| `AADSTS7000215: Invalid client secret` | You may have copied the *Secret ID* instead of the *Value*. Create a new secret if needed |
| `AADSTS7000222`, expired secret | [Renew the secret](#renew-the-secret-before-it-expires) |
| `Insufficient privileges`, `Authorization_RequestDenied` or `accessDenied` for Entra ID checks | A Microsoft Graph permission is missing, was added as *Delegated* instead of *Application*, or has no admin consent |
| `Authentication_MSGraphPermissionMissing ... AuditLog.Read.All` | Grant `AuditLog.Read.All` with admin consent, or ignore it if you don't need these 3 checks |
| `AadPremiumLicenseRequired` or another license message | The tenant doesn't have the Entra ID license for this check. You can ignore it |
| `Forbidden` for Key Vault checks | The Key Vault Reader role or access policy is missing, or the firewall of the vault blocks the scan machine |
| `AuthorizationFailed` when assigning roles | You need Owner or User Access Administrator at that scope. See [Temporary access](#temporary-access-to-the-tenant-root-group) |
| No Entra ID asset in ThreatWorx | None of the Entra ID checks could run. Grant the Microsoft Graph permissions |
| Permissions look right but checks still fail | Wait a few minutes, run `az logout`, sign in again and retry |
| The scan is slow | Azure limits how fast some data can be read, especially costs. twigs waits and retries. Use `--subscriptions` to split large environments |

If you contact ThreatWorx support, include `twigs_azure-cspm.log`. It contains
resource names and IDs, so review it first.

## Security and privacy

- **What is sent to ThreatWorx:** subscription and tenant names and IDs, and
  the findings. Findings can include resource names, settings, IP addresses,
  cost amounts, and the names or sign-in names of users and applications. To
  see exactly what would be sent, do a test scan with `--sbom`.
- **What is never read:** secret values, private keys, storage account keys,
  file contents or database contents.
- **Protect the scan machine.** The Azure CLI keeps the service principal
  sign-in in the user's `.azure` folder, and twigs keeps its login in `.tw`.
  Use a dedicated operating system user and limit who can access the machine.
- **Use the service principal only for twigs**, and limit secrets to 12 months
  or less.
- **It can show up in its own results.** For example, twigs may report this
  service principal if its secret is about to expire.
