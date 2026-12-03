# Azure CycleCloud misconfiguration checks (ARM / control-plane)
# rating: 1 (lowest) - 5 (highest)
az_cc_metadata = {
    "CC-1": {
        "title": "CycleCloud server managed identity has broad privileged role assignment",
        "category": "Azure CycleCloud - Identity",
        "rating": "4",
        "description": "The managed identity attached to the CycleCloud server holds Owner, Contributor, User Access Administrator or Role Based Access Control Administrator at subscription or management group scope.",
        "rationale": "CycleCloud uses this identity to create and delete VMs, disks, NICs and storage for clusters. A subscription-wide privileged role means a compromise of the CycleCloud web application or server VM gives an attacker control over every resource in the subscription, not just the HPC clusters.",
        "remediation": "Create a custom role containing only the permissions documented for CycleCloud (https://learn.microsoft.com/azure/cyclecloud/how-to/managed-identities) and assign it to the managed identity scoped to the resource group(s) used by CycleCloud clusters. Then remove the broad Owner/Contributor assignment.",
        "recommendation": "Scope the CycleCloud server identity to a least-privilege custom role on the cluster resource groups."
    },
    "CC-2": {
        "title": "CycleCloud server does not use a managed identity",
        "category": "Azure CycleCloud - Identity",
        "rating": "3",
        "description": "The CycleCloud server VM has no system-assigned or user-assigned managed identity.",
        "rationale": "Without a managed identity, CycleCloud must be configured with a service principal client secret, which is stored in the CycleCloud application, has to be rotated manually and can be exfiltrated and reused from outside Azure.",
        "remediation": "Enable a system-assigned or user-assigned managed identity on the CycleCloud server VM, grant it a least-privilege custom role, and switch the CycleCloud subscription configuration to 'Managed Identity'. Delete the old service principal secret.",
        "recommendation": "Use a managed identity for CycleCloud instead of a service principal secret."
    },
    "CC-3": {
        "title": "CycleCloud server has a public IP address",
        "category": "Azure CycleCloud - Network",
        "rating": "3",
        "description": "A public IP address is attached to the CycleCloud server's network interface.",
        "rationale": "The CycleCloud server holds credentials capable of creating and deleting Azure resources. Exposing it directly to the Internet increases its attack surface; Microsoft recommends access via Azure Bastion, VPN/ExpressRoute or a private endpoint.",
        "remediation": "Remove the public IP from the CycleCloud server NIC and access the web UI through Azure Bastion, a jump host, VPN or ExpressRoute.",
        "recommendation": "Do not attach public IP addresses to the CycleCloud server."
    },
    "CC-4": {
        "title": "CycleCloud server management ports reachable from the Internet",
        "category": "Azure CycleCloud - Network",
        "rating": "5",
        "description": "Effective NSG rules (NIC and subnet) allow inbound traffic from any source / Internet to the CycleCloud server on SSH, RDP or web UI ports (22, 3389, 80, 443, 8080, 8443), and the server has a public IP.",
        "rationale": "An Internet-reachable CycleCloud web UI or SSH endpoint can be brute-forced or exploited, and compromise of the server leads to compromise of every cluster and of the Azure resources its identity can manage.",
        "remediation": "Restrict the inbound NSG rules to known administrative source ranges, or remove the public IP and use Azure Bastion / VPN. Enable SSO (Entra ID) for the CycleCloud web UI.",
        "recommendation": "Do not expose CycleCloud management ports to the Internet."
    },
    "CC-5": {
        "title": "CycleCloud cluster node has a public IP address",
        "category": "Azure CycleCloud - Network",
        "rating": "3",
        "description": "A CycleCloud cluster node VM or node array scale set has public IP addresses assigned.",
        "rationale": "Scheduler, login and compute nodes share cluster secrets (e.g. munge keys, shared file systems). Public IPs on nodes expose them directly to the Internet and bypass the CycleCloud return proxy / bastion model.",
        "remediation": "Set 'AssociatePublicIpAddress = false' for the node/nodearray in the cluster template (or untick 'Public Head Node' in the UI), enable 'IsReturnProxy' where needed, and reach nodes through Azure Bastion or a jump host.",
        "recommendation": "Do not assign public IP addresses to cluster nodes."
    },
    "CC-6": {
        "title": "CycleCloud cluster node reachable from the Internet",
        "category": "Azure CycleCloud - Network",
        "rating": "5",
        "description": "Effective NSG rules allow inbound traffic from any source / Internet to a cluster node with a public IP on SSH, RDP or Slurm daemon ports (22, 3389, 6817-6819).",
        "rationale": "Internet-reachable SSH and scheduler daemons on HPC nodes are routinely brute-forced and exploited. Slurm daemons in particular trust any client holding the munge key and are not designed to face the Internet.",
        "remediation": "Remove the public IP from the node or restrict the NIC/subnet NSG inbound rules to trusted administrative ranges.",
        "recommendation": "Do not expose cluster node SSH or scheduler ports to the Internet."
    },
    "CC-7": {
        "title": "CycleCloud cluster node identity has broad privileged role assignment",
        "category": "Azure CycleCloud - Identity",
        "rating": "4",
        "description": "A managed identity attached to a cluster node holds Owner, Contributor, User Access Administrator or Role Based Access Control Administrator at subscription or management group scope.",
        "rationale": "Every user who can run a job on the cluster can obtain a token for the node's managed identity from the instance metadata service. A broad privileged role turns any cluster user into a subscription administrator.",
        "remediation": "Assign node identities only the data-plane roles they need (e.g. Storage Blob Data Reader on specific containers) at the narrowest scope, and remove subscription-scope privileged role assignments.",
        "recommendation": "Grant cluster node identities least-privilege, narrowly scoped roles."
    },
    "CC-8": {
        "title": "CycleCloud locker storage account allows anonymous blob access",
        "category": "Azure CycleCloud - Storage",
        "rating": "4",
        "description": "A storage account in the CycleCloud server's resource group (typically the CycleCloud locker) does not have 'allowBlobPublicAccess' set to false.",
        "rationale": "The locker holds cluster-init projects and scripts that every node downloads and executes as root. A container accidentally made public leaks configuration and secrets; it is also a precondition for tampering scenarios.",
        "remediation": "az storage account update --name <account> --resource-group <rg> --allow-blob-public-access false",
        "recommendation": "Disable anonymous blob access on the CycleCloud locker storage account."
    },
    "CC-9": {
        "title": "CycleCloud locker storage account accessible from all networks",
        "category": "Azure CycleCloud - Storage",
        "rating": "3",
        "description": "A storage account in the CycleCloud server's resource group allows public network access with a default network rule of 'Allow'.",
        "rationale": "Write access to the locker means code execution on every cluster node. Restricting it to the cluster virtual network(s) limits the blast radius of leaked keys or SAS tokens.",
        "remediation": "Set the storage firewall default action to Deny and allow only the CycleCloud and cluster subnets (service endpoint or private endpoint): az storage account update --name <account> --resource-group <rg> --default-action Deny, then az storage account network-rule add for each subnet.",
        "recommendation": "Restrict network access to the CycleCloud locker storage account to the cluster virtual networks."
    },
    "CC-10": {
        "title": "CycleCloud locker storage account allows shared key authorization",
        "category": "Azure CycleCloud - Storage",
        "rating": "2",
        "description": "A storage account in the CycleCloud server's resource group does not have 'allowSharedKeyAccess' set to false.",
        "rationale": "Account keys grant full control of all data in the account, never expire unless rotated and are not tied to an identity. With managed identity based locker access (CycleCloud 8.x) shared keys are not needed.",
        "remediation": "Configure CycleCloud to access the locker using managed identity, then run: az storage account update --name <account> --resource-group <rg> --allow-shared-key-access false. Verify older CycleCloud releases support this before disabling.",
        "recommendation": "Disable shared key authorization on the CycleCloud locker storage account."
    },
    "CC-11": {
        "title": "CycleCloud VM does not have encryption at host enabled",
        "category": "Azure CycleCloud - Encryption",
        "rating": "2",
        "description": "The CycleCloud server or a cluster node VM / scale set does not have encryption at host enabled.",
        "rationale": "Without encryption at host, temporary disks and OS/data disk caches on the VM host are not encrypted. HPC nodes commonly use the temporary / local NVMe disk as scratch space for job data.",
        "remediation": "Register the EncryptionAtHost feature on the subscription and set 'EncryptionAtHost = true' on the node/nodearray in the cluster template (or enable it on the server VM while deallocated).",
        "recommendation": "Enable encryption at host on CycleCloud server and cluster nodes."
    },
    "CC-12": {
        "title": "CycleCloud locker storage account permits insecure transport",
        "category": "Azure CycleCloud - Storage",
        "rating": "3",
        "description": "A storage account in the CycleCloud server's resource group allows HTTP traffic or TLS versions below 1.2.",
        "rationale": "Cluster-init scripts and project files are transferred from the locker to nodes. Unencrypted or weakly encrypted transport allows interception or tampering.",
        "remediation": "az storage account update --name <account> --resource-group <rg> --https-only true --min-tls-version TLS1_2",
        "recommendation": "Require HTTPS and TLS 1.2+ on the CycleCloud locker storage account."
    },
    "CC-13": {
        "title": "CycleCloud cluster resource group has no cost budget with alerting",
        "category": "Azure CycleCloud - Cost Control",
        "rating": "3",
        "description": "A resource group running CycleCloud cluster nodes has no Azure Cost Management budget with an enabled notification, and neither does its subscription.",
        "rationale": "HPC clusters can autoscale to thousands of cores within minutes. Without a budget, runaway jobs, mis-sized node arrays or a missing MaxCoreCount can run up large costs that are only noticed on the invoice. Budgets do not stop resources and can lag actual spend by up to a day or more, but they are the baseline alerting control.",
        "remediation": "Create a monthly budget with email or action group notifications at the subscription or cluster resource group scope, e.g.: az consumption budget create --budget-name hpc-monthly --amount <amount> --category cost --time-grain monthly --start-date <yyyy-mm-01> --end-date <yyyy-mm-dd> --resource-group <rg>, then add notifications (e.g. at 80% actual and 100% forecast) in the portal or via the Budgets REST API. Also set a per-cluster budget alert in CycleCloud and a MaxCoreCount on autoscaling node arrays.",
        "recommendation": "Set cost budgets with alert notifications for resource groups that run CycleCloud clusters."
    },
    "CC-14": {
        "title": "HPC / GPU vCPU quota far exceeds usage in a CycleCloud region",
        "category": "Azure CycleCloud - Cost Control",
        "rating": "2",
        "description": "In a region where CycleCloud runs, the subscription's vCPU quota for an HPC (H, HB, HC, HX) or GPU (NC, ND, NV, NG) VM family is far above current use (at least 1000 unused vCPUs and less than 20% in use).",
        "rationale": "The regional vCPU quota is the hard ceiling on how much compute anyone in the subscription can run, and so the cost ceiling when CycleCloud MaxCoreCount is missing or too high or when VMs are created outside CycleCloud. Large unused quota on expensive families means that ceiling does not limit spend. This check uses usage at scan time, so a cluster that was scaled down when the scan ran can look idle; review the finding against peak usage before changing quota.",
        "remediation": "Compare the quota with peak usage (CycleCloud usage reports, Cost Management) and request a quota decrease for families that are not needed (Azure portal: Quotas > Compute, or a support request). Make sure autoscaling node arrays have MaxCoreCount set so CycleCloud does not rely on quota as its only limit.",
        "recommendation": "Keep HPC and GPU vCPU quotas close to what the clusters need at peak."
    },
}
