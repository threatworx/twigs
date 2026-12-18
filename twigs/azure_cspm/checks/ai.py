"""Azure AI services (incl. Azure OpenAI), AI Search and Azure Machine Learning checks."""
from ..core import check, Finding, p, low, is_true, label

COG = 'microsoft.cognitiveservices/accounts'
SEARCH = 'microsoft.search/searchservices'
AML = 'microsoft.machinelearningservices/workspaces'
BASELINE = 'https://learn.microsoft.com/security/benchmark/azure/baselines/azure-openai-security-baseline'


def _what(r):
    t = low(r.get('type'))
    if t == SEARCH:
        return 'AI Search service %s' % label(r)
    return '%s account %s' % (r.get('kind') or 'AI services', label(r))


@check(id='azure-cspm-ai-001', service='AI', rating=2,
       title='AI service allows API key authentication',
       description='Local (API key) authentication is enabled on the Azure AI services / Azure OpenAI account or AI Search service.',
       rationale='API keys are shared secrets that are easily leaked in code and notebooks, giving anyone who finds them use of the models and data (and the bill).',
       remediation='Move clients to Microsoft Entra ID authentication, then set disableLocalAuth to true.',
       references=['https://learn.microsoft.com/azure/ai-services/disable-local-auth', BASELINE],
       mcsb=['IM-1'])
def local_auth(inv):
    for r in inv.resources(COG, SEARCH):
        if not is_true(p(r, 'disableLocalAuth')):
            yield Finding(r['id'], "%s allows API key authentication" % _what(r))


@check(id='azure-cspm-ai-002', service='AI', rating=3,
       title='AI service is reachable from all networks',
       description='Public network access is enabled and no network restrictions are configured on the AI services account or AI Search service.',
       rationale='Model endpoints and indexed data can be reached from anywhere with a key or token, including prompt-injection and data extraction attempts.',
       remediation='Restrict network access to selected networks or private endpoints and disable public network access.',
       references=['https://learn.microsoft.com/azure/ai-services/cognitive-services-virtual-networks', BASELINE],
       mcsb=['NS-2'])
def network(inv):
    for r in inv.resources(COG):
        if low(p(r, 'publicNetworkAccess') or 'Enabled') != 'disabled' and low(p(r, 'networkAcls.defaultAction') or 'Allow') == 'allow':
            yield Finding(r['id'], "%s accepts connections from all networks" % _what(r))
    for r in inv.resources(SEARCH):
        if low(p(r, 'publicNetworkAccess') or 'enabled') != 'disabled' and not p(r, 'networkRuleSet.ipRules'):
            yield Finding(r['id'], "%s accepts connections from all networks" % _what(r))


@check(id='azure-cspm-ai-003', service='AI', rating=1,
       title='Azure OpenAI account does not use a customer-managed key',
       description='Data stored by the Azure OpenAI / AI services account (fine-tuning files, stored completions, assistants data) is encrypted with Microsoft-managed keys.',
       rationale='Customer-managed keys let the organisation control and revoke access to stored data; required by some compliance regimes.',
       remediation='Configure encryption with a customer-managed key in Key Vault (where data sensitivity or compliance requires it).',
       references=['https://learn.microsoft.com/azure/ai-services/openai/encrypt-data-at-rest', BASELINE],
       mcsb=['DP-5'])
def cmk(inv):
    for r in inv.resources(COG):
        if low(r.get('kind')) not in ('openai', 'aiservices'):
            continue
        if low(p(r, 'encryption.keySource')) != 'microsoft.keyvault':
            yield Finding(r['id'], "%s uses Microsoft-managed keys" % _what(r))


@check(id='azure-cspm-ai-004', service='AI', rating=2,
       title='Azure Machine Learning workspace is publicly accessible without network isolation',
       description='The workspace allows public network access and does not use a managed virtual network.',
       rationale='Compute, notebooks and data stores of an open workspace are reachable from the Internet and can exfiltrate data freely.',
       remediation='Enable managed virtual network isolation (allow only approved outbound) and use private endpoints for the workspace.',
       references=['https://learn.microsoft.com/azure/machine-learning/how-to-managed-network'],
       mcsb=['NS-2'])
def aml(inv):
    for w in inv.resources(AML):
        public = low(p(w, 'publicNetworkAccess') or 'Enabled') != 'disabled'
        isolated = low(p(w, 'managedNetwork.isolationMode')) in ('allowinternetoutbound', 'allowonlyapprovedoutbound')
        if public and not isolated:
            yield Finding(w['id'], "Machine Learning workspace %s is public without managed network isolation" % label(w))


DEPLOYMENTS = '/deployments?api-version=2024-10-01'
FILTERS = '/raiPolicies?api-version=2024-10-01'


@check(id='azure-cspm-ai-005', service='AI', rating=3,
       title='Chat model deployment does not block jailbreak attempts',
       description='A chat model deployment uses a custom content filter in which Prompt Shields for jailbreak attacks is off or only annotates. The default Microsoft filters block these attacks.',
       rationale='Jailbreak prompts make a model ignore its instructions. In an application that gives the model data or tools, this can leak data or trigger unwanted actions.',
       remediation='In the content filter used by the deployment, set Prompt Shields for jailbreak attacks to "Annotate and block", or use a default filter.',
       references=['https://learn.microsoft.com/azure/ai-services/openai/concepts/content-filter', BASELINE],
       mcsb=['PV-1'])
def prompt_shields(inv):
    accounts = [r for r in inv.resources(COG) if low(r.get('kind')) in ('openai', 'aiservices')]
    custom = {}
    for r, deployments in inv.child_lists(accounts, DEPLOYMENTS):
        for d in deployments:
            policy = p(d, 'raiPolicyName')
            if low(p(d, 'capabilities.chatCompletion')) == 'true' and policy and not low(policy).startswith('microsoft.'):
                custom.setdefault(r['id'], (r, []))[1].append((d.get('name'), policy))
    for r, policies in inv.child_lists([r for r, _ in custom.values()], FILTERS):
        blocking = {}
        for pol in policies:
            blocking[low(pol.get('name'))] = any(low(f.get('name')) == 'jailbreak' and is_true(f.get('enabled')) and is_true(f.get('blocking'))
                                                 for f in p(pol, 'contentFilters') or [])
        for name, policy in custom[r['id']][1]:
            if low(policy) not in blocking:
                inv.skip("%s: content filter %s not found" % (r.get('name'), policy))
            elif not blocking[low(policy)]:
                yield Finding(r['id'], "%s: deployment %s uses content filter %s" % (_what(r), name, policy))
