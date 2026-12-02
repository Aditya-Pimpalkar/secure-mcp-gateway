// Secure MCP Gateway on Azure Container Apps (FR-15, DD-15).
//
// Two shapes from one template:
//
//   Free-tier demo (the defaults): images from a public registry (GitHub Container Registry), secrets held as
//   Container Apps secrets, no Log Analytics, no storage account, every app scales to zero after a short idle
//   period. Only Container Apps' monthly free grant is used (180,000 vCPU-s, 360,000 GiB-s, 2 million requests per
//   subscription). The audit log lives on the gateway's local disk and resets when it scales to zero.
//
//   Production-like: useAcr, useKeyVault, persistAudit and enableLogs turn on Azure Container Registry, Key Vault
//   (read through a managed identity), an Azure Files share for the audit log, and Log Analytics. These cost money.
//
// In both, the MCP servers have internal ingress only, so agents reach them only through the gateway, and the
// gateway's admin API is an internal-only additional port. The environment is Consumption-only with no VNet or
// private endpoint, so it has no fixed charge.

targetScope = 'resourceGroup'

@description('Short name used as a prefix for resources (lowercase letters and digits).')
@minLength(3)
@maxLength(12)
param name string = 'mcpgw'

param location string = resourceGroup().location

@description('Image tag to deploy (images must already be in the registry).')
param imageTag string = 'latest'

@description('Registry and namespace of public images, used unless useAcr is true (for example ghcr.io/<owner>).')
param imageRegistry string = 'ghcr.io/aditya-pimpalkar'

@description('Create Azure Container Registry and pull images from it with a managed identity. About $5/month.')
param useAcr bool = false

@description('Keep secrets in Key Vault, read through a managed identity. Costs a few cents a month.')
param useKeyVault bool = false

@description('Keep the audit log and description pins on an Azure Files share. Costs a few cents a month.')
param persistAudit bool = false

@description('Send container logs to Log Analytics (first 5 GB/month free, capped at 0.1 GB/day here). Without it, use log streaming.')
param enableLogs bool = false

@description('Run Azure Cache for Redis so several gateway replicas share sessions and taint. Adds cost.')
param enableRedis bool = false

@description('OAuth 2.1 issuer of agent tokens. The default is the bundled dev issuer (scripts/dev-token.sh).')
param issuer string = 'http://localhost/dev-issuer'

@description('Expected audience (aud claim) of agent tokens.')
param audience string = 'secure-mcp-gateway'

@description('JWKS URL of the issuer, for example https://login.microsoftonline.com/<tenant>/discovery/v2.0/keys. Set this or jwks.')
param jwksUrl string = ''

@secure()
@description('JWKS document (public keys) for a self-hosted issuer such as the dev issuer. Set this or jwksUrl.')
param jwks string = ''

@secure()
@description('HMAC key for audit argument hashes (64 hex chars).')
param auditHmacKey string

@secure()
@description('Admin API token shared by the gateway and the dashboard.')
param adminToken string

@secure()
@description('Agent token for the dashboard\'s "Run the attack demo" button (research-bot). Empty hides the button.')
param demoAgentToken string = ''

@description('Expose the gateway\'s MCP endpoint to the internet. The demo does not need it.')
param gatewayPublic bool = true

@description('Public demo: the dashboard is reachable from anywhere, view-only (no approvals, no saving policies).')
param dashboardPublic bool = false

@description('CIDR allowed to reach the dashboard when it is not public. Empty keeps it internal-only.')
param dashboardAllowedCidr string = ''

@description('Seconds of no traffic before an app scales from one replica to zero.')
@minValue(60)
param cooldownSeconds int = 120

@description('Repository link shown in the dashboard.')
param repoUrl string = 'https://github.com/Aditya-Pimpalkar/secure-mcp-gateway'

@description('Monthly budget in the subscription currency; an email alert fires at 50%, 80% and 100%.')
param monthlyBudget int = 1

@description('Email address for budget alerts. Empty skips the budget.')
param budgetEmail string = ''

@description('Budget start date (first day of a month, yyyy-MM-01). Must not be in the past at first deployment.')
param budgetStartDate string = '${utcNow('yyyy-MM')}-01'

var suffix = uniqueString(resourceGroup().id, name)
var gatewayMaxReplicas = enableRedis ? 3 : 1
var useIdentity = useAcr || useKeyVault
var imagePrefix = useAcr ? registry!.properties.loginServer : imageRegistry
var hasDemo = !empty(demoAgentToken)

// ------------------------------------------------------------------------------------------------ shared

resource logs 'Microsoft.OperationalInsights/workspaces@2023-09-01' = if (enableLogs) {
  name: '${name}-logs-${suffix}'
  location: location
  properties: {
    sku: { name: 'PerGB2018' }
    retentionInDays: 30
    workspaceCapping: { dailyQuotaGb: json('0.1') } // stays inside the 5 GB/month free allowance
  }
}

resource identity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = if (useIdentity) {
  name: '${name}-id-${suffix}'
  location: location
}

resource registry 'Microsoft.ContainerRegistry/registries@2023-07-01' = if (useAcr) {
  name: '${name}acr${suffix}'
  location: location
  sku: { name: 'Basic' }
  properties: { adminUserEnabled: false }
}

var acrPullRole = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '7f951dda-4ed3-4680-a7ca-43fe172d538d')
resource acrPull 'Microsoft.Authorization/roleAssignments@2022-04-01' = if (useAcr) {
  scope: registry
  name: guid(registry.id, identity.id, acrPullRole)
  properties: {
    roleDefinitionId: acrPullRole
    principalId: identity!.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

resource vault 'Microsoft.KeyVault/vaults@2023-07-01' = if (useKeyVault) {
  name: take('${name}-kv-${suffix}', 24) // Key Vault names: at most 24 characters
  location: location
  properties: {
    tenantId: subscription().tenantId
    sku: { family: 'A', name: 'standard' }
    enableRbacAuthorization: true
    enableSoftDelete: true
    softDeleteRetentionInDays: 7
  }
}

var secretsUserRole = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '4633458b-17de-408a-b874-0445c86b69e6')
resource vaultRead 'Microsoft.Authorization/roleAssignments@2022-04-01' = if (useKeyVault) {
  scope: vault
  name: guid(vault.id, identity.id, secretsUserRole)
  properties: {
    roleDefinitionId: secretsUserRole
    principalId: identity!.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

// Secret values: in Key Vault (useKeyVault) or directly as Container Apps secrets (encrypted at rest, free).
var secretValues = {
  'audit-hmac-key': auditHmacKey
  'admin-token': adminToken
  jwks: jwks
  'demo-agent-token': demoAgentToken
}

resource vaultSecrets 'Microsoft.KeyVault/vaults/secrets@2023-07-01' = [for s in items(secretValues): if (useKeyVault && !empty(s.value)) {
  parent: vault
  name: s.key
  properties: { value: s.value }
}]

func appSecret(secretName string, value string, kv bool, vaultUri string, identityId string) object =>
  kv ? { name: secretName, keyVaultUrl: '${vaultUri}secrets/${secretName}', identity: identityId } : { name: secretName, value: value }

var vaultUri = useKeyVault ? vault!.properties.vaultUri : ''
var identityId = useIdentity ? identity.id : ''

resource storage 'Microsoft.Storage/storageAccounts@2023-05-01' = if (persistAudit) {
  name: take(toLower('${name}st${suffix}'), 24) // storage names: 3-24 lowercase letters and digits
  location: location
  kind: 'StorageV2'
  sku: { name: 'Standard_LRS' }
  properties: {
    minimumTlsVersion: 'TLS1_2'
    allowBlobPublicAccess: false
    supportsHttpsTrafficOnly: true
  }
}

resource fileService 'Microsoft.Storage/storageAccounts/fileServices@2023-05-01' = if (persistAudit) {
  parent: storage
  name: 'default'
}

resource auditShare 'Microsoft.Storage/storageAccounts/fileServices/shares@2023-05-01' = if (persistAudit) {
  parent: fileService
  name: 'gateway-data'
  properties: { shareQuota: 5 }
}

resource redis 'Microsoft.Cache/redis@2024-03-01' = if (enableRedis) {
  name: '${name}-redis-${suffix}'
  location: location
  properties: {
    sku: { name: 'Basic', family: 'C', capacity: 0 }
    enableNonSslPort: false
    minimumTlsVersion: '1.2'
  }
}

// ------------------------------------------------------------------------------------------------ apps

resource env 'Microsoft.App/managedEnvironments@2024-03-01' = {
  name: '${name}-env-${suffix}'
  location: location
  properties: enableLogs ? {
    appLogsConfiguration: {
      destination: 'log-analytics'
      logAnalyticsConfiguration: {
        customerId: logs!.properties.customerId
        sharedKey: logs!.listKeys().primarySharedKey
      }
    }
  } : {}
}

resource envStorage 'Microsoft.App/managedEnvironments/storages@2024-03-01' = if (persistAudit) {
  parent: env
  name: 'gatewaydata'
  properties: {
    azureFile: {
      accountName: storage.name
      accountKey: storage!.listKeys().keys[0].value
      shareName: auditShare.name
      accessMode: 'ReadWrite'
    }
  }
}

var registries = useAcr ? [{ server: registry!.properties.loginServer, identity: identity.id }] : []
var appIdentity = useIdentity ? { type: 'UserAssigned', userAssignedIdentities: { '${identity.id}': {} } } : { type: 'None' }

var mcpServers = [
  { name: 'fetch', port: 9101 }
  { name: 'filesystem', port: 9102 }
  { name: 'github', port: 9103 }
]

resource servers 'Microsoft.App/containerApps@2025-01-01' = [for s in mcpServers: {
  name: s.name
  location: location
  identity: appIdentity
  properties: {
    environmentId: env.id
    configuration: {
      registries: registries
      ingress: {
        external: false // reachable only inside the environment, i.e. through the gateway
        targetPort: s.port
        transport: 'http'
        allowInsecure: true // plain HTTP only inside the environment
      }
    }
    template: {
      containers: [
        {
          name: s.name
          image: '${imagePrefix}/mcpgw-servers:${imageTag}'
          args: [s.name, '--host', '0.0.0.0', '--port', string(s.port)]
          resources: { cpu: json('0.25'), memory: '0.5Gi' }
        }
      ]
      scale: { minReplicas: 0, maxReplicas: 1, cooldownPeriod: cooldownSeconds }
    }
  }
  dependsOn: [acrPull]
}]

var gatewaySecrets = concat([
  appSecret('audit-hmac-key', auditHmacKey, useKeyVault, vaultUri, identityId)
  appSecret('admin-token', adminToken, useKeyVault, vaultUri, identityId)
], empty(jwks) ? [] : [appSecret('jwks', jwks, useKeyVault, vaultUri, identityId)], enableRedis ? [
  { name: 'redis-url', value: 'rediss://:${redis!.listKeys().primaryKey}@${redis!.properties.hostName}:6380' }
] : [])

var redisEnv = enableRedis ? [
  { name: 'GATEWAY_TAINT_STORE', value: 'redis' }
  { name: 'REDIS_URL', secretRef: 'redis-url' }
] : [
  { name: 'GATEWAY_TAINT_STORE', value: 'memory' }
]

var authEnv = empty(jwks) ? [
  { name: 'GATEWAY_JWKS_URL', value: jwksUrl }
] : [
  { name: 'GATEWAY_JWKS_FILE', value: '/keys/jwks.json' }
]

var gatewayVolumes = concat(
  persistAudit ? [{ name: 'data', storageType: 'AzureFile', storageName: envStorage.name }] : [{ name: 'data', storageType: 'EmptyDir' }],
  empty(jwks) ? [] : [{ name: 'keys', storageType: 'Secret', secrets: [{ secretRef: 'jwks', path: 'jwks.json' }] }])

var gatewayMounts = concat([{ volumeName: 'data', mountPath: '/data' }], empty(jwks) ? [] : [{ volumeName: 'keys', mountPath: '/keys' }])

resource gateway 'Microsoft.App/containerApps@2025-01-01' = {
  name: 'gateway'
  location: location
  identity: appIdentity
  properties: {
    environmentId: env.id
    configuration: {
      registries: registries
      secrets: gatewaySecrets
      ingress: {
        external: gatewayPublic
        targetPort: 8080
        transport: 'http'
        allowInsecure: !gatewayPublic
        additionalPortMappings: [
          { external: false, targetPort: 8081 } // admin API: internal only, used by the dashboard
        ]
      }
    }
    template: {
      containers: [
        {
          name: 'gateway'
          image: '${imagePrefix}/mcpgw-gateway:${imageTag}'
          resources: { cpu: json('0.5'), memory: '1Gi' }
          env: concat([
            { name: 'GATEWAY_ISSUER', value: issuer }
            { name: 'GATEWAY_AUDIENCE', value: audience }
            { name: 'GATEWAY_ADMIN_HOST', value: '0.0.0.0' }
            { name: 'GATEWAY_AUDIT_FILE', value: '/data/audit.jsonl' }
            { name: 'GATEWAY_AUDIT_HEAD_FILE', value: '/data/audit.head' }
            { name: 'GATEWAY_PINS_FILE', value: '/data/pins.json' }
            { name: 'GATEWAY_AUDIT_HMAC_KEY', secretRef: 'audit-hmac-key' }
            { name: 'GATEWAY_ADMIN_TOKEN', secretRef: 'admin-token' }
            { name: 'FETCH_URL', value: 'http://fetch/mcp' }
            { name: 'FILESYSTEM_URL', value: 'http://filesystem/mcp' }
            { name: 'GITHUB_URL', value: 'http://github/mcp' }
          ], authEnv, redisEnv)
          volumeMounts: gatewayMounts
          probes: [
            {
              type: 'Readiness'
              httpGet: { path: '/healthz', port: 8080 }
              periodSeconds: 10
            }
          ]
        }
      ]
      volumes: gatewayVolumes
      scale: { minReplicas: 0, maxReplicas: gatewayMaxReplicas, cooldownPeriod: cooldownSeconds }
    }
  }
  dependsOn: [acrPull, vaultRead, vaultSecrets, servers]
}

var dashboardExternal = dashboardPublic || !empty(dashboardAllowedCidr)
var demoGatewayUrl = gatewayPublic ? 'https://${gateway.properties.configuration.ingress.fqdn}/mcp' : 'http://gateway/mcp'

resource dashboard 'Microsoft.App/containerApps@2025-01-01' = {
  name: 'dashboard'
  location: location
  identity: appIdentity
  properties: {
    environmentId: env.id
    configuration: {
      registries: registries
      secrets: concat([appSecret('admin-token', adminToken, useKeyVault, vaultUri, identityId)],
        hasDemo ? [appSecret('demo-agent-token', demoAgentToken, useKeyVault, vaultUri, identityId)] : [])
      ingress: {
        external: dashboardExternal
        targetPort: 8090
        transport: 'http'
        ipSecurityRestrictions: dashboardPublic || empty(dashboardAllowedCidr) ? [] : [
          { name: 'allowed', action: 'Allow', ipAddressRange: dashboardAllowedCidr }
        ]
      }
    }
    template: {
      containers: [
        {
          name: 'dashboard'
          image: '${imagePrefix}/mcpgw-dashboard:${imageTag}'
          resources: { cpu: json('0.25'), memory: '0.5Gi' }
          env: concat([
            { name: 'GATEWAY_ADMIN_URL', value: 'http://gateway:8081/admin' }
            { name: 'GATEWAY_ADMIN_TOKEN', secretRef: 'admin-token' }
            { name: 'DASHBOARD_PUBLIC', value: dashboardPublic ? '1' : '0' }
            { name: 'REPO_URL', value: repoUrl }
            { name: 'DEMO_GATEWAY_URL', value: demoGatewayUrl }
            { name: 'DEMO_DIRECT_SERVERS', value: 'fetch=http://fetch/mcp,filesystem=http://filesystem/mcp,github=http://github/mcp' }
          ], hasDemo ? [{ name: 'DEMO_AGENT_TOKEN', secretRef: 'demo-agent-token' }] : [])
        }
      ]
      scale: { minReplicas: 0, maxReplicas: 1, cooldownPeriod: cooldownSeconds }
    }
  }
  dependsOn: [acrPull, vaultRead, vaultSecrets]
}

// ------------------------------------------------------------------------------------------------ cost guard

resource budget 'Microsoft.Consumption/budgets@2023-11-01' = if (!empty(budgetEmail)) {
  name: '${name}-budget'
  properties: {
    category: 'Cost'
    amount: monthlyBudget
    timeGrain: 'Monthly'
    timePeriod: { startDate: budgetStartDate }
    notifications: {
      at50: { enabled: true, operator: 'GreaterThanOrEqualTo', threshold: 50, contactEmails: [budgetEmail] }
      at80: { enabled: true, operator: 'GreaterThanOrEqualTo', threshold: 80, contactEmails: [budgetEmail] }
      at100: { enabled: true, operator: 'GreaterThanOrEqualTo', threshold: 100, contactEmails: [budgetEmail] }
    }
  }
}

output registryLoginServer string = useAcr ? registry!.properties.loginServer : imageRegistry
output gatewayUrl string = gatewayPublic ? 'https://${gateway.properties.configuration.ingress.fqdn}/mcp' : '(internal only)'
output dashboardUrl string = dashboardExternal ? 'https://${dashboard.properties.configuration.ingress.fqdn}' : '(internal only)'
