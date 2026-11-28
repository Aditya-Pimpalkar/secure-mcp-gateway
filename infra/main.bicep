// Secure MCP Gateway on Azure Container Apps (FR-15, DD-15).
//
// - MCP servers use internal ingress only: reachable inside the Container Apps environment, not from the internet,
//   so agents can reach them only through the gateway.
// - The gateway is the only public endpoint. Its admin API is an internal-only additional port.
// - The dashboard has internal ingress by default; set dashboardAllowedCidr to expose it to one address range.
// - Secrets live in Key Vault and are read through a user-assigned managed identity.
// - The audit log and description pins live on an Azure Files share.
// - Everything scales to zero; a budget alert guards cost. Redis is optional (needed for more than one replica).
//
// Images are built and pushed to the registry by scripts/deploy-azure.sh or the deploy workflow.

targetScope = 'resourceGroup'

@description('Short name used as a prefix for resources (lowercase letters and digits).')
@minLength(3)
@maxLength(12)
param name string = 'mcpgw'

param location string = resourceGroup().location

@description('Image tag to deploy (images must already be in the registry).')
param imageTag string = 'latest'

@description('OAuth 2.1 issuer of agent tokens, for example https://login.microsoftonline.com/<tenant>/v2.0')
param issuer string

@description('Expected audience (aud claim) of agent tokens.')
param audience string

@description('JWKS URL of the issuer, for example https://login.microsoftonline.com/<tenant>/discovery/v2.0/keys')
param jwksUrl string

@secure()
@description('HMAC key for audit argument hashes (64 hex chars). Stored in Key Vault.')
param auditHmacKey string

@secure()
@description('Admin API token shared by the gateway and the dashboard. Stored in Key Vault.')
param adminToken string

@description('Run Azure Cache for Redis so several gateway replicas share sessions and taint. Adds cost.')
param enableRedis bool = false

@description('CIDR allowed to reach the dashboard from the internet. Empty keeps the dashboard internal-only.')
param dashboardAllowedCidr string = ''

@description('Monthly budget in the subscription currency; an email alert fires at 80% and 100%.')
param monthlyBudget int = 50

@description('Email address for budget alerts. Empty skips the budget.')
param budgetEmail string = ''

@description('Budget start date (first day of a month, yyyy-MM-01). Must not be in the past at first deployment.')
param budgetStartDate string = '${utcNow('yyyy-MM')}-01'

var suffix = uniqueString(resourceGroup().id, name)
var gatewayMaxReplicas = enableRedis ? 3 : 1

// ------------------------------------------------------------------------------------------------ shared

resource logs 'Microsoft.OperationalInsights/workspaces@2023-09-01' = {
  name: '${name}-logs-${suffix}'
  location: location
  properties: {
    sku: { name: 'PerGB2018' }
    retentionInDays: 30
  }
}

resource identity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: '${name}-id-${suffix}'
  location: location
}

resource registry 'Microsoft.ContainerRegistry/registries@2023-07-01' = {
  name: '${name}acr${suffix}'
  location: location
  sku: { name: 'Basic' }
  properties: { adminUserEnabled: false }
}

var acrPullRole = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '7f951dda-4ed3-4680-a7ca-43fe172d538d')
resource acrPull 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: registry
  name: guid(registry.id, identity.id, acrPullRole)
  properties: {
    roleDefinitionId: acrPullRole
    principalId: identity.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

resource vault 'Microsoft.KeyVault/vaults@2023-07-01' = {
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
resource vaultRead 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: vault
  name: guid(vault.id, identity.id, secretsUserRole)
  properties: {
    roleDefinitionId: secretsUserRole
    principalId: identity.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

resource hmacSecret 'Microsoft.KeyVault/vaults/secrets@2023-07-01' = {
  parent: vault
  name: 'audit-hmac-key'
  properties: { value: auditHmacKey }
}

resource adminSecret 'Microsoft.KeyVault/vaults/secrets@2023-07-01' = {
  parent: vault
  name: 'admin-token'
  properties: { value: adminToken }
}

resource storage 'Microsoft.Storage/storageAccounts@2023-05-01' = {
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

resource fileService 'Microsoft.Storage/storageAccounts/fileServices@2023-05-01' = {
  parent: storage
  name: 'default'
}

resource auditShare 'Microsoft.Storage/storageAccounts/fileServices/shares@2023-05-01' = {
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

resource redisSecret 'Microsoft.KeyVault/vaults/secrets@2023-07-01' = if (enableRedis) {
  parent: vault
  name: 'redis-url'
  properties: {
    value: enableRedis ? 'rediss://:${redis!.listKeys().primaryKey}@${redis!.properties.hostName}:6380' : ''
  }
}

// ------------------------------------------------------------------------------------------------ apps

resource env 'Microsoft.App/managedEnvironments@2024-03-01' = {
  name: '${name}-env-${suffix}'
  location: location
  properties: {
    appLogsConfiguration: {
      destination: 'log-analytics'
      logAnalyticsConfiguration: {
        customerId: logs.properties.customerId
        sharedKey: logs.listKeys().primarySharedKey
      }
    }
  }
}

resource envStorage 'Microsoft.App/managedEnvironments/storages@2024-03-01' = {
  parent: env
  name: 'gatewaydata'
  properties: {
    azureFile: {
      accountName: storage.name
      accountKey: storage.listKeys().keys[0].value
      shareName: auditShare.name
      accessMode: 'ReadWrite'
    }
  }
}

var registries = [
  {
    server: registry.properties.loginServer
    identity: identity.id
  }
]

var mcpServers = [
  { name: 'fetch', port: 9101 }
  { name: 'filesystem', port: 9102 }
  { name: 'github', port: 9103 }
]

resource servers 'Microsoft.App/containerApps@2024-03-01' = [for s in mcpServers: {
  name: s.name
  location: location
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: { '${identity.id}': {} }
  }
  properties: {
    environmentId: env.id
    configuration: {
      registries: registries
      ingress: {
        external: false // reachable only inside the environment, i.e. through the gateway
        targetPort: s.port
        transport: 'http'
      }
    }
    template: {
      containers: [
        {
          name: s.name
          image: '${registry.properties.loginServer}/mcpgw-servers:${imageTag}'
          args: [s.name, '--host', '0.0.0.0', '--port', string(s.port)]
          resources: { cpu: json('0.25'), memory: '0.5Gi' }
        }
      ]
      scale: { minReplicas: 0, maxReplicas: 1 }
    }
  }
  dependsOn: [acrPull]
}]

var redisEnv = enableRedis ? [
  { name: 'GATEWAY_TAINT_STORE', value: 'redis' }
  { name: 'REDIS_URL', secretRef: 'redis-url' }
] : [
  { name: 'GATEWAY_TAINT_STORE', value: 'memory' }
]

var redisSecretRef = enableRedis ? [
  { name: 'redis-url', keyVaultUrl: '${vault.properties.vaultUri}secrets/redis-url', identity: identity.id }
] : []

resource gateway 'Microsoft.App/containerApps@2024-03-01' = {
  name: 'gateway'
  location: location
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: { '${identity.id}': {} }
  }
  properties: {
    environmentId: env.id
    configuration: {
      registries: registries
      secrets: concat([
        { name: 'audit-hmac-key', keyVaultUrl: '${vault.properties.vaultUri}secrets/audit-hmac-key', identity: identity.id }
        { name: 'admin-token', keyVaultUrl: '${vault.properties.vaultUri}secrets/admin-token', identity: identity.id }
      ], redisSecretRef)
      ingress: {
        external: true
        targetPort: 8080
        transport: 'http'
        allowInsecure: false
        additionalPortMappings: [
          { external: false, targetPort: 8081 } // admin API: internal only, used by the dashboard
        ]
      }
    }
    template: {
      containers: [
        {
          name: 'gateway'
          image: '${registry.properties.loginServer}/mcpgw-gateway:${imageTag}'
          resources: { cpu: json('0.5'), memory: '1Gi' }
          env: concat([
            { name: 'GATEWAY_ISSUER', value: issuer }
            { name: 'GATEWAY_AUDIENCE', value: audience }
            { name: 'GATEWAY_JWKS_URL', value: jwksUrl }
            { name: 'GATEWAY_ADMIN_HOST', value: '0.0.0.0' }
            { name: 'GATEWAY_AUDIT_FILE', value: '/data/audit.jsonl' }
            { name: 'GATEWAY_AUDIT_HEAD_FILE', value: '/data/audit.head' }
            { name: 'GATEWAY_PINS_FILE', value: '/data/pins.json' }
            { name: 'GATEWAY_AUDIT_HMAC_KEY', secretRef: 'audit-hmac-key' }
            { name: 'GATEWAY_ADMIN_TOKEN', secretRef: 'admin-token' }
            { name: 'FETCH_URL', value: 'http://fetch/mcp' }
            { name: 'FILESYSTEM_URL', value: 'http://filesystem/mcp' }
            { name: 'GITHUB_URL', value: 'http://github/mcp' }
          ], redisEnv)
          volumeMounts: [
            { volumeName: 'data', mountPath: '/data' }
          ]
          probes: [
            {
              type: 'Readiness'
              httpGet: { path: '/healthz', port: 8080 }
              periodSeconds: 10
            }
          ]
        }
      ]
      volumes: [
        { name: 'data', storageType: 'AzureFile', storageName: envStorage.name }
      ]
      scale: { minReplicas: 0, maxReplicas: gatewayMaxReplicas }
    }
  }
  dependsOn: [acrPull, vaultRead, hmacSecret, adminSecret, servers]
}

resource dashboard 'Microsoft.App/containerApps@2024-03-01' = {
  name: 'dashboard'
  location: location
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: { '${identity.id}': {} }
  }
  properties: {
    environmentId: env.id
    configuration: {
      registries: registries
      secrets: [
        { name: 'admin-token', keyVaultUrl: '${vault.properties.vaultUri}secrets/admin-token', identity: identity.id }
      ]
      ingress: {
        external: !empty(dashboardAllowedCidr)
        targetPort: 8090
        transport: 'http'
        ipSecurityRestrictions: empty(dashboardAllowedCidr) ? [] : [
          { name: 'allowed', action: 'Allow', ipAddressRange: dashboardAllowedCidr }
        ]
      }
    }
    template: {
      containers: [
        {
          name: 'dashboard'
          image: '${registry.properties.loginServer}/mcpgw-dashboard:${imageTag}'
          resources: { cpu: json('0.25'), memory: '0.5Gi' }
          env: [
            { name: 'GATEWAY_ADMIN_URL', value: 'http://gateway:8081/admin' }
            { name: 'GATEWAY_ADMIN_TOKEN', secretRef: 'admin-token' }
          ]
        }
      ]
      scale: { minReplicas: 0, maxReplicas: 1 }
    }
  }
  dependsOn: [acrPull, vaultRead, adminSecret]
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
      at80: {
        enabled: true
        operator: 'GreaterThanOrEqualTo'
        threshold: 80
        contactEmails: [budgetEmail]
      }
      at100: {
        enabled: true
        operator: 'GreaterThanOrEqualTo'
        threshold: 100
        contactEmails: [budgetEmail]
      }
    }
  }
}

output registryLoginServer string = registry.properties.loginServer
output gatewayUrl string = 'https://${gateway.properties.configuration.ingress.fqdn}/mcp'
output dashboardFqdn string = dashboard.properties.configuration.ingress.fqdn
