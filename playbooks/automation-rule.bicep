targetScope = 'resourceGroup'

param workspaceName string = 'law-detection-lab'
param playbookName string = 'pb-enrich-incident'

resource workspace 'Microsoft.OperationalInsights/workspaces@2023-09-01' existing = {
  name: workspaceName
}

resource playbook 'Microsoft.Logic/workflows@2017-07-01' existing = {
  name: playbookName
}

resource runPlaybook 'Microsoft.SecurityInsights/automationRules@2023-02-01' = {
  name: guid(workspace.id, playbookName, 'on-incident-created')
  scope: workspace
  properties: {
    displayName: 'Run ${playbookName} on new incidents'
    order: 1
    triggeringLogic: {
      isEnabled: true
      triggersOn: 'Incidents'
      triggersWhen: 'Created'
      conditions: []
    }
    actions: [
      {
        order: 1
        actionType: 'RunPlaybook'
        actionConfiguration: {
          logicAppResourceId: playbook.id
          tenantId: subscription().tenantId
        }
      }
    ]
  }
}
