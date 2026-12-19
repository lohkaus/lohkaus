@{
    RootModule           = 'NetflowViz.psm1'
    ModuleVersion        = '0.1.0'
    GUID                 = '3cc82bd7-93eb-4536-b8e6-72b8189f1acf'
    Author               = 'Netflow Visualizer contributors'
    Description          = 'Import and export data (flows, server inventory, firewall rulesets, firewall rules, migration plans, rule analysis findings) through the Netflow Visualizer REST API.'
    PowerShellVersion    = '5.1'
    CompatiblePSEditions = @('Desktop', 'Core')
    FunctionsToExport    = @(
        'Connect-NetflowViz'
        'Disconnect-NetflowViz'
        'Get-NfvConnection'
        'Invoke-NfvApi'
        'Import-NfvFlow'
        'Export-NfvFlow'
        'Get-NfvImport'
        'Import-NfvServer'
        'Export-NfvServer'
        'Import-NfvRuleset'
        'Export-NfvFirewallRule'
        'Export-NfvMigrationPlan'
        'Export-NfvRuleAnalysis'
    )
    CmdletsToExport      = @()
    VariablesToExport    = @()
    AliasesToExport      = @()
    PrivateData          = @{
        PSData = @{
            Tags       = @('netflow', 'firewall', 'network', 'segmentation', 'PSEdition_Desktop', 'PSEdition_Core')
            LicenseUri = 'https://github.com/olljanat-ai/netflow-visualizer/blob/main/LICENSE'
            ProjectUri = 'https://github.com/olljanat-ai/netflow-visualizer'
        }
    }
}
