@{
    RootModule           = 'NetflowViz.psm1'
    ModuleVersion        = '0.4.0'
    GUID                 = '3cc82bd7-93eb-4536-b8e6-72b8189f1acf'
    Author               = 'Netflow Visualizer contributors'
    Description          = 'Import and export data (flows, server inventory, firewall rulesets, load balancer configs, internet exposure data, firewall rules, migration plans, rule analysis findings) and manage the internet egress allowlist (ranges, FQDN rules, categories) through the Netflow Visualizer REST API.'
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
        'Import-NfvLoadBalancer'
        'Export-NfvLoadBalancer'
        'Import-NfvExposure'
        'Export-NfvExposure'
        'Add-NfvExposureNat'
        'Export-NfvFirewallRule'
        'Export-NfvMigrationPlan'
        'Export-NfvRuleAnalysis'
        'Get-NfvEgressDestination'
        'Get-NfvEgressRange'
        'Add-NfvEgressRange'
        'Remove-NfvEgressRange'
        'Get-NfvEgressRule'
        'Add-NfvEgressRule'
        'Remove-NfvEgressRule'
        'Get-NfvEgressCategory'
        'Add-NfvEgressCategory'
        'Remove-NfvEgressCategory'
        'Import-NfvDnsLog'
        'Export-NfvEgressRule'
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
