# torblock Azure Documentation

## Planned Support

**torblock** will support the use of Azure services. It will generate Bicep, Terraform, and OpenTofu for configuration.

> [!Note]
> The Tor network currently has between 1,200 and 1,300 exit nodes.

## Azure Firewall

Currently under development.

Azure Firewall can support IP Groups of up to 5,000 IP addresses/ranges per group. The list of current Tor exit nodes will fit in a single group.

Azure Firewall incurs a cost of roughly $450USD/month per firewall instance plus data processing charges.

## Azure Web Application Firewall (WAF)

Currently under development.

Azure WAF has a limit of 600 IP addresses per rule and a maximum of 100 rules. It is capable of supporting a blocking configuration for all Tor exit nodes. However, in order to do this *torblock* will chunk the exit node list into multiple rules.

Azure WAF is included with Azure App Gateway/Front Door at no additional cost.
