# torblock AWS Documentation

## Planned Support

**torblock** will support the use of AWS services. It will generate CloudFormation, Terraform, and OpenTofu for AWS service configuration.

> [!Note]
> The Tor network currently has between 1,200 and 1,300 exit nodes. This list exceeds the design of some Amazon services.

### AWS Firewall

Currently under development.

The AWS Firewall offering is the best fit for Tor exit node blocking on all protocols. It is capable of handling up to 30,000 stateless rules per firewall policy. Blocking Tor exit IPs would consume one rule per IP. AWS Firewall also supports IP set references (dynamic, referencing prefix lists or resource groups). Twenty stateful and twenty stateless rule groups are allowed per firewall policy. Five IP set references are allowed per rule group, with each referenced prefix list containing up to 1,000 CIDR subnets by default. There is a hard capacity limit of one million total CIDRs across all IP set references per firewall instance.

### AWS Web Application Firewall (WAF)

Currently researching future support.

The AWS WAF offering is the most scalable option for large IP block lists when limited to web traffic. It supports 10,000 IP addresses per IP set and 100 IP sets per account region by default. This gives AWS WAF a default limit of 1,000,000 IP addresses per region.

Amazon currently provides the [Anonymous IP List](https://aws.amazon.com/about-aws/whats-new/2020/03/aws-waf-adds-anonymous-ip-list-for-aws-managed-rules/) (AWSManagedRulesAnonymousIpList) managed rule group for use with AWS WAF. It attempts to detect and block anonymization sources like Tor nodes, VPNs, proxies, and certain hosting providers. If you are able to block such systems beyond just Tor nodes, it is a viable alternative for you until *torblock* supports an AWS solution.

### AWS Security Groups

Security Groups will not be supported.

AWS Security Groups do not allow explicit deny of IP addresses. They are also limited to 60 inbound and 60 outbound rules per SG by default with a hard limit of 250 rules per security group. There is also a hard limit of 1,000 rules per AWS Elastic Network Interface (ENI).

### AWS Network Access Control Lists (NACLs)

NACLs will not be supported.

NACLs support explicit deny rules. They are limited to 20 inbound rules and 20 outbound rules per NACL by default with a maximum of 40 inbound rules and 40 outbound rules with a quota increase. That level is insufficient to block the existing number of Tor exit nodes. Amazon warns of potential performance impacts even at the level of 40 inbound and/or 40 outbound filtering rules.
