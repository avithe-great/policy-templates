# AWS conditional hardening SCPs

## Purpose

This document explains why the seven policies classified as conditional in
`aws/scp2` are valuable AWS Organizations hardening controls but are not safe
universal defaults.

A *conditional* policy can be broadly recommended when its documented technical
or business prerequisite is satisfied. It does not require workload behavioral
data in every case, but the customer must confirm compatibility, enable a setting,
or decide that the restricted capability is not required before attachment.

## Conditional qualification standard

A policy is classified as conditional when it:

1. Prevents a clear security or data-exposure risk.
2. Is portable and contains no fixed customer account IDs, role names, Regions,
   or resource identifiers.
3. Is safe only after a feature is enabled, workload compatibility is verified,
   or the customer confirms that a business capability is unnecessary.
4. Could block a legitimate workload or administrative workflow if deployed
   without that validation.
5. Can become broadly applicable after its explicit prerequisite is met.

## Summary

| Policy | Protection | Required decision or prerequisite |
| --- | --- | --- |
| `require-ec2-imdsv2.yaml` | Requires IMDSv2 for new instances and prevents downgrade | Verify that images, agents, containers, and applications no longer require IMDSv1 |
| `protect-ebs-encryption-default.yaml` | Prevents disabling EBS encryption by default | Enable the setting in every governed Region first |
| `prevent-public-ebs-snapshots.yaml` | Prevents public EBS snapshot exposure | Enable snapshot Block Public Access and confirm public snapshot publishing is unnecessary |
| `protect-ami-public-access.yaml` | Prevents disabling AMI Block Public Access | Enable the setting and confirm public AMI publishing is unnecessary |
| `protect-s3-public-access.yaml` | Preserves S3 public-access blocks and rejects public ACL grants | Confirm that public S3 access and ACL-based publishing are unnecessary |
| `prevent-public-secrets-resource-policies.yaml` | Requires automated public-policy validation for secrets | Ensure every deployment path supplies `BlockPublicPolicy` |
| `prevent-external-ram-sharing.yaml` | Prevents AWS RAM sharing outside the organization | Confirm that external resource sharing is not a business requirement |

## 1. Require IMDSv2 for EC2 instances

Policy: `aws/scp2/require-ec2-imdsv2.yaml`

The policy denies `ec2:RunInstances` unless the new instance requires IMDSv2. It
also denies `ec2:ModifyInstanceMetadataOptions` when a caller explicitly attempts
to make HTTP tokens optional, preventing an existing IMDSv2 configuration from
being downgraded to IMDSv1.

Security value:

- IMDSv2 uses session-oriented requests and helps reduce exposure to several
  server-side request forgery and open-proxy attack paths.
- The policy protects both future launches and later metadata-option changes.
- It uses AWS-defined EC2 condition keys without customer-specific values.

Why it is conditional:

- Legacy applications, agents, bootstrap scripts, and images can still make
  IMDSv1 requests and may fail when tokens become mandatory.
- Containerized workloads may require an appropriate metadata response hop limit;
  this policy does not prescribe one because the correct value is architecture
  dependent.
- Existing instances already configured for IMDSv1 are not remediated by the SCP.

Before deployment, monitor the `MetadataNoToken` CloudWatch metric, migrate all
remaining consumers, test launch templates and images, and then roll out through
a representative OU.

## 2. Protect EBS encryption by default

Policy: `aws/scp2/protect-ebs-encryption-default.yaml`

The policy denies `ec2:DisableEbsEncryptionByDefault`, preserving the regional
account setting once it has been enabled.

Security value:

- It prevents accidental or unauthorized weakening of the default encryption
  posture for newly created EBS volumes and snapshot copies.
- It has no customer-specific key or Region values.
- It does not prevent normal encrypted-volume operations.

Why it is conditional:

- The SCP does not enable EBS encryption by default; it only prevents disabling
  it. The setting must first be enabled in every governed Region.
- The customer must confirm the default KMS-key strategy and required permissions.
- It does not encrypt existing unencrypted volumes or snapshots.

## 3. Prevent public EBS snapshots

Policy: `aws/scp2/prevent-public-ebs-snapshots.yaml`

The policy prevents disabling the account's snapshot Block Public Access setting
and denies adding the public `all` group to an EBS snapshot's create-volume
permissions. Private sharing with selected accounts remains available.

Security value:

- It helps prevent accidental disclosure of data stored in EBS snapshots.
- It protects the central public-access setting as well as direct attempts to make
  a snapshot public.
- It does not prohibit ordinary backup, restore, or private sharing workflows.

Why it is conditional:

- Some software vendors and public-data publishers intentionally distribute
  snapshots publicly.
- Snapshot Block Public Access must be enabled in each governed Region before it
  can be preserved.
- Existing public snapshots are not automatically made private.

## 4. Protect AMI Block Public Access

Policy: `aws/scp2/protect-ami-public-access.yaml`

The policy denies `ec2:DisableImageBlockPublicAccess`, preserving the regional
AMI Block Public Access setting.

Security value:

- It reduces the risk of accidentally publishing machine images containing
  credentials, proprietary software, or sensitive configuration.
- It does not restrict normal private AMI creation or account-to-account sharing.
- It requires no approved-AMI list or customer identifiers.

Why it is conditional:

- Organizations that intentionally publish public AMIs need this capability.
- AMI Block Public Access must first be enabled in every governed Region.
- The policy does not remediate AMIs that are already public.

## 5. Protect S3 public-access controls

Policy: `aws/scp2/protect-s3-public-access.yaml`

The policy prevents deletion of account- and bucket-level S3 Block Public Access
configurations and denies common canned ACLs and explicit ACL grants to the
`AllUsers` or `AuthenticatedUsers` groups.

Security value:

- It protects against common paths that unintentionally expose buckets or objects.
- It preserves private and specifically scoped S3 access.
- It requires no customer-specific bucket names or principals.

Why it is conditional:

- Customers can legitimately use S3 for public assets or website hosting.
- The appropriate account- and bucket-level Block Public Access settings must be
  enabled before the SCP can preserve them.
- Existing public policies, ACLs, buckets, and objects are not remediated.
- The policy focuses on public-access-block deletion and ACL grants; it is not a
  complete data perimeter or substitute for reviewing bucket policies.

## 6. Validate Secrets Manager resource policies

Policy: `aws/scp2/prevent-public-secrets-resource-policies.yaml`

The policy denies `secretsmanager:PutResourcePolicy` unless the request enables
`BlockPublicPolicy`. That option invokes Secrets Manager validation to reject a
resource policy that grants overly broad access.

Security value:

- It makes AWS automated reasoning part of every governed resource-policy update.
- Appropriately scoped cross-account secret policies remain possible.
- It avoids fixed account or role allowlists.

Why it is conditional:

- Existing deployment tooling may omit the `BlockPublicPolicy` request parameter
  and will be denied even when its proposed policy is appropriately scoped.
- Pipelines, SDK calls, infrastructure-as-code providers, and manual procedures
  must be tested and updated before attachment.
- Existing secret resource policies are not retroactively validated or remediated.

## 7. Prevent external AWS RAM sharing

Policy: `aws/scp2/prevent-external-ram-sharing.yaml`

The policy requires new AWS Resource Access Manager shares to disallow external
principals and prevents an existing share from being updated to permit them.
Sharing with accounts and organizational units inside the organization remains
available.

Security value:

- It reduces unintended resource exposure beyond the organization boundary.
- It preserves normal organization-internal resource sharing.
- It requires no organization ID, account allowlist, or role exception.

Why it is conditional:

- External AWS RAM sharing can be a legitimate requirement for partners,
  customers, acquisitions, or multi-organization operating models.
- Existing external resource shares are not removed by the policy.
- The customer must inventory current and planned external shares before rollout.

## Deployment decision process

For each conditional policy:

1. Confirm the prerequisite or business decision documented above.
2. Inventory existing noncompliant resources and workflows.
3. Remediate existing state; these SCPs primarily prevent future changes.
4. Test automation, console operations, service integrations, and recovery paths
   in a representative non-production OU.
5. Review denied CloudTrail events before expanding attachment scope.
6. Record the approved scope and policy owner so that future business changes can
   be evaluated safely.

## Difference from strict opt-in

A conditional control can normally be deployed broadly once a clear prerequisite
is satisfied. A strict opt-in control imposes a stronger operating model or blocks
high-impact administrative and recovery actions, so it additionally requires
explicit customer acceptance, centralized administration, and documented
break-glass procedures.

## References

- [AWS Organizations SCP documentation](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_scps.html)
- [Amazon EC2 transition to IMDSv2](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instance-metadata-transition-to-version-2.html)
- [Amazon EBS encryption by default](https://docs.aws.amazon.com/ebs/latest/userguide/encryption-by-default.html)
- [Amazon EC2 Block Public Access for AMIs](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/block-public-access-to-amis.html)
- [Amazon S3 Block Public Access](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html)
- [AWS Secrets Manager security best practices](https://docs.aws.amazon.com/secretsmanager/latest/userguide/best-practices.html)
- [AWS RAM service authorization reference](https://docs.aws.amazon.com/service-authorization/latest/reference/list_ram.html)
