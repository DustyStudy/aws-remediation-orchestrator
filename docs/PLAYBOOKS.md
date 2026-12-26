# Playbooks

Each is an SSM Automation document this repo owns. Point a policy item's
`action_document` at the name from the `playbook_document_names` output.
The suggested mode is what `terraform.tfvars.example` seeds.

| Playbook | What it does | Suggested mode |
|---|---|---|
| `S3PublicAccessRemediation` | Re-applies S3 Block Public Access on the bucket. | `auto` |
| `RevokeOpenSshRdpIngress` | Revokes security group rules that open SSH, RDP, a database port or a self-hosted AI server port (`open_ingress_revoke_ports`: 22, 3389, 1433, 1521, 3306, 4000, 5432, 6379, 9200, 11434, 27017) to `0.0.0.0/0` or `::/0`. Narrower rules stay. Port 3000 (Flowise, also Grafana) is left out of the default; add it where you run Flowise. | `auto` |
| `DisableCompromisedCredentials` | Deactivates every active access key and service-specific credential (Bedrock API keys, CodeCommit and Keyspaces passwords) of the IAM user in a GuardDuty finding. | `approval_required` |
| `DeactivateStaleAccessKeys` | Deactivates only the user's keys older than 90 days or unused for 45 (Security Hub IAM.3 / IAM.22). | `approval_required` |
| `RevokeRoleSessions` | Adds the `AWSRevokeOlderSessions` deny (same as the console's "Revoke active sessions") to the role in a GuardDuty credential finding, so stolen role credentials stop working. New sessions still work. | `approval_required` |
| `IsolateCompromisedInstance` | Snapshots the instance's volumes, then moves every network interface to a per-VPC isolation security group with no inbound or outbound rules. Can also stop it. Runs on GuardDuty instance findings and on Amazon Inspector findings for chosen CVEs, such as php2shell, on an instance that can't be patched yet. | `approval_required` |
| `PatchWindowsInstance` | Checks the node is SSM-managed, online and Windows, then installs the given KBs (`AWS-InstallWindowsUpdates`) or, with none given, runs the patch baseline (`AWS-RunPatchBaseline`). Reboots if needed unless `RebootOption=NoReboot`. Runs on Amazon Inspector findings for a chosen CVE, and org-wide from the [Patch now](OPERATIONS.md#patch-now) workflow. | `auto` (rate-limited) |

To send a finding to a playbook another deployment owns, see
[POLICY_REGISTRY.md](POLICY_REGISTRY.md#pointing-a-policy-at-a-playbook-this-repo-doesnt-own).
