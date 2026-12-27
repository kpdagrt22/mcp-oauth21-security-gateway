# Gateway Deployment (Terraform)

This stack deploys the distroless, non-root MCP OAuth 2.1 Security Gateway into the Project 1 zero-trust landing zone (`aws-zero-trust-landing-zone-tf`):

- ECS Fargate service in Project 1 **private subnets** (`assign_public_ip = false`)
- Public **ALB** in Project 1 **public subnets**, HTTPS-only on 443 with TLS 1.2+ policy, associated AWS WAFv2 Web ACL, and KMS-encrypted access logs
- Dedicated **internal metrics** port `9090` in the task security group; never attached to the ALB
- **RDS PostgreSQL 16** in private subnets, KMS-encrypted, private-only, TLS forced by parameter group
- **AWS Secrets Manager** secrets for the Ed25519 signing seed, trace envelope KEK, and PostgreSQL URL, all encrypted with Project 1's KMS key
- **Least-privilege IAM execution role** and a **zero-permission task role**
- Read-only root filesystem, non-root user `65532:65532`, KMS-encrypted CloudWatch Logs, ECR image scanning/immutable tags

No `terraform apply` runs in CI. CI performs static validation only (`fmt`, `init -backend=false`, `validate`, TFLint, Checkov).

## Project 1 Output Wiring

Copy values from `terraform -chdir=../aws-zero-trust-landing-zone-tf/live/dev output -json` (or your environment-specific Project 1 stack):

| Deploy variable | Type | Project 1 output | Notes |
| --- | --- | --- | --- |
| `vpc_id` | `string` | `vpc_id` | VPC where the gateway/RDS/endpoints live |
| `vpc_cidr_block` | `string` | `vpc_cidr_block` | Used for endpoint/DNS egress rules and docs |
| `public_subnet_ids` | `list(string)` | `public_subnet_ids` | Public ALB subnets (two AZs) |
| `private_subnet_ids` | `list(string)` | `private_subnet_ids` | Fargate tasks, RDS subnet group, new interface endpoints |
| `kms_key_arn` | `string` | `kms_key_arn` | Encrypts RDS, Secrets Manager secrets, gateway CloudWatch logs |
| `interface_endpoint_ids` | `map(string)` | `interface_endpoint_ids` | Must contain `ecr.api`, `ecr.dkr`, and `sts` (Project 1 default) |

### Project 1 networking gap handled by this stack

Project 1's private subnets intentionally have **no NAT Gateway** and only create S3 Gateway plus STS/ECR API/ECR Docker Interface endpoints. Fargate tasks also need CloudWatch Logs, Secrets Manager, and KMS to inject secrets and ship logs. This stack therefore creates any missing interface endpoints from `var.additional_interface_endpoints` (default `logs`, `secretsmanager`, `kms`) in the private subnets, deduplicated against `interface_endpoint_ids`. Set `create_missing_interface_endpoints = false` only if you provide equivalent egress yourself.

### KMS key policy note

Project 1's platform CMK policy allows account-root KMS administration plus CloudWatch Logs/CloudTrail/Config service use. This stack reuses `kms_key_arn` for CloudWatch Logs, RDS, Secrets Manager, and ECR; the applying principal needs `kms:CreateGrant`, `kms:Decrypt`, `kms:GenerateDataKey`, and related permissions through the existing account-root delegation. This stack does **not** mutate the Project 1-owned key policy. The ALB access-log bucket uses a deployment-owned KMS key so ELB log delivery permissions do not broaden Project 1's key.

Project 1's foundation `permissions_boundary_arn` is intentionally not attached to these roles: its allowlist is scoped to landing-zone services and would block ECS/RDS/Secrets/Logs operations.

## Prerequisites

- Terraform `1.17.3` (constraint `>= 1.10.0`), AWS provider `6.75.x`, random provider `3.9.x`
- Project 1 `live/dev` applied and outputs available
- ACM certificate ARN for the hostname that resolves to the gateway ALB
- An operator principal allowed to manage ECS, RDS, ELBv2, WAFv2, ECR, IAM roles, Secrets Manager, CloudWatch Logs, KMS grants, EC2 endpoints/security groups
- Remote state backend configuration, e.g. reuse Project 1 `bootstrap.backend.hcl` path (the state key here is `state/deploy/terraform.tfstate`)

## Usage

```bash
cp terraform.tfvars.example terraform.tfvars
# Fill in Project 1 outputs, ACM ARN, hostname URLs, and ingress/metrics CIDRs.

terraform init -backend-config="../../aws-zero-trust-landing-zone-tf/bootstrap.backend.hcl"
terraform plan -out=deploy.tfplan
terraform apply deploy.tfplan
```

### First-time image push

The stack creates an immutable-tag, scan-on-push ECR repository and references `<repository_url>:<image_tag>`. Because the gateway image must exist before tasks can start, push it once the ECR repo exists:

```bash
terraform apply -target=aws_ecr_repository.gateway deploy.tfplan
docker build -t "$(terraform output -raw ecr_repository_url):v1" .
aws ecr get-login-password --region ap-south-1 | \
  docker login --username AWS --password-stdin "$(terraform output -raw ecr_repository_url | cut -d/ -f1)"
docker push "$(terraform output -raw ecr_repository_url):v1"
terraform apply deploy.tfplan
```

(Or build/push with your existing CI pipeline using short-lived AWS credentials and OIDC.)

Seed/rotate `oauth_clients` rows in the RDS database through your normal migration/administration path. [`GATEWAY_CLIENTS`](../../docs/reference.md#clients) does not work here, because the tasks have no way to the internet; the example policy agent is `support-triage` (`agent:support-triage`).

## Configuration Reference

Key variables (see `variables.tf` for the complete validated set):

- `acm_certificate_arn`: required for ALB HTTPS 443 listener (`ELBSecurityPolicy-TLS13-1-2-2021-06`).
- `allowed_ingress_cidrs`: ALB HTTPS ingress CIDRs (default `["0.0.0.0/0"]`; restrict to known networks where possible).
- `metrics_allowed_cidrs`: CIDRs allowed to reach port `9090` directly inside the VPC. Default empty; set to the monitoring/VPC CIDR (example uses Project 1 `10.20.0.0/16`). The ALB only forwards to port `8080`.
- `upstream_mcp_url`, `oauth_issuer`, `audience`: gateway runtime endpoints/audience (`https://` required).
- `otel_exporter_otlp_endpoint`: optional `http(s)://` OTLP/HTTP collector base URL; empty keeps local no-export tracing.
- `image_tag`: non-`latest` immutable tag (default `v1`).
- `task_cpu` / `task_memory` / `desired_count`: Fargate sizing (defaults `512` / `1024` / `1`).
- `db_instance_class` / `db_engine_version`: defaults `db.t4g.micro` / PostgreSQL `16`.
- `otel_service_name`: resource `service.name` (default `mcp-oauth21-security-gateway`).

### Lab teardown flags

The `terraform.tfvars.example` starts from secure defaults for Multi-AZ/deletion protection and provides explicit lab overrides for disposable environments:

| Variable | Secure default | Lab example | Purpose |
| --- | --- | --- | --- |
| `db_multi_az` | `true` | `false` | Lower lab RDS cost |
| `db_deletion_protection` | `true` | `false` | Allow `terraform destroy` |
| `db_skip_final_snapshot` | `true` | `true` | Avoid leftover final snapshot in lab; set `false` for production |
| `secret_recovery_window_in_days` | `0` | `0` | Immediate secret deletion for lab; set `7`-`30` for production |
| `force_destroy_alb_log_bucket` | `true` | `true` | Delete non-empty log bucket on destroy; set `false` for production |
| `alb_deletion_protection` | `true` | `false` | Allow ALB deletion in lab |
| `ecr_force_delete` | `true` | `true` | Delete repository with images in lab |
| `log_retention_days` | `365` | `365` | KMS-encrypted CloudWatch retention |

Tear down with `terraform destroy` (after setting lab flags), or destroy Project 1 `live/dev` after this stack.

## Static Validation (Local and CI)

```bash
terraform fmt -check -recursive deploy/terraform
terraform -chdir=deploy/terraform init -backend=false -input=false
terraform -chdir=deploy/terraform validate
(cd deploy/terraform && tflint --init && tflint --recursive --format compact)
checkov -d deploy/terraform --framework terraform --compact --quiet
```

Checkov skips are inline, narrow, and explained:

- `CKV2_AWS_57` (Secrets Manager automatic rotation): lab secrets are generated per stack and injected at task launch; [replacing them](../../docs/reference.md#replace-the-keys) takes three deployments, not an ad-hoc Lambda.
- `CKV_AWS_18`, `CKV2_AWS_62`, `CKV_AWS_144` (ALB access-log S3 bucket access logging, event notifications, cross-region replication): this is a single-region write-only log sink; ALB access logging itself is enabled and KMS-encrypted.

## Security Notes

- Tasks run as `65532:65532` with `readonlyRootFilesystem = true`, no privileged mode, no ECS Exec, and no public IP.
- The execution role can only pull the gateway ECR repo, write the gateway log stream, read the three gateway secrets, and decrypt via KMS through Secrets Manager. The task role has zero AWS permissions.
- RDS is private, encrypted with the Project 1 CMK, has automated backups (7 days), Performance Insights, forced TLS (`rds.force_ssl=1`), enhanced monitoring, and CloudWatch Postgres log exports.
- The gateway container only receives the three secret values as environment variables from ECS task secrets; no secret values are stored in Terraform outputs or user data.
