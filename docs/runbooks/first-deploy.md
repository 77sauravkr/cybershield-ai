# First deployment on AWS

Do staging completely, then production, each in its own AWS account. **This creates paid resources.** The Terraform code is checked with mock tests only; it has not yet run against AWS, so expect to fix small things on staging. Plan half a day.

## Before you start

- Two AWS accounts, and an admin login for each. Region: ap-south-1.
- A domain with a public Route 53 hosted zone in the account.
- Amazon SES: verify the sending domain and ask to leave the sandbox (AWS takes about a day).
- The code in a GitHub repository.
- Written approval from legal counsel before any real customer data ([checklist](../security-and-compliance.md)).
- Decide `evidence_lock_days` now. In production the lock cannot be shortened later, by anyone.

## 1. State bucket (once per account)

```bash
aws s3api create-bucket --bucket NAME --region ap-south-1 --create-bucket-configuration LocationConstraint=ap-south-1
aws s3api put-bucket-versioning --bucket NAME --versioning-configuration Status=Enabled
aws s3api put-public-access-block --bucket NAME --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
```

## 2. Create the resources

```bash
cd infra/terraform/environments/staging
cp backend.hcl.example backend.hcl && cp terraform.tfvars.example terraform.tfvars   # fill both in
terraform init -backend-config=backend.hcl
terraform plan -out plan && terraform apply plan
```

Commit the `.terraform.lock.hcl` it makes. For the pager, pass `TF_VAR_pager_url` in the shell, not in a file. The services have no image yet and stay unhealthy until step 5.

## 3. Outside accounts

In Secrets Manager open `<name>/integrations` and fill in `SMTP_USERNAME` and `SMTP_PASSWORD` (from SES). The other keys are optional.
Confirm the alarm email that SNS sends you.

## 4. Connect GitHub

Settings, Environments: make `staging` and `production`. Add required reviewers to `production`. Set in each:

| Kind | Name | Value |
|---|---|---|
| Variable | `DEPLOY_ROLE_ARN` | Terraform output `deploy_role_arn` |
| Variable | `ECR_REGISTRY` | The part of any address in the output `repositories` before the image name |
| Variable | `APP_URL` | `https://<domain>` |
| Variable, production | `STAGING_ECR_REGISTRY` | Staging's `ECR_REGISTRY` |
| Secret, staging | `STAGING_DEMO_JSON`, `STAGING_LOAD_API_KEY` | See step 6 |

Protect `main`: require the backend and frontend checks. Then add the repository variable `DEPLOY_ENABLED` = `true`.

## 5. First images and database

Run the "Build and deploy" workflow. The build job pushes the images; the staging job then stops, because the database is still empty. Prepare it once, with that commit id as the tag:

```bash
docker buildx imagetools create -t $ECR_REGISTRY/backend:bootstrap $ECR_REGISTRY/backend:COMMIT
aws ecs run-task --cluster cybershield-staging --task-definition cybershield-staging-db-setup --launch-type FARGATE \
  --network-configuration "awsvpcConfiguration={subnets=[...],securityGroups=[...]}"      # values: output job_network
```

`db-setup` makes the database and its two logins, and must end with exit code 0. Then run the workflow again: it migrates, deploys, and tests.

## 6. Check

- `scripts/smoke.sh https://<domain>` passes.
- Make yourself platform admin: run the `migrate` task the same way, with `--overrides '{"containerOverrides":[{"name":"app","command":["python","-m","app.cli","make-admin","you@example.com"]}]}'`.
- Create a demo workspace, one person per role, and an ingestion key; store them as the two staging secrets.
- Trigger one alarm on purpose (stop the `beat` service for ten minutes) and see that the page arrives. Start it again.
- Run `python scripts/rds_pitr_drill.py cybershield-staging`.
- Try a rollback: [rollback.md](rollback.md).

## 7. Production

Repeat with the production account. Then watch for 48 hours with no P0 or P1 alarm before the first customer. Write the date and the result here.
