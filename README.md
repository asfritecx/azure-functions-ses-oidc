# Azure Functions SES OIDC

A small .NET 10 isolated-worker Azure Functions example that sends a plain-text email using Amazon SES API v2. The function uses a managed identity to get a Microsoft Entra access token, exchanges it for short-lived AWS STS credentials and calls SES. No permanent AWS access keys or Entra client secrets are used for the outbound AWS flow.

**Status:** Low-volume reference implementation. [GitHub Actions builds the sample, runs the unit tests and reports dependency advisories](https://github.com/asfritecx/azure-functions-ses-oidc/actions/workflows/build.yml). End-to-end verification from the deployed Azure Function through AWS STS and SES is pending.

## Architecture

```mermaid
sequenceDiagram
    participant C as HTTP client
    participant F as Azure Function
    participant E as Entra ID
    participant S as AWS STS / IAM
    participant M as Amazon SES
    C->>F: POST /api/email (function key and optional Entra token)
    F->>E: Managed identity token for dedicated audience
    E-->>F: Signed access token (JWT)
    F->>S: AssumeRoleWithWebIdentity
    S-->>F: Temporary AWS session credentials
    F->>M: Signed SendEmail request
    M-->>F: MessageId
    F-->>C: 202 Accepted
```

AWS IAM trusts the tenant-specific Entra v2.0 issuer, managed identity client ID, resource application ID and subject. The STS request is authenticated by the Entra token; SES requests use temporary AWS credentials and AWS Signature Version 4. The caller's HTTP credentials are unrelated to the outbound federation token.

## Prerequisites

- .NET 10 SDK, Azure Functions Core Tools v4, Azure CLI, and AWS CLI. The policy generators also require Python 3.8 or later. A local run also needs the Azurite storage emulator.
- Azure Functions v4 on a hosting plan that supports .NET 10 isolated. For a new Linux consumption-based app, choose Flex Consumption. [Azure Functions runtime support](https://learn.microsoft.com/en-us/azure/azure-functions/supported-languages)
- Permissions to create Entra application registrations/service principals and configure IAM/SES. Use an administrative setup identity, not the runtime role.
- Amazon SES verified sender/domain in the selected region. In the sandbox, verify test recipients as well, or use the mailbox simulator if included in the allowlists. Request production access before real unverified-recipient traffic.

## 1. Azure identity and token audience

Create a new Function App and enable its system-assigned managed identity under Identity. Alternatively attach a user-assigned identity. You need the identity's principal (object) ID and its client ID. The portal's Identity page shows only the object ID for a system-assigned identity, so read both with the Azure CLI.

Run the following with Bash after `az login` and selecting the correct tenant/subscription. Keep the same shell open for the rest of this section.

```bash
read -rp 'Resource group: ' RESOURCE_GROUP
read -rp 'Function App name: ' FUNCTION_APP
TENANT_ID=$(az account show --query tenantId -o tsv)
MI_PRINCIPAL_ID=$(az functionapp identity show --resource-group "$RESOURCE_GROUP" \
  --name "$FUNCTION_APP" --query principalId -o tsv)
MI_CLIENT_ID=$(az ad sp show --id "$MI_PRINCIPAL_ID" --query appId -o tsv)
echo "Tenant: $TENANT_ID  Principal: $MI_PRINCIPAL_ID  Client: $MI_CLIENT_ID"
```

For a user-assigned identity, set both values from `az identity show --resource-group <group> --name <identity> --query "{principalId:principalId, clientId:clientId}"` instead.

In the Function App tenant, create a dedicated, single-tenant resource app registration:

```bash
APP_ID=$(az ad app create --display-name ses-aws-federation \
  --sign-in-audience AzureADMyOrg --query appId -o tsv)
az ad app update --id "$APP_ID" --identifier-uris "api://$APP_ID"
APP_OBJECT_ID=$(az ad app show --id "$APP_ID" --query id -o tsv)
az rest --method PATCH --url "https://graph.microsoft.com/v1.0/applications/$APP_OBJECT_ID" \
  --body '{"api":{"requestedAccessTokenVersion":2}}'
az ad sp create --id "$APP_ID"
az ad app show --id "$APP_ID" --query api.requestedAccessTokenVersion -o json
```

The last command should return `2`. Keep this resource app dedicated to AWS federation and separate from the Function's inbound HTTP authentication.

Next, add the app role, assign it to the managed identity and require assignment. Run this once, on the new resource app: `--app-roles` replaces the app's existing roles.

```bash
ROLE_ID=$(python3 -c 'import uuid; print(uuid.uuid4())')
az ad app update --id "$APP_ID" --app-roles "$(printf '[{"allowedMemberTypes":["Application"],"description":"Request tokens for AWS SES federation.","displayName":"AwsFederation.Access","id":"%s","isEnabled":true,"value":"AwsFederation.Access"}]' "$ROLE_ID")"
RESOURCE_SP_ID=$(az ad sp show --id "$APP_ID" --query id -o tsv)
az rest --method POST \
  --url "https://graph.microsoft.com/v1.0/servicePrincipals/$MI_PRINCIPAL_ID/appRoleAssignments" \
  --body "$(printf '{"principalId":"%s","resourceId":"%s","appRoleId":"%s"}' "$MI_PRINCIPAL_ID" "$RESOURCE_SP_ID" "$ROLE_ID")"
az ad sp update --id "$APP_ID" --set appRoleAssignmentRequired=true
```

1. The app role `AwsFederation.Access` allows only **Applications** as members and is assigned directly to the Function App's managed identity. [Microsoft's managed identity app role guide](https://learn.microsoft.com/en-us/entra/identity/managed-identities-azure-resources/assign-app-role-managed-identity-azure-cli)
2. `appRoleAssignmentRequired=true` is the **Assignment required?** setting on the resource app's **Enterprise applications** entry. It blocks unassigned applications from getting new app-only tokens for the resource. [Microsoft's app-only token guidance](https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-client-creds-grant-flow#controlling-tokens-without-the-roles-claim)
3. The token the Function receives should have `ver` `2.0`, `iss` matching the provider URL below, `aud` equal to the resource app's bare client ID (`$APP_ID`), `azp` equal to the managed identity's client ID (`$MI_CLIENT_ID`), and `roles` containing `AwsFederation.Access`. For a managed identity's app-only token, `sub` is normally the managed identity's principal (object) ID (`$MI_PRINCIPAL_ID`). Where your plan gives you a console on the workload, inspect a fresh token there without logging or sharing it, and record the exact `sub`. Flex Consumption has no persistent Kudu console: use the principal ID and let the first test send confirm it (see [Troubleshooting](#troubleshooting)). Azure caches managed identity tokens, so changes to assignments can take time to appear. [Microsoft's managed identity token caching guidance](https://learn.microsoft.com/en-us/entra/identity/managed-identities-azure-resources/managed-identities-faq#are-managed-identities-tokens-cached)

The Function requests `api://<application-id>/.default` using its managed identity. `/.default` targets the named resource and lets Entra resolve application permissions already granted for that resource. AWS STS independently checks the issuer, audience, client and subject in the trust policy. The AWS role's permissions policy controls what the resulting session can do in SES. [Microsoft's `/.default` guidance](https://learn.microsoft.com/en-us/entra/identity-platform/scopes-oidc#client-credentials-grant-flow-and-default)

For an existing v1 deployment, use a separate dedicated v2 resource app and test role to verify STS and an SES send before switching the Function settings. Keep the old configuration available for rollback.

## 2. AWS trust and permissions

Configure SES first: verify your sending domain, enable DKIM and configure SPF/custom MAIL FROM and DMARC as appropriate. Use the same region in the policy and application.

Create the OIDC provider for the tenant-specific v2.0 issuer. Set the provider audience to the managed identity's verified `azp`. The role's trust policy checks the following claims. [AWS claim mapping](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html)

| IAM trust condition suffix | Entra v2.0 token claim | Expected value |
|---|---|---|
| `:aud` | `azp` | Managed identity's client ID |
| `:oaud` | `aud` | Resource app's bare application (client) ID |
| `:sub` | `sub` | Exact subject from the token issued to the intended workload |

Run this in a shell with the AWS CLI configured for the target account. Enter the values recorded in section 1.

```bash
read -rp 'Entra tenant ID: ' TENANT_ID
read -rp 'Managed identity client ID (verified azp): ' MI_CLIENT_ID
aws iam create-open-id-connect-provider \
  --url "https://login.microsoftonline.com/$TENANT_ID/v2.0" \
  --client-id-list "$MI_CLIENT_ID"
```

If the issuer is already registered in the account, reuse it and add this audience with `aws iam add-client-id-to-open-id-connect-provider`. Use the provider ARN returned by AWS. Do not replace another application's provider or audience.

Generate both IAM policies from the repository root (Python 3.8+ required).

| Shell | Command |
|---|---|
| Bash | `bash infra/scripts/update-policies.sh` |
| Windows Command Prompt | `infra\scripts\update-policies.bat` |

Both scripts prompt for the AWS account, Entra tenant and application IDs, verified managed identity `azp` and `sub`, SES region, identity, sender, comma-separated recipient allowlist and, for sandbox accounts, the recipients' verified identities. The generator stops if the sender is not covered by the SES identity. Each run regenerates `infra/trust-policy.json` and `infra/ses-policy.json` from the tracked examples, replacing any manual edits to the generated files. Review both outputs before running the AWS commands below. Keep the sender and recipients aligned with the Function App settings.

The sample SES policy permits `ses:SendEmail` for the configured sending identity and limits the sender and recipients. [SES permissions](https://docs.aws.amazon.com/ses/latest/dg/control-user-access.html)

**SES sandbox:** choose a verified recipient or a mailbox simulator address and include it in both the Function and IAM allowlists. AWS warns that sandbox restrictions can prevent some IAM policies from working. In practice SES also authorizes `ses:SendEmail` against the identity that verified each recipient ([aws-sdk-js issue #3641](https://github.com/aws/aws-sdk-js/issues/3641)), so a policy scoped only to the sender's identity can return AccessDenied for a recipient verified separately, such as `you@gmail.com`. When the generator asks for sandbox recipient identities, enter each test recipient's verified email or domain identity; they are added to the policy's `Resource`. Once production access is granted, rerun the generator with that answer blank and update the role policy. [SES sandbox restrictions](https://docs.aws.amazon.com/ses/latest/dg/request-production-access.html)

From the repository root:

```bash
aws iam create-role --role-name azure-ses-sender \
  --assume-role-policy-document file://infra/trust-policy.json
aws iam put-role-policy --role-name azure-ses-sender \
  --policy-name ses-send-only --policy-document file://infra/ses-policy.json
aws iam get-role --role-name azure-ses-sender --query Role.Arn --output text
```

## 3. Configure and deploy

Add these application settings to the Function App (do not use an AWS access key):

| Setting | Value |
|---|---|
| `SES_ROLE_ARN` | IAM role ARN |
| `SES_AUDIENCE` | Resource app's Application ID URI, `api://<application-id>`. The Function appends `/.default` when requesting a token. |
| `SES_REGION` | Region code with the SES identity, e.g. `ap-southeast-1`. The Function refuses to start with a malformed code. |
| `SES_FROM_ADDRESS` | Fixed verified sender |
| `SES_ALLOWED_RECIPIENTS` | Comma-separated approved addresses |
| `SES_MANAGED_IDENTITY_CLIENT_ID` | Optional user-assigned identity client ID; omit for system-assigned |

Keep the Function App's normal host/storage settings; prefer identity-based host storage where supported and configured. Require HTTPS. The sample does not configure host storage, networking, rate limiting or authentication resources automatically.

From the repository root:

```bash
dotnet test tests/AzureFunctions.SesOidc.Tests/AzureFunctions.SesOidc.Tests.csproj -c Release
cd src/AzureFunctions.SesOidc
dotnet restore
dotnet build -c Release
dotnet list package --vulnerable --include-transitive
func azure functionapp publish <your-function-app-name>
```

Package versions are pinned example baselines, not asserted latest. Review and update them after dependency audit and a successful build. Managed identity acquisition is intended to run on the deployed Azure workload, not a developer workstation. `local.settings.example.json` is illustrative only; local Functions Core Tools can bypass HTTP key enforcement and the local host cannot normally acquire this managed identity. Never point unauthenticated local testing at a production mail sender.

To check request validation locally, copy `local.settings.example.json` to `local.settings.json` in `src/AzureFunctions.SesOidc`, start Azurite, then run `func start`. The endpoint is `http://localhost:7071/api/email`. The 415, 400, 413 and 403 rows of the [verification checklist](#verification-checklist) behave as listed. An allowlisted recipient returns 502 `Email service unavailable.` because no managed identity is available.

## 4. Secure the HTTP endpoint

The shipped trigger uses `AuthorizationLevel.Function`. The Azure Functions host requires a function or host key when deployed. Prefer a function-scoped key (not the host/master key), pass it in `x-functions-key`, protect it and rotate it. It is a shared secret, not identity-based authentication; the outbound AWS leg remains free of permanent AWS credentials.

**Production recommendation:** Enable App Service Authentication (Easy Auth) with Microsoft Entra ID, require authentication, return HTTP 401 for unauthenticated API requests, use a separate inbound app registration and restrict allowed audiences, tenant, client applications and caller identities. Keep the function key as a second layer if desired; otherwise change the trigger to Anonymous only after deploying and verifying mandatory platform authentication and authorization. The sample does not deploy Easy Auth and must not be exposed anonymously. A caller's bearer token is for the inbound API, not the AWS federation audience. For stronger protection add network restrictions and rate limits (e.g. API Management), avoid open internet exposure, and enforce application authorization. Restrict who can modify settings or deploy code.

## 5. Send a test email

Use the actual authorized sender and recipient configured in Azure and IAM. The request does not accept sender overrides, HTML, attachments or CC/BCC.

```bash
read -r -s -p 'Function key: ' FUNCTION_KEY; echo
curl --fail-with-body --request POST \
  'https://<your-function-app-name>.azurewebsites.net/api/email' \
  --header "x-functions-key: $FUNCTION_KEY" \
  --header 'Content-Type: application/json' \
  --data '{"to":"alerts@example.com","subject":"OIDC federation test","text":"Hello from Azure Functions!"}'
unset FUNCTION_KEY
```

If Easy Auth is enabled, also provide an authorized Entra bearer access token for the inbound API. Do not log or share keys/tokens; expanded command arguments can be visible to local processes, so use a trusted client or protected input on shared hosts.

Expected response (illustrative): HTTP 202 and `{"status":"accepted","messageId":"..."}`. This means SES accepted the request, not that it was delivered. Verify delivery independently and monitor SES bounce/complaint events.

## Verification checklist

| Test | Expected result |
|---|---|
| No key against deployed default endpoint | Rejected before function execution |
| Valid key, incorrect Content-Type | 415 |
| Malformed JSON, missing fields, or extra sender field | 400 |
| More than 16 KiB JSON | 413 |
| Recipient not in app allowlist | 403 |
| Allowlisted app recipient removed from IAM allowlist | 502; SES denial (test only) |
| Unassigned managed identity requests a fresh token for the resource app | Entra denies issuance when **Assignment required** is enabled |
| STS receives a token whose client, audience, or subject differs from the trust policy | STS denies role assumption. The Function returns 502 if STS rejects its token. |
| Correct identity, sender and recipient | 202 with MessageId; verify delivery |
| Easy Auth enabled, missing or unauthorized caller token | Rejected at authentication/authorization boundary |

The unit tests in `tests/` cover settings validation, the 415, 400, 413, 403 and 502 responses, the token scope and log redaction, using test doubles. No live cloud tests are automated by this repository. The GitHub workflow builds, runs the unit tests on push/PR and prints vulnerability scan results; it does not deploy, send emails or enforce a vulnerability gate. Review output and pin actions by full commit SHA before a production CI workflow.

## Troubleshooting

Failed sends return 502 to the caller. The Function logs the exception type and, for AWS failures, the AWS error code and request ID. It never logs the token, recipient or exception message.

| Logged | Likely cause |
|---|---|
| `Managed identity token acquisition failed` | Managed identity not enabled, wrong `SES_MANAGED_IDENTITY_CLIENT_ID`, wrong `SES_AUDIENCE`, or **Assignment required** is on and the identity lacks the app role |
| STS exception, error code `InvalidIdentityToken` | No IAM OIDC provider for the exact v2.0 issuer, or the provider's audience list lacks the managed identity's client ID (`azp`) |
| STS exception, error code `AccessDenied` | Trust policy mismatch on `:aud`, `:oaud` or `:sub`, or the wrong `SES_ROLE_ARN` |
| SES exception, error code `MessageRejected` | Sender not verified, or recipient not verified while in the sandbox |
| SES exception, access denied | Role policy sender, recipient or `Resource` mismatch; in the sandbox, the recipient's identity is missing from `Resource` |

To see which `sub` STS received, look for the `AssumeRoleWithWebIdentity` event in AWS CloudTrail. Where CloudTrail recorded the call, `userIdentity.userName` holds the token's subject. [CloudTrail logging for IAM and STS](https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html)

## Scope and limitations

- One recipient, fixed sender, text-only message, 16 KiB body limit, 200-character subject and 4,000-character text limit.
- Application and IAM allowlists limit relay abuse, but are not rate limiting. An authorized caller can still send repeated messages. Use quotas, APIM throttling and monitoring for production.
- One STS session per send; managed identity credential is reused. For higher volume cache short-lived AWS sessions in memory with synchronized refresh and client reuse.
- SES SDK retries disabled to reduce duplicates on uncertain outcomes. Caller retries can still create duplicates. Add an idempotency store/queue and a documented retry policy for production.
- No access token, AWS credential, body, recipient or raw exception is logged by the application. AWS failures log only the exception type, error code, status and request ID. Review host, SDK, platform and proxy telemetry settings separately.
- Never grant the runtime identity broad Azure administration or AWS permissions. Keep outbound token audience dedicated and pin trust to the specific workload.

## References

- [ACS retirement guide](https://learn.microsoft.com/en-us/azure/communication-services/acs-retirement-and-breaking-changes-guide)
- [Azure Functions .NET isolated worker guide](https://learn.microsoft.com/en-us/azure/azure-functions/dotnet-isolated-process-guide)
- [Azure Functions security concepts](https://learn.microsoft.com/en-us/azure/azure-functions/security-concepts)
- [Entra authentication for App Service/Functions](https://learn.microsoft.com/en-us/azure/app-service/configure-authentication-provider-aad)
- [AWS Security Blog: access AWS resources from Entra ID tenants](https://aws.amazon.com/blogs/security/how-to-access-aws-resources-from-microsoft-entra-id-tenants-using-aws-security-token-service/)
- [STS AssumeRoleWithWebIdentity](https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRoleWithWebIdentity.html)
- [IAM OIDC provider](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_providers_create_oidc.html)
- [Entra token claims](https://learn.microsoft.com/en-us/entra/identity-platform/access-token-claims-reference)
- [SES IAM permissions](https://docs.aws.amazon.com/ses/latest/dg/control-user-access.html)
- [SES API v2 SendEmail](https://docs.aws.amazon.com/ses/latest/APIReference-V2/API_SendEmail.html)

## License

[MIT](LICENSE)
