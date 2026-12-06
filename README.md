# Azure Functions SES OIDC

A small .NET 10 isolated-worker Azure Functions example that sends a plain-text email using Amazon SES API v2. The function uses a managed identity to get a Microsoft Entra access token, exchanges it for short-lived AWS STS credentials and calls SES. No permanent AWS access keys or Entra client secrets are used for the outbound AWS flow.

**Status:** Low-volume reference implementation. [GitHub Actions builds the sample, runs the unit tests and reports dependency advisories](https://github.com/asfritecx/azure-functions-ses-oidc/actions/workflows/build.yml). The flow was verified end to end in December 2026, from a deployed Azure Function through AWS STS and SES, using a user-assigned managed identity and an SES account with production access. The system-assigned identity and SES sandbox paths were not part of that test.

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

The Function gets its Entra token from a managed identity. A system-assigned or a user-assigned identity both work. Pick one and use its IDs wherever this guide asks for the managed identity.

| | System-assigned | User-assigned |
|---|---|---|
| Enable it | Function App > **Identity** > **System assigned** > **On** | Create the identity, then Function App > **Identity** > **User assigned** > **Add** |
| `SES_MANAGED_IDENTITY_CLIENT_ID` app setting | Omit | Required: the identity's client ID. Without it the Function requests a system-assigned identity token. |
| Lifetime | Deleted with the Function App. A replacement app gets new IDs, so the app role assignment, AWS OIDC provider audience and trust policy must be redone. | Independent of the Function App. Keep it dedicated to this Function App: any resource it is attached to can request the federation token and assume the AWS role. Limit who holds **Managed Identity Operator** or broader rights on it. |

Run the following in Bash: Azure Cloud Shell, or a local shell after `az login` with the correct tenant and subscription selected. The blocks share shell variables, so keep the same shell open for this section. Cloud Shell clears them when the session ends after 20 minutes without activity. Every block is safe to re-run, so if that happens, run the blocks again from the top. A command whose variable is empty stops with `parameter null or not set` instead of calling Azure with a blank value.

```bash
read -rp 'Function App resource group: ' RESOURCE_GROUP
read -rp 'Function App name: ' FUNCTION_APP
TENANT_ID=$(az account show --query tenantId -o tsv)
```

Then set the identity's principal (object) ID and client ID with **one** of the next two blocks.

**System-assigned identity.** The portal's Identity page shows only the object ID, so the client ID is read from Entra:

```bash
MI_PRINCIPAL_ID=$(az functionapp identity show --resource-group "${RESOURCE_GROUP:?}" \
  --name "${FUNCTION_APP:?}" --query principalId -o tsv)
MI_CLIENT_ID=$(az ad sp show --id "${MI_PRINCIPAL_ID:?No system-assigned identity on this app}" \
  --query appId -o tsv)
```

**User-assigned identity.** The identity's Overview page in the portal also shows both IDs. The last command confirms the identity is attached to the Function App:

```bash
read -rp 'Identity resource group: ' IDENTITY_RG
read -rp 'Identity name: ' IDENTITY_NAME
MI_RESOURCE_ID=$(az identity show --resource-group "${IDENTITY_RG:?}" \
  --name "${IDENTITY_NAME:?}" --query id -o tsv)
MI_PRINCIPAL_ID=$(az identity show --resource-group "$IDENTITY_RG" \
  --name "$IDENTITY_NAME" --query principalId -o tsv)
MI_CLIENT_ID=$(az identity show --resource-group "$IDENTITY_RG" \
  --name "$IDENTITY_NAME" --query clientId -o tsv)
if az functionapp identity show --resource-group "${RESOURCE_GROUP:?}" --name "${FUNCTION_APP:?}" \
    --query userAssignedIdentities -o json | grep -qiF "${MI_RESOURCE_ID:?}"; then
  echo "OK: $IDENTITY_NAME is attached to $FUNCTION_APP."
else
  echo "ERROR: attach $IDENTITY_NAME to $FUNCTION_APP under Identity > User assigned." >&2
fi
```

Check the values and record them for sections 2 and 3:

```bash
echo "Tenant: ${TENANT_ID:?}  Principal: ${MI_PRINCIPAL_ID:?}  Client: ${MI_CLIENT_ID:?}"
```

In the Function App tenant, create a dedicated, single-tenant resource app registration that issues v2.0 access tokens, and its service principal:

```bash
APP_ID=$(az ad app create --display-name ses-aws-federation \
  --sign-in-audience AzureADMyOrg --query appId -o tsv)
az ad app update --id "${APP_ID:?}" --identifier-uris "api://$APP_ID" \
  --requested-access-token-version 2
RESOURCE_SP_ID=$(az ad sp show --id "${APP_ID:?}" --query id -o tsv 2>/dev/null ||
  az ad sp create --id "$APP_ID" --query id -o tsv)
az ad app show --id "${APP_ID:?}" -o json \
  --query "{appId:appId, identifierUris:identifierUris, tokenVersion:api.requestedAccessTokenVersion}"
```

The last command should show `tokenVersion` `2` and `identifierUris` `["api://<appId>"]`. If an app named `ses-aws-federation` already exists, for example from an earlier attempt, `az ad app create` reuses it and prints `Found an existing application instance`. If `az ad sp create` reports that the application does not exist, wait a minute for Entra replication and run the block again. Keep this resource app dedicated to AWS federation and separate from the Function's inbound HTTP authentication.

Next, add the app role, assign it to the managed identity and require assignment. `--app-roles` replaces all of the app's roles, so the block sets it only when the role is missing; the Azure CLI generates the role ID.

```bash
ROLE_QUERY="appRoles[?value=='AwsFederation.Access'].id | [0]"
ROLE_ID=$(az ad app show --id "${APP_ID:?}" --query "$ROLE_QUERY" -o tsv)
if [ -z "$ROLE_ID" ]; then
  az ad app update --id "${APP_ID:?}" --app-roles '[{"allowedMemberTypes":["Application"],"description":"Request tokens for AWS SES federation.","displayName":"AwsFederation.Access","isEnabled":true,"value":"AwsFederation.Access"}]'
  ROLE_ID=$(az ad app show --id "$APP_ID" --query "$ROLE_QUERY" -o tsv)
fi
ASSIGNMENTS_URL="https://graph.microsoft.com/v1.0/servicePrincipals/${MI_PRINCIPAL_ID:?}/appRoleAssignments"
ASSIGNMENT_ID=$(az rest --method GET --url "$ASSIGNMENTS_URL" \
  --query "value[?appRoleId=='${ROLE_ID:?}'].id | [0]" -o tsv)
if [ -z "$ASSIGNMENT_ID" ]; then
  az rest --method POST --url "${ASSIGNMENTS_URL:?}" \
    --body "{\"principalId\":\"${MI_PRINCIPAL_ID:?}\",\"resourceId\":\"${RESOURCE_SP_ID:?}\",\"appRoleId\":\"${ROLE_ID:?}\"}"
fi
az ad sp update --id "${APP_ID:?}" --set appRoleAssignmentRequired=true
```

If the POST reports `Permission being assigned was not found on application`, the new role has not replicated yet: wait a minute and run the block again. Confirm the result:

```bash
az rest --method GET --url "${ASSIGNMENTS_URL:?}" -o table \
  --query "value[?appRoleId=='${ROLE_ID:?}'].{resource:resourceDisplayName, appRoleId:appRoleId}"
az ad sp show --id "${APP_ID:?}" --query appRoleAssignmentRequired -o tsv
```

The first command should list one `ses-aws-federation` row and the second should print `true`.

1. The app role `AwsFederation.Access` allows only **Applications** as members and is assigned directly to the Function App's managed identity. [Microsoft's managed identity app role guide](https://learn.microsoft.com/en-us/entra/identity/managed-identities-azure-resources/assign-app-role-managed-identity-azure-cli)
2. `appRoleAssignmentRequired=true` is the **Assignment required?** setting on the resource app's **Enterprise applications** entry. It blocks unassigned applications from getting new app-only tokens for the resource. [Microsoft's app-only token guidance](https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-client-creds-grant-flow#controlling-tokens-without-the-roles-claim)
3. The token the Function receives should have `ver` `2.0`, `iss` matching the provider URL below, `aud` equal to the resource app's bare client ID (`$APP_ID`), `azp` equal to the managed identity's client ID (`$MI_CLIENT_ID`), and `roles` containing `AwsFederation.Access`. For a managed identity's app-only token, `sub` is the managed identity's principal (object) ID (`$MI_PRINCIPAL_ID`), so you don't need to decode a token. If STS rejects the token after deployment, [Troubleshooting](#troubleshooting) shows how to check the `sub` it received. Azure caches managed identity tokens, so changes to assignments can take time to appear. [Microsoft's managed identity token caching guidance](https://learn.microsoft.com/en-us/entra/identity/managed-identities-azure-resources/managed-identities-faq#are-managed-identities-tokens-cached)

The Function requests `api://<application-id>/.default` using its managed identity. `/.default` targets the named resource and lets Entra resolve application permissions already granted for that resource. AWS STS independently checks the issuer, audience, client and subject in the trust policy. The AWS role's permissions policy controls what the resulting session can do in SES. [Microsoft's `/.default` guidance](https://learn.microsoft.com/en-us/entra/identity-platform/scopes-oidc#client-credentials-grant-flow-and-default)

For an existing v1 deployment, use a separate dedicated v2 resource app and test role to verify STS and an SES send before switching the Function settings. Keep the old configuration available for rollback.

## 2. AWS trust and permissions

Configure SES first: verify your sending domain, enable DKIM and configure SPF/custom MAIL FROM and DMARC as appropriate. Use the same region in the policy and application.

### Values from section 1

AWS needs four IDs from section 1. All four are GUIDs and easy to mix up. Print them in the section 1 shell:

```bash
printf 'Entra tenant ID:               %s\nManaged identity client ID:    %s\nManaged identity principal ID: %s\nResource app ID:               %s\n' \
  "${TENANT_ID:?}" "${MI_CLIENT_ID:?}" "${MI_PRINCIPAL_ID:?}" "${APP_ID:?}"
```

Or copy them from the portal:

| Value | Variable | Where to find it in the portal |
|---|---|---|
| Entra tenant ID | `$TENANT_ID` | **Microsoft Entra ID** > Overview > **Tenant ID** |
| Managed identity client ID | `$MI_CLIENT_ID` | User-assigned: **Managed Identities** > your identity > Overview > **Client ID**. System-assigned: **Enterprise applications**, set **Application type** to **Managed Identities**, open the Function App's entry > **Application ID**. |
| Managed identity principal ID | `$MI_PRINCIPAL_ID` | User-assigned: **Managed Identities** > your identity > Overview > **Object (principal) ID**. System-assigned: Function App > **Identity** > **Object (principal) ID**. |
| Resource app ID | `$APP_ID` | **App registrations** > `ses-aws-federation` > Overview > **Application (client) ID**. Not the Object ID. |

AWS checks each value against a claim in the Entra token that the Function sends to STS. You don't need to decode a token to find them. [AWS claim mapping](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html)

| Token claim | Contains | AWS check |
|---|---|---|
| `iss` | `https://login.microsoftonline.com/<tenant ID>/v2.0` | OIDC provider URL |
| `azp` | Managed identity client ID | OIDC provider audience and trust policy `:aud`. When a token has `azp`, AWS uses it as the audience. |
| `aud` | Resource app ID | Trust policy `:oaud` |
| `sub` | Managed identity principal ID: in a managed identity's app-only token, the subject is the identity's own object ID | Trust policy `:sub` |

So the OIDC provider audience is the managed identity's client ID, not the app registration's ID, and the trust policy's `sub` is the managed identity's principal ID. [AWS guide for Entra ID](https://aws.amazon.com/blogs/security/how-to-access-aws-resources-from-microsoft-entra-id-tenants-using-aws-security-token-service/)

### Create the OIDC provider

Run this in a shell with the AWS CLI signed in to the target account, such as AWS CloudShell. Paste the values printed above.

```bash
read -rp 'Entra tenant ID ($TENANT_ID): ' TENANT_ID
read -rp 'Managed identity client ID ($MI_CLIENT_ID): ' MI_CLIENT_ID
ACCOUNT_ID=$(aws sts get-caller-identity --query Account --output text)
PROVIDER_ARN="arn:aws:iam::${ACCOUNT_ID:?}:oidc-provider/login.microsoftonline.com/${TENANT_ID:?}/v2.0"
aws iam create-open-id-connect-provider \
  --url "https://login.microsoftonline.com/${TENANT_ID:?}/v2.0" \
  --client-id-list "${MI_CLIENT_ID:?}"
```

If AWS reports `EntityAlreadyExists`, this tenant's issuer is already registered in the account, possibly for another application. Add this audience to the existing provider rather than replacing it:

```bash
aws iam add-client-id-to-open-id-connect-provider \
  --open-id-connect-provider-arn "${PROVIDER_ARN:?}" --client-id "${MI_CLIENT_ID:?}"
```

Check the provider. `ClientIDList` must include the managed identity client ID:

```bash
aws iam get-open-id-connect-provider --open-id-connect-provider-arn "${PROVIDER_ARN:?}" \
  --query "{Url:Url, ClientIDList:ClientIDList}"
```

### Generate the policies

Run one of these from the repository root (Python 3.8+ required):

| Shell | Command |
|---|---|
| Bash | `bash infra/scripts/update-policies.sh` |
| Windows Command Prompt | `infra\scripts\update-policies.bat` |

Answer the prompts as follows:

| Prompt | Enter |
|---|---|
| AWS account ID | `$ACCOUNT_ID` from the previous block, 12 digits |
| Entra tenant ID | `$TENANT_ID` |
| Resource app ID | `$APP_ID`, as a bare GUID without `api://` |
| Managed identity client ID | `$MI_CLIENT_ID`, the same value as the OIDC provider audience |
| Managed identity principal ID | `$MI_PRINCIPAL_ID`, the token's `sub` |
| SES region | The region of your SES identity, such as `ap-southeast-1` |
| SES verified domain or email identity | The identity as listed under SES > **Identities**, such as `example.com` |
| Default configuration set of that identity | The name of the identity's default configuration set (see below). Leave blank if it has none. |
| Sender email | An address that identity covers. Use the same value for `SES_FROM_ADDRESS`. |
| Allowed recipient emails | The same comma-separated list as `SES_ALLOWED_RECIPIENTS` |
| SES sandbox recipient identities | In the sandbox, the verified identity of each test recipient (see below). Leave blank once you have production access. |

The generator stops if a value has the wrong format, if two of the IDs are identical (usually one pasted twice), or if the sender is not covered by the SES identity. Each run regenerates `infra/trust-policy.json` and `infra/ses-policy.json` from the tracked examples, replacing any manual edits to the generated files. Review both outputs before running the AWS commands below.

The sample SES policy permits `ses:SendEmail` for the configured sending identity and limits the sender and recipients. [SES permissions](https://docs.aws.amazon.com/ses/latest/dg/control-user-access.html)

**Default configuration set:** SES can authorize `ses:SendEmail` against the configuration set a send uses as well as the sending identity. [SES API v2 actions and resources](https://docs.aws.amazon.com/service-authorization/latest/reference/list_sesv2.html) The Function names no configuration set, but SES applies an identity's default configuration set to every send from it. In practice SES then authorizes the send against that configuration set too ([aws-sdk-net issue #3550](https://github.com/aws/aws-sdk-net/issues/3550)), so a policy scoped only to the identity returns AccessDenied. Check for one before running the generator:

```bash
read -rp 'SES region: ' SES_REGION
read -rp 'SES verified domain or email identity: ' SES_IDENTITY
aws sesv2 get-email-identity --region "${SES_REGION:?}" --email-identity "${SES_IDENTITY:?}" \
  --query ConfigurationSetName --output text
```

`None` means the identity has no default configuration set: leave the generator's prompt blank. Otherwise enter the printed name, and the generator adds the configuration set's ARN to the policy's `Resource`. The console shows the same value under SES > **Identities** > the identity > **Configuration set**. If you assign, change or remove the default configuration set later, rerun the generator and update the role policy. [Default configuration sets](https://docs.aws.amazon.com/ses/latest/dg/managing-configuration-sets.html#default-config-sets)

**SES sandbox:** choose a verified recipient or a mailbox simulator address and include it in both the Function and IAM allowlists. AWS warns that sandbox restrictions can prevent some IAM policies from working. In practice SES also authorizes `ses:SendEmail` against the identity that verified each recipient ([aws-sdk-js issue #3641](https://github.com/aws/aws-sdk-js/issues/3641)), so a policy scoped only to the sender's identity can return AccessDenied for a recipient verified separately, such as `you@gmail.com`. When the generator asks for sandbox recipient identities, enter each test recipient's verified email or domain identity; they are added to the policy's `Resource`. Once production access is granted, rerun the generator with that answer blank and update the role policy. [SES sandbox restrictions](https://docs.aws.amazon.com/ses/latest/dg/request-production-access.html)

### Create the role

From the repository root:

```bash
aws iam create-role --role-name azure-ses-sender \
  --assume-role-policy-document file://infra/trust-policy.json
aws iam put-role-policy --role-name azure-ses-sender \
  --policy-name ses-send-only --policy-document file://infra/ses-policy.json
aws iam get-role --role-name azure-ses-sender --query Role.Arn --output text
```

The last command prints the role ARN for the `SES_ROLE_ARN` setting. If the role already exists, `create-role` fails with `EntityAlreadyExists`: apply a regenerated trust policy with `aws iam update-assume-role-policy --role-name azure-ses-sender --policy-document file://infra/trust-policy.json` instead. `put-role-policy` replaces the inline policy on each run.

## 3. Configure and deploy

Add these application settings to the Function App (do not use an AWS access key):

| Setting | Value |
|---|---|
| `SES_ROLE_ARN` | IAM role ARN |
| `SES_AUDIENCE` | Resource app's Application ID URI, `api://<application-id>`. The Function appends `/.default` when requesting a token. |
| `SES_REGION` | Region code with the SES identity, e.g. `ap-southeast-1`. The Function refuses to start with a malformed code. |
| `SES_FROM_ADDRESS` | Fixed verified sender |
| `SES_ALLOWED_RECIPIENTS` | Comma-separated approved addresses |
| `SES_MANAGED_IDENTITY_CLIENT_ID` | Required for a user-assigned identity: its client ID (`$MI_CLIENT_ID` from section 1). Omit for a system-assigned identity. |

Set them with the Azure CLI, in the section 1 shell. If that session has ended, run the first block of section 1 again, then set `APP_ID` with `APP_ID=$(az ad app list --display-name ses-aws-federation --query "[0].appId" -o tsv)`. Paste the role ARN printed at the end of section 2 when prompted.

```bash
read -rp 'IAM role ARN (SES_ROLE_ARN): ' SES_ROLE_ARN
read -rp 'SES region, such as ap-southeast-1 (SES_REGION): ' SES_REGION
read -rp 'Sender email (SES_FROM_ADDRESS): ' SES_FROM_ADDRESS
read -rp 'Allowed recipients, comma-separated (SES_ALLOWED_RECIPIENTS): ' SES_ALLOWED_RECIPIENTS
az functionapp config appsettings set --resource-group "${RESOURCE_GROUP:?}" \
  --name "${FUNCTION_APP:?}" --output none --settings \
  "SES_ROLE_ARN=${SES_ROLE_ARN:?}" \
  "SES_AUDIENCE=api://${APP_ID:?}" \
  "SES_REGION=${SES_REGION:?}" \
  "SES_FROM_ADDRESS=${SES_FROM_ADDRESS:?}" \
  "SES_ALLOWED_RECIPIENTS=${SES_ALLOWED_RECIPIENTS:?}"
```

For a user-assigned identity, also set its client ID. Skip this for a system-assigned identity.

```bash
az functionapp config appsettings set --resource-group "${RESOURCE_GROUP:?}" \
  --name "${FUNCTION_APP:?}" --output none \
  --settings "SES_MANAGED_IDENTITY_CLIENT_ID=${MI_CLIENT_ID:?}"
```

Check the result. The query lists only the `SES_` settings, which hold no secrets:

```bash
az functionapp config appsettings list --resource-group "${RESOURCE_GROUP:?}" \
  --name "${FUNCTION_APP:?}" --query "[?starts_with(name, 'SES_')]" -o table
```

`--output none` keeps `set` from printing every app setting; older Azure CLI versions include values such as storage connection strings in that output. Changing app settings restarts the Function App. The Function checks these values at startup and does not start if one is malformed, so if sends fail after this step, check the log stream for `Missing setting` or a format error.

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
| `Managed identity token acquisition failed` | Managed identity not enabled, missing or wrong `SES_MANAGED_IDENTITY_CLIENT_ID` for a user-assigned identity, wrong `SES_AUDIENCE`, or **Assignment required** is on and the identity lacks the app role |
| STS exception, error code `InvalidIdentityToken` | No IAM OIDC provider for the exact v2.0 issuer, or the provider's audience list lacks the managed identity's client ID (`azp`) |
| STS exception, error code `AccessDenied` | Trust policy mismatch on `:aud`, `:oaud` or `:sub` (often two IDs swapped: compare `infra/trust-policy.json` with [section 2](#values-from-section-1)), or the wrong `SES_ROLE_ARN` |
| SES exception, error code `MessageRejected` | Sender not verified, or recipient not verified while in the sandbox |
| SES exception, error code `AccessDeniedException` | Role policy sender, recipient or `Resource` mismatch. `Resource` must also list the sending identity's [default configuration set](#generate-the-policies), if it has one, and in the sandbox each recipient's identity. |

Two causes are easy to miss, because setup completes without an error and only the send fails:

- **User-assigned identity without `SES_MANAGED_IDENTITY_CLIENT_ID`.** The Function then requests a system-assigned token, which fails when the app has only a user-assigned identity. The caller gets 502 `Email service unavailable.` and the log shows `Managed identity token acquisition failed`. Set the app setting to the identity's client ID, as in [section 3](#3-configure-and-deploy).
- **Default configuration set missing from the SES policy.** If the sending identity has a default configuration set, SES also authorizes the send against it, so a policy that lists only the identity fails every send. The caller gets 502 `Email service request failed.` and the log shows error code `AccessDeniedException`. Rerun the generator with the configuration set's name and update the role policy, as in [Generate the policies](#generate-the-policies), or remove the default configuration set from the identity if you don't use it.

Errors while running the section 1 setup commands:

| Error | Likely cause |
|---|---|
| `parameter null or not set` | A variable from an earlier block is empty. The message names it. Run the section 1 blocks again from the top in the same shell. |
| `Unsupported or invalid query filter clause specified for property 'servicePrincipalNames'` | An empty value reached `az ad sp show --id`, from a copy of the commands without the empty-value checks. Usually the Function App has no system-assigned identity (use the user-assigned block) or the shell lost its variables. |
| `More than one application have the same display name` | Earlier attempts created several `ses-aws-federation` apps. Delete the unused ones or choose another display name. |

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
