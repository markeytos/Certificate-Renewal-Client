# Environment

You are running in a local Docker container whose Azure identity is a Microsoft Entra
**agent identity**, not the developer's account.

- Managed identity is available through `IDENTITY_ENDPOINT` / `IDENTITY_HEADER`
  (App Service protocol). Sign the Azure CLI in with
  `az login --identity --allow-no-subscriptions`.
- Azure SDKs pick it up through `DefaultAzureCredential` or `ManagedIdentityCredential`.
- Never print `IDENTITY_HEADER` or access tokens.
- The agent only has the Azure roles the developer granted it. A 403 means it lacks a role,
  not that sign-in failed.
