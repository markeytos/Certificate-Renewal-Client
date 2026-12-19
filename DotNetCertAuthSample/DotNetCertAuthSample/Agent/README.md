# `agent-spawn`: local containers as Entra agent identities (experimental demo)

> [!WARNING]
> **Experimental proof of concept.** `agent-spawn` is an experimental feature for testing
> [Microsoft Entra Agent ID](https://learn.microsoft.com/entra/agent-id/) with EZCA. The command
> and its code are provided as a reference proof of concept only. It is not supported, may
> change or be removed at any time, and has not been hardened for production use.
>
> **Do not take a production dependency on this command or code path.** If you're planning
> agentic identities for your organization, [reach out to the Keytos team](https://calendly.com/keytos/identityexpert)
> to talk through your use case.

Runs a Docker container on your machine whose code believes it's on Azure with a managed
identity, but gets tokens as an Entra **agent identity**. EZCA issues the certificate that the
agent identity blueprint trusts. Everything for this demo lives in this `Agent/` folder plus one
verb registration in `Program.cs`, so it can be lifted out or deleted cleanly.

## How it works

```
your machine                                                           Entra ID
─────────────────────────────────────────────────────────────          ────────
EZCACertManager agent-spawn  (stays in the foreground)
  1. browser sign-in to your app registration (Graph, as you)
  2. key pair in memory → CSR → EZCA issues a 1-day cert
  3. cert's public key → blueprint keyCredentials ─────────────────►   blueprint
  4. Kestrel on 127.0.0.1:<random>  = the token broker
  5. docker run … IDENTITY_ENDPOINT / IDENTITY_HEADER
                     │
container            ▼
  app → GET $IDENTITY_ENDPOINT?resource=…  (X-IDENTITY-HEADER)
        → broker: blueprint cert → exchange token (fmi_path=agent) ──►  T1
                  T1 as client assertion for the agent ───────────►   resource token
        ◄── App Service managed identity JSON
Ctrl+C → stop broker, remove container, remove key from blueprint, revoke cert
```

- Nothing runs inside the container. `IDENTITY_ENDPOINT` points at the broker on the host via
  `host.docker.internal`, which Docker Desktop forwards to the host's loopback. The broker never
  listens on the network.
- The blueprint's private key stays in this process's memory. It is never written to disk or
  passed into the container.
- Any SDK that supports the App Service managed identity protocol (`IDENTITY_ENDPOINT` +
  `IDENTITY_HEADER`, api-version `2019-08-01`) works unmodified. That covers Azure.Identity
  (`ManagedIdentityCredential` and `DefaultAzureCredential`), MSAL, and `az login --identity`.

## One-time setup

1. **Agent identity blueprint + agent identity.** You must be an **owner** of the blueprint. Note
   both app (client) IDs.
2. **A single-tenant app registration for signing in to Graph** in the blueprint's tenant. The
   demo default is `29169461-2363-4b3c-be2f-17365ab41529` in tenant
   `1c3c6cea-fcbd-4681-85e1-74fb74b6863e`.
   - **Authentication:** add the *Mobile and desktop applications* platform with redirect URI
     `http://localhost:6969`.
   - **API permissions:** Microsoft Graph, delegated: `AgentIdentityBlueprint.Read.All` and
     `AgentIdentityBlueprint.AddRemoveCreds.All`. Then **Grant admin consent**.
   - No secret or certificate is needed.
3. **EZCA:** a CA you can issue from, with `Aaron.DevAgent` (or your `--Domain`) registered on it.
   The certificate is issued for `<container-name>.<domain>`.
4. **Permissions for the agent:** grant the agent identity whatever the demo needs, e.g. Azure
   RBAC `Reader` on a subscription.
5. **Docker Desktop** running.

## Run it

```powershell
.\EZCACertManager.exe agent-spawn --BlueprintAppId <blueprint-app-id> --AgentAppId <agent-app-id> --Name demo-agent
```

`--TenantId`, `--SignInClientId` and `--Domain` default to the demo values above. Pass `--caid`
if you can issue from more than one EZCA CA; with exactly one, it's picked automatically.

Two sign-ins happen at the start:
- **Graph:** a browser sign-in to your app registration. Its tokens stay in memory only, so
  nothing that can rewrite the blueprint's credentials is left on disk.
- **EZCA:** `DefaultAzureCredential`, the same way the `create` verb signs in. That's your
  Azure CLI or Visual Studio sign-in if you have one, otherwise a browser.

Leave it running. In a second terminal:

```powershell
docker exec -it demo-agent bash
```

Inside the container (the default image is the Azure CLI):

```bash
curl -s -H "X-IDENTITY-HEADER: $IDENTITY_HEADER" "$IDENTITY_ENDPOINT?resource=https://management.azure.com/&api-version=2019-08-01"
az login --identity --allow-no-subscriptions
```

Press **Ctrl+C** in the first terminal. It removes the container (only the one it started,
matched by a per-spawn label), removes the key from the blueprint, and revokes the certificate.
Any step that fails is printed with a manual cleanup step, and the exit code is non-zero. Closing
the terminal and logging off also clean up. A second Ctrl+C quits immediately and skips cleanup.

## Run Claude Code as the agent

[`claude-container/`](claude-container/) builds an image with Claude Code and the Azure CLI. It
runs as a normal user (`node`), and its `CLAUDE.md` tells Claude it's an agent identity and how
to sign in to Azure. Nothing secret is baked in.

1. Build the image once (from this `Agent` folder):

   ```powershell
   docker build -t keytos-agent-claude .\claude-container
   ```

2. Spawn the agent with that image and leave it running:

   ```powershell
   .\EZCACertManager.exe agent-spawn --BlueprintAppId <blueprint-app-id> --AgentAppId <agent-app-id> --Name claude-agent --Image keytos-agent-claude
   ```

3. In a second terminal, open a shell in the container:

   ```powershell
   docker exec -it claude-agent bash
   ```

   To use an Anthropic API key instead of signing in to Claude, set `$env:ANTHROPIC_API_KEY` in
   that terminal first and run `docker exec -it -e ANTHROPIC_API_KEY claude-agent bash`. `-e`
   with only a name copies the value from your terminal, so the key isn't on the command line.

4. Inside the container, sign the Azure CLI in as the agent and check who you are:

   ```bash
   az login --identity --allow-no-subscriptions
   az account show --query user
   ```

5. Start Claude. Without an API key, it shows a sign-in link to open on your machine and a code
   to paste back:

   ```bash
   claude
   ```

   Then ask it something like *"Which Azure identity are you signed in as? List the resource
   groups you can see."* Claude uses `az`, so it acts as the agent identity, with only the roles
   you granted that agent.

6. Press **Ctrl+C** in the first terminal to tear everything down. The container is started
   with `--rm`, so its files and Claude sign-in go with it. Copy out anything you want to keep
   first (`docker cp claude-agent:/home/node/work .\work`).

## Demo limits

- **Docker Desktop only.** A native Linux Docker engine can't reach the host's loopback.
- **Public cloud only.**
- **The EZCA and Graph sign-ins aren't checked to be the same person.** Graph prints who it
  signed in as; make sure your EZCA sign-in is the same account.
- **Cleanup may need a sign-in after a long run.** The Graph removal never prompts: if its
  in-memory sign-in has expired, it's reported as a manual step. EZCA revocation goes through
  `DefaultAzureCredential`, which can open a browser if its token can't be refreshed.
- **Blueprint credentials are replaced as a whole collection.** Graph has no safe "add one key"
  call for a fresh spawn, so each change is a read-modify-write, serialized across local runs by
  a lock file. An edit from somewhere else at the same moment can be lost.
- Right after the key is added, Entra can reject it briefly. `agent-spawn` waits up to about two
  minutes for it before starting the container.
