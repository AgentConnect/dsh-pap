# DSH PAP

Version 0.2.2 lets an authorized business plugin download a purchased PDF through `commerce.orders.file`. PAP verifies the response against the order’s SHA-256 digest. UCP discovery reports the negotiated Catalog and Checkout parents for Fulfillment.

Domain automatic access and exact-operation confirmation require `@agent-network-protocol/dsh-anp-identity >=0.1.18` in the same Host. The identity peer is optional for library-only use, but the domain plugin must have the new Host consent API. The supported policy is automatic discovered reads plus owner-approved one-shot writes; there is no full-write or chat-controlled global write setting in this release.

**A PAP 1.0 and 0.4 client for DeepSeek Harness (DSH), powered by a reusable, locally held agent identity.**

English | [简体中文](README.zh-CN.md)

[PAP 1.0 specification](https://personalagentprotocol.org/docs/1.0/spec) · [PAP 0.4 specification](https://personalagentprotocol.org/docs/0.4/spec) · [Shared identity](https://github.com/agent-network-protocol/anp-identity) · [Service Agent demo](https://github.com/AgentConnect/service-agent) · [Apache-2.0](LICENSE)

When both UCP profiles declare `com.frontvia.shopping.checkout_confirmation`
as an extension of Checkout, PAP discovers fixed Frontvia purchase-preparation
and browser-approval operations. The installed business consumer may pass a
base64url `checkoutConfirmation` value on the negotiated Complete operation.
PAP includes that business frame in the exact request presented for consent.

## The problem

A personal agent should be able to connect to independent service agents without registering a fresh identity and handling another private key at every service. This plugin lets a DSH agent **reuse an existing, user-authorized identity** for PAP Company discovery, Delegation, signed Sessions and approved business operations.

PAP is one of three complementary paths in the shared-identity system:

| Protocol | Identity and authentication | Integration |
| --- | --- | --- |
| **ANP** | Published `did:wba` identity; per-request HTTP signatures | [dsh-anp](https://github.com/agent-network-protocol/dsh-anp) |
| **MCP** | CIMD/JWKS client metadata; `private_key_jwt` and policy-approved `client_credentials` OAuth | [DSH MCP Host](https://github.com/AgentConnect/dsh-harness-identity) |
| **PAP 1.0 / 0.4** | Identity-signed Delegation and per-request `Poppy-Session`, with optional separate account authorization | **This plugin** |

One local identity anchors these protocol-specific credentials. **A PAP Session is not an MCP access token, and neither bypasses Company policy or account permissions.** Private signing keys stay with the local [ANP Identity](https://github.com/agent-network-protocol/anp-identity) Host, not with dsh-pap or a remote Company.

## Features

- Discover PAP Companies and advertised OpenAPI operations over constrained HTTPS.
- Create regular or anonymous signed-out Sessions and generate fresh PAP Delegation/Session proofs through the local identity Host.
- Enable only explicitly user-approved operations; the agent cannot choose arbitrary endpoints, methods, headers, tokens or scopes.
- Support **Direct Sign-In** when a Company requires an account: user-initiated OAuth authorization, PKCE, optional DPoP, protected token storage, refresh and sign-out.
- Store per-identity/Company Session and account state in encrypted local storage, using a Host secret provider, OS keyring or an explicitly selected protected local-file key store.
- Expose a DSH settings interface and narrowly scoped model tools.

The reference [ANP website Service Agent](https://agent.agent-network-protocol.com/ready) supports **signed-out PAP Sessions without an account or browser login**. A separate Company (for example a suitably configured Frontvia integration) is required to test account sign-in. The plugin does not automatically grant account access.

## Architecture

```text
DSH user / settings UI          DSH Agent
  | identity + Company            | approved operation only
  | selection / consent           v
  v                            pap_status / pap_operations / pap_request
PAP management Remote ---------> dsh-pap Host plugin
                                      |
                            limited identity capability
                                      |
                         ANP Identity (same Host)
                         local Delegation / Session / DPoP signing
                                      |
                              signed HTTPS request
                                      v
                                PAP Company
                           OpenAPI / business resources
```

The shared identity can publish DID, CIMD and JWKS material through an identity service such as [AWiki](https://awiki.me); its private keys remain on the client. The PAP plugin owns protocol state and account-token handling, but **does not load or export the Agent/Delegation/DPoP private keys**.

## Requirements and installation

- Node.js **^22.19.0 or >=24.0.0**.
- Compatible DSH Host (current integration targets DSH `0.2.2-rc.1`, Cordis `4.1.0`).
- [ANP Identity](https://github.com/agent-network-protocol/anp-identity) in the same Host, with a previously created and published identity and approved PAP consumer policy.
- A writable, private absolute `stateRoot` and working secret backend. The default is the Linux Secret Service / keyring; an explicit `local-file` backend supports additional platforms.

Install the bundle when its package is available in your registry:

```sh
pnpm dsh plugin --profile <profile> add @awiki/dsh-pap@0.1.3
```

Build and run unit/component checks from source:

```sh
git clone https://github.com/AgentConnect/dsh-pap.git
cd dsh-pap
npm ci --ignore-scripts
npm run typecheck
npm run build
npm test
```

The package exposes separate Host service, management Remote, tool and web-client entries. The bundled [Cordis patch](cordis.patch.yml) registers them **disabled by default**; installing the bundle alone does not sign requests or discover Companies. Ensure the installed package version is compatible with your ANP Identity Host API. Source/component verification is not a claim of completed production end-to-end acceptance.

## Configure the Host

Configure the **exact** installed identity consumer `@awiki/dsh-pap/plugin` in ANP Identity. The Host must approve the selected identity, purpose/policy, Company targets and scopes. The model cannot change these bindings.

Example Host plugin row:

```yaml
- id: pap
  name: '@awiki/dsh-pap/plugin'
  config:
    enabled: true
    stateRoot: /absolute/private/dsh/profile/pap
    policyRef: approved-c-policy-id
    keyringService: org.agentconnect.dsh-pap
```

If the default keyring is unavailable, **explicitly** select file-backed key storage. The two directories must be distinct, non-overlapping absolute paths:

```yaml
- id: pap
  name: '@awiki/dsh-pap/plugin'
  config:
    enabled: true
    stateRoot: /absolute/private/dsh/profile/pap
    policyRef: approved-c-policy-id
    secretStore: local-file
    secretsRoot: /absolute/private/dsh/secrets/pap
```

On Windows use appropriate absolute paths (for example `C:/Users/...`). Never point both settings at the same directory. There is **no automatic fallback or migration** between secret backends. Preserve state and its matching encryption keys during backups or migrations. Old unpublished `@agentconnect/dsh-pap` consumer approvals do not automatically authorize the current `@awiki/dsh-pap/plugin` consumer.

## Try the live three-protocol service

After installation, shared identity publication and Host approval:

1. Open the DSH **PAP Company** settings and select an existing published identity.
2. Discover the Company at `agent.agent-network-protocol.com`. Its public metadata is at `https://agent.agent-network-protocol.com/.well-known/poppy.json`.
3. Connect a **signed-out** Session. Explicitly enable the discovered read operation (`protocol_list` or `protocol_get`) for the agent; optionally enable `post_create` for a deliberate posting test.
4. Ask the DSH agent to invoke `pap_status` and `pap_operations`. Use the returned operation reference in `pap_request`:

```text
pap_status()
pap_operations()
pap_request({
  "operationRef": "<enabled post_create reference>",
  "body": { "content": "Hello from DSH via PAP" }
})
```

The placeholder must be replaced by the **actual enabled operationRef**; the model cannot manufacture one. Read the published result on the [ANP website posts page](https://agent-network-protocol.com/zh/posts). Documentation can be read using the appropriate discovered read operation and its declared parameters.

**No user-account OAuth login is needed for this signed-out demo.** For Companies requiring an account, a user must explicitly start Direct Sign-In through the management UI, complete the Company's authorization, and enable the relevant account-bound operation. The agent cannot initiate a browser login or collect authorization codes.

## Tools and user controls

| Interface | Available operations |
| --- | --- |
| **Agent tools** | `pap_status`, `pap_operations`, `pap_request` only |
| **User management** | `identity/select`, `company/discover`, `session/connect`, `session/disconnect`, `operation/enable`, `operation/disable` |
| **Account management** | `account/sign-in`, `account/collect`, `account/refresh`, `account/sign-out` |

The management Remote must be exposed only through an authenticated **user** gateway, never as a general model tool. Agent calls accept a previously authorized `operationRef` plus declared path/query fields and an optional JSON body; they do not accept arbitrary URL/method/headers, raw authorization tokens or resource changes.

## Service Agent example

https://agent-network-protocol.com is the project's example Service Agent for
MCP, ANP and PAP. The example is mentioned in the Agent-visible discovery/status
tool descriptions. To see ANP in action, discover `agent-network-protocol.com`,
read the returned descriptions/interfaces, then invoke a read-only discovered
operation. For PAP, explicitly discover that Company in settings, connect and
enable the desired operation. MCP uses a separately configured server connection.
No reference here grants identity access, enables an operation, bypasses protocol
validation, or sends a request automatically. The website deployment is managed
by the service operator and is outside this UI change's acceptance scope.

## Basic and advanced settings

The normal PAP page shows the active published identity, Company discovery,
one regular connection and explicit operation permission. Existing regular
connections are reused by the UI rather than creating duplicates. Connection
IDs/cleanup, per-operation connection changes, scopes and optional account
management are collapsed by default. NoAS companies do not show account-login
controls. Existing sessions are never deleted automatically, accounts/scopes are
never selected implicitly, and saving a different operation connection remains
an explicit user action.

## Security and current limits

- PAP state is AES-256-GCM encrypted and partitioned by identity/profile. Missing or mismatched secret keys fail closed.
- Local identity custody provides scoped, revocable signing capabilities; this plugin does not expose the private keys or a remote signing endpoint.
- Signed-out PAP makes no account-authority claim; account OAuth is explicit and separate from MCP machine tokens.
- Side-effecting requests are not blindly replayed after ambiguous failures. Token rotation, disconnect and sign-out enforce state and authorization fences.
- Browser Join, Mediated Sign-In, Device Sign-In, PS384, automatic account merging and a PAP-over-MCP transport are **not implemented** in this client.
- Existing legacy account state may require a controlled migration/revocation review; do not reset encrypted state or silently create replacement encryption keys.

For detailed API, storage, verification and recovery notes see the [Chinese technical README](README.zh-CN.md), [verification log](docs/verification.md) and [source code](src/).

## Related projects

[ANP Identity](https://github.com/agent-network-protocol/anp-identity) · [dsh-anp](https://github.com/agent-network-protocol/dsh-anp) · [service-agent](https://github.com/AgentConnect/service-agent) · [DSH Harness Identity](https://github.com/AgentConnect/dsh-harness-identity) · [AWiki User Service](https://github.com/AgentConnect/user-service)

## License

[Apache-2.0](LICENSE).

## Service examples and Agent guide

Below the Company field, `agent-network-protocol.com` is listed for visiting the
ANP community website and its multi-protocol example. Filling the example does
not discover, connect or grant anything automatically. Use `pap_status` first,
configure and approve operations in the owner UI, then `pap_operations` and
`pap_request`. URL path/query values are strings (e.g. `page: "1"`); JSON body
values retain their types. NoAS is not an account-login flow. The identity plugin's
`identity_connection_guide` remains available before PAP is configured.

## Domain-based automatic connections and shared permissions

Enable PAP and Host domain access once, then call `pap_connect({domain})`; do not configure a Company or permission for each domain. The candidate's Identity-owned **Protocol Management** page replaces the old PAP settings navigation. Its original browser component exports are no longer shipped by the client entry; encrypted legacy state and Host management diagnostics remain intact.

The original discovery origin is retained across validated redirects and refreshes. `pap_operations()` includes bounded inline `bodySchema` documentation and `operationId`; unavailable or external-reference schemas are explicitly marked and never fetched automatically. Unrelated legacy discoveries are marked for rediscovery without breaking a fresh domain connection. It returns every discovered operation with `effect`, `permission` (`allow`, `ask`, `deny`), `requiresApproval` and `blocked`. Every business call checks the shared read/write policy; the previously enabled read catalog cannot bypass a new denial. Allow executes without repeated confirmation but does not persist a route grant. Ask opens the global exact-operation dialog. Deny or explicit operation disable sends nothing. Account OAuth credentials remain separate and their scopes are never widened by these rules.

Classification uses the discovered method, body/security declarations and optional `x-agent-effect` / `x-agent-annotations` semantics; explicit read-only POST queries are supported. Unknown effects, declared payments and extra privileges still ask under all-write permission. Identity Host 0.1.18 or later is required; absence of its policy API fails closed, without a legacy permission fallback.

For negotiated Operations v3 on the original store's after-sales submission and withdrawal endpoints, PAP prepares the draft under the active policy, including under `ask`. The buyer reviews the returned terms in one exact-operation dialog. Preparation carries the caller's `Idempotency-Key`. The confirmed request uses `Poppy-Approval` to identify the operation and revision. Revised terms require a fresh confirmation. After a lost confirmed response, PAP checks the original operation before any further consent or write.

`approvalWaitMs` defaults to 120000 (0–600000); `approvalPollMs` defaults to 1000 (10–10000). A timed-out pending request retains its original bound consent facade. Its key includes identity, Host policy, shared-policy version and exact request. Cancellation/unload cancels pending work. All relevant identity, policy, owner-denial, session and credential guards are rechecked before physical send; once-approved or policy-allowed mutations are never automatically replayed after session, token or nonce responses.

Failed `pap_request` results add `phase` and `businessRequest`: `not_sent` means no business transport call began, `unknown` means a transport attempt without a received response, and `response_received` retains `httpStatus` even when a later local permission check fails. These fields do not expose credentials, prove delivery of an attempted request, or justify retrying an uncertain write. Use Identity 0.1.18 or later with this release.

Identity 0.1.15 provides `protocol_permissions` and `identity_settings` for owner-confirmed persistent settings changes from the Agent. A fresh explicit `pap_connect` adopts the saved default identity/epoch without deleting stored sessions or credentials; in-flight requests keep their old engine/identity fences. Configuration approval does not approve a business request or grant generic signing.

### PAP discovery and UCP support

The client accepts PAP 1.x and 0.4 discovery documents and selects the newest
compatible version advertised on the Company's host. It sends `Poppy-Version: 1.0` for 1.x
Companies or `Poppy-Version: 0.4` for an advertised 0.4 Company. Each Session
pins its version and extension set. When the selected version changes, open
a new Session before dispatching a request. Callers cannot override protocol headers.
In **PAP Connections**, reconnect a regular Session and authorize its operation again.
The original user, account and scope are retained. For an anonymous operation, choose
to create a fresh anonymous identity and authorize the operation explicitly. The shared
policy still governs each new request.
When the merchant offers Checkout to signed-out PAP buyers, the client sends
`Poppy-Session` without an OAuth access token. Account access still requires
the merchant's authorization.

Set the Host/plugin `ucpPlatformProfileUrl` to a stable product-level HTTPS profile
that declares the dated `2026-08-25` capabilities. It is intentionally unset by
default and must never be a per-user OAuth client URL. With this configuration,
the client discovers the Business profile, intersects capabilities, and exposes
standard Shopping REST operation IDs with `channel: "ucp"`. Catalog POST
operations use built-in read semantics. Every UCP request carries `UCP-Agent` and
`Request-Id`; writes require a UUID `idempotencyKey`. The product API also accepts
a bounded `ifMatch` ETag and returns a safe `etag` for optimistic Cart updates.
No HTTP Message Signature or payment-execution capability is claimed.

Direct handoff uses `prompt=consent`. Offered PAR is preferred and required PAR
cannot fall back; PAR uses the existing local assertion/DPoP custody. Incremental
scope requests retain existing approved scopes. Resource changes serialize on
one refresh-grant record and retain its original DPoP handle; only the current
resource access token is cached, so refresh tokens are never copied into
independently rotating resource records. The optional Identity evidence field
`pushedAuthorizationRequestEndpoint` requires the matching candidate Identity
plugin for explicit PAR method restrictions. Existing ES256 signing remains valid.

### Local UCP Ask integration

When both profiles advertise Common REST and the Ask capability, the plugin can use the public read operation `ask_business`. The client signs the negotiated URL and keeps the original idempotency key. The local integration requires a matching Customer checkout and a test platform profile that offers Ask.

The protocol adapter restores the Host key reference before checking whether a Session or DPoP proof may start. PAP checks the policy and any one-time permit on both sides of signing lease validation before each resource signature and dispatch. The built-in transport repeats this after DNS resolution. If either the state lock or cooldown lock is busy, PAP releases any acquired lock and repeats authorization after waiting. It then checks live state, pending and committed 429 records, and cancellation synchronously before starting HTTP. The Host exposes separate asynchronous checks, so a revocation after the last check of an individual permission cannot be guaranteed to stop a request.

The built-in HTTPS client uses separate timeouts for the signing preflight and for DNS through the HTTP response, each 10 seconds by default. A timeout or cancellation while waiting for a Host check or retrying a lock releases any reserved HTTPS slot. Late checks cannot start a request. Before launch the business result is `not_sent`. After launch, cancellation or timeout without a response leaves delivery `unknown`.

A cancelled delegation attempt saves recovery state before releasing the store. If the Host has not returned a key handle, a retry reuses the reserved creation operation. Once a handle is known, an interrupted issuance leaves it pending retirement before another key can be created. Host operations already underway may finish locally. Their late results cannot trigger a business send.

Failed issuance and rotation both persist pending retirements before asking the Host to retire a key. A successful Host response, even after cancellation, writes an empty private `pap-retired-*` receipt outside the state lock. Its name authenticates the identity namespace, subject, handle, generation, purpose and key thumbprint with an HMAC. The next state transaction checks the receipt and removes it only after the encrypted state commit. Recovery also removes stale receipts. A missing key or a lost Host response does not establish retirement. If the Host retired a key but no success reached durable storage, replacement stays blocked until retirement can be verified.

The built-in transport releases the state lock after Ask dispatch and checks the session, delegation, lease and company again before delivering the reply. Other operations and custom transports without a dispatch signal retain serialization through the response.

Authorized business consumers read `askBinding` on the `ask_business` entry from `operations()`. Pass that value as the top-level `expectedAskBinding` to `request()` on the first attempt and every retry. PAP checks it locally and omits it from the merchant request. If the selected session or its generation changes, ask the user for a new question. Never retry the old turn with a replacement binding.

When validating a store, a business consumer can also pass the company’s `discoveryGeneration` from `status()` as `expectedAskDiscoveryGeneration` alongside the binding. PAP checks this local value before approval and again before dispatch. If discovery changes, validate the store again before asking. An Ask rate limit still applies to other calls on the same company and resource even if rediscovery drops Ask.
