import type { AsMetadata, Company, HttpResponse, HttpTransport, JsonObject, PapVersion, Route } from './types.js';
import { ASK_CAPABILITY, isUcpAsk, negotiateUcp } from './ucp.js';
import { PapError, requirePap } from './errors.js';
import { httpsUrl, id, object, parseJson, sha256, sha256Hex, strings } from './util.js';
const optionalStrings = (value: unknown) => value === undefined ? undefined : strings(value);
function supportsPapVersion(version: string): boolean {
  return version === '0.4' || /^1\.[0-9]+$/.test(version);
}
function comparePapVersions(a: string, b: string): number {
  const aMinor = a.slice(2).replace(/^0+(?=\d)/, '');
  const bMinor = b.slice(2).replace(/^0+(?=\d)/, '');
  return b[0]!.localeCompare(a[0]!) || bMinor.length - aMinor.length || bMinor.localeCompare(aMinor);
}
function selectIssuer(auth: JsonObject, servers: string[]): string | undefined {
  const [first] = servers;
  if (!first) {
    requirePap(auth.issuer === undefined && auth.scopes === undefined && auth.scope_hints === undefined && auth.direct === undefined && auth.device === undefined && auth.custom_scopes === undefined, 'discovery_failed');
    return undefined;
  }
  if (servers.length === 1) {
    requirePap(auth.issuer === undefined || auth.issuer === first, 'discovery_failed');
    return first;
  }
  requirePap(typeof auth.issuer === 'string' && servers.includes(auth.issuer), 'discovery_failed');
  return auth.issuer;
}
export class PapDiscovery {
  constructor(private readonly transport: HttpTransport, private readonly clock = () => Date.now(), private readonly platformProfileUrl?: string) {}
  async resolve(domain: string): Promise<Company> {
    try { return await this.discover(domain); }
    catch (error) { if (error instanceof PapError && ['unsupported_profile', 'unsafe_destination'].includes(error.code)) throw error; throw new PapError('discovery_failed'); }
  }
  private async discover(domain: string): Promise<Company> {
    requirePap(!/[/?#@\\]/.test(domain) && domain.length > 0, 'unsafe_destination');
    let url = httpsUrl(`https://${domain}/.well-known/poppy.json`);
    const discoveryOrigin = url.origin;
    const sources: { url: string; digest: string }[] = [];
    const started = Date.now(); let requests = 0; let bytes = 0;
    const request = async (target: string): Promise<HttpResponse> => {
      requirePap(++requests <= 64 && Date.now() - started < 30000, 'discovery_failed');
      const signal = AbortSignal.timeout(Math.max(1, Math.min(10000, 30000 - (Date.now() - started))));
      let response: HttpResponse;
      try {
        response = await this.transport.request(target, { signal });
      } catch (error) {
        // DNS and other transport failures can surface as native errors. The caller
        // decides whether this discovery document is required or optional.
        if (error instanceof PapError) throw error;
        throw new PapError('discovery_failed');
      }
      bytes += response.body.length; requirePap(bytes <= 4 * 1024 * 1024, 'discovery_failed'); return response;
    };
    let response: HttpResponse | undefined;
    for (let hop = 0; hop <= 5; hop++) {
      response = await request(url.href);
      if ([301,302,303,307,308].includes(response.status)) {
        requirePap(hop < 5 && response.headers.location, 'discovery_failed');
        url = httpsUrl(new URL(response.headers.location, url).href); continue;
      }
      break;
    }
    requirePap(response?.status === 200 && url.pathname === '/.well-known/poppy.json' && !url.search, 'discovery_failed');
    const primary = parseJson(response);
    const preferredVersion = primary.protocol_version;
    requirePap(typeof preferredVersion === 'string' && /^[0-9]+\.[0-9]+$/.test(preferredVersion), 'unsupported_profile');
    const organizationOf = (document: JsonObject) => {
      const {domain, name} = object(document.organization);
      requirePap(typeof domain === 'string' && domain.toLowerCase() === url.host.toLowerCase() &&
        typeof name === 'string' && name.length > 0, 'discovery_failed');
      return {name};
    };
    const primaryOrganization = organizationOf(primary);
    // Host comparison includes explicit ports in deliberately configured isolated deployments.
    const origin = `https://${url.host.toLowerCase()}`;
    const record = (response: HttpResponse) => { sources.push({ url: response.url, digest: sha256(response.body) }); };
    record(response);
    const read = async (value: unknown): Promise<JsonObject> => {
      const target = httpsUrl(value); const result = await request(target.href);
      requirePap(result.status === 200, 'discovery_failed'); record(result); return parseJson(result);
    };
    const alternatives = primary.supported_versions === undefined ? {} : object(primary.supported_versions);
    const chosenVersion = [preferredVersion, ...Object.keys(alternatives)]
      .filter(supportsPapVersion).sort(comparePapVersions)[0];
    requirePap(chosenVersion, 'unsupported_profile');
    let doc = primary;
    let organization = primaryOrganization;
    if (chosenVersion !== preferredVersion) {
      const target = httpsUrl(alternatives[chosenVersion]);
      requirePap(target.origin === origin, 'unsafe_destination');
      const alternateResponse = await request(target.href);
      requirePap(alternateResponse.status === 200 && alternateResponse.url === target.href, 'discovery_failed');
      record(alternateResponse);
      doc = parseJson(alternateResponse);
      requirePap(doc.protocol_version === chosenVersion && doc.supported_versions === undefined, 'unsupported_profile');
      organization = organizationOf(doc);
    }
    // The Company may advertise a newer 1.x minor. Send the compatible version this client implements.
    const protocolVersion: PapVersion = chosenVersion === '0.4' ? '0.4' : '1.0';
    const extensions: Record<string,string> = {};
    if (doc.extensions !== undefined) {
      const { ucp, operations } = object(doc.extensions);
      if (this.platformProfileUrl && Array.isArray(ucp) && ucp.some(entry => object(entry).version === '1')) extensions.ucp = '1';
      if (Array.isArray(operations) && operations.some(entry => object(entry).version === '3')) extensions.operations = '3';
    }
    const auth = doc.auth === undefined ? {} : object(doc.auth);
    requirePap(auth.disabled === undefined || typeof auth.disabled === 'boolean', 'discovery_failed');
    const prmResponse = await request(`${origin}/.well-known/oauth-protected-resource`);
    let servers: string[] = [];
    if (prmResponse.status !== 404) {
      requirePap(prmResponse.status === 200, 'discovery_failed'); record(prmResponse);
      const prm = parseJson(prmResponse); requirePap(prm.resource === origin, 'discovery_failed');
      servers = optionalStrings(prm.authorization_servers) ?? [];
      requirePap(new Set(servers).size === servers.length, 'discovery_failed');
      for (const server of servers) httpsUrl(server);
    }
    const issuer = selectIssuer(auth, servers);
    if (doc !== primary) {
      const primaryAuth = primary.auth === undefined ? {} : object(primary.auth);
      requirePap(selectIssuer(primaryAuth, servers) === issuer, 'discovery_failed');
    }
    const advertisedScopes = new Set<string>();
    let metadata: AsMetadata | undefined;
    if (issuer) {
      const issuerUrl = httpsUrl(issuer); requirePap(!issuerUrl.search && !issuerUrl.hash, 'discovery_failed');
      const metadataUrl = `${issuerUrl.origin}/.well-known/oauth-authorization-server${issuerUrl.pathname === '/' ? '' : issuerUrl.pathname}`;
      const meta = await read(metadataUrl);
      if (meta.scopes_supported !== undefined) strings(meta.scopes_supported).forEach(scope => advertisedScopes.add(scope));
      requirePap(meta.issuer === issuer, 'discovery_failed');
      const resources = strings(meta.protected_resources); requirePap(resources.includes(origin), 'discovery_failed'); resources.forEach(httpsUrl);
      httpsUrl(meta.token_endpoint);
      if (meta.authorization_endpoint !== undefined) httpsUrl(meta.authorization_endpoint);
      if (meta.revocation_endpoint !== undefined) httpsUrl(meta.revocation_endpoint);
      if (meta.pushed_authorization_request_endpoint !== undefined) httpsUrl(meta.pushed_authorization_request_endpoint);
      requirePap(meta.require_pushed_authorization_requests === undefined || typeof meta.require_pushed_authorization_requests === 'boolean', 'discovery_failed');
      requirePap(meta.require_pushed_authorization_requests !== true || typeof meta.pushed_authorization_request_endpoint === 'string', 'discovery_failed');
      metadata = {
        issuer, token_endpoint: meta.token_endpoint as string, protected_resources: resources,
        authorization_endpoint: meta.authorization_endpoint as string | undefined, revocation_endpoint: meta.revocation_endpoint as string | undefined,
        grant_types_supported: optionalStrings(meta.grant_types_supported) ?? ['authorization_code', 'implicit'],
        token_endpoint_auth_methods_supported: optionalStrings(meta.token_endpoint_auth_methods_supported),
        dpop_signing_alg_values_supported: optionalStrings(meta.dpop_signing_alg_values_supported),
        pushed_authorization_request_endpoint: meta.pushed_authorization_request_endpoint as string | undefined,
        require_pushed_authorization_requests: meta.require_pushed_authorization_requests as boolean | undefined,
        code_challenge_methods_supported: optionalStrings(meta.code_challenge_methods_supported),
      };
    }
    const routes: Route[] = [];
    let schemaBytes = 0;
    const discoveredScopes = new Set<string>();
    const resourceCache = new Map<string, string>();
    const serviceResource = async (service: string, mcp = false): Promise<string> => {
      if (resourceCache.has(service)) return resourceCache.get(service)!;
      const target = httpsUrl(service);
      const response = await request(`${target.origin}/.well-known/oauth-protected-resource${target.pathname === '/' ? '' : target.pathname}`);
      let resource = origin;
      let scopes: string[] = [];
      if (response.status !== 404) {
        requirePap(response.status === 200, 'discovery_failed');
        const metadata = parseJson(response); httpsUrl(metadata.resource);
        scopes = optionalStrings(metadata.scopes_supported) ?? [];
        requirePap(metadata.resource === service, 'discovery_failed');
        if (mcp) requirePap(metadata.resource === service, 'discovery_failed');
        if (issuer && metadata.authorization_servers !== undefined) requirePap(strings(metadata.authorization_servers).includes(issuer), 'discovery_failed');
        resource = metadata.resource as string;
      } else requirePap(!mcp, 'discovery_failed');
      if (issuer && metadata) requirePap(metadata.protected_resources.includes(resource), 'discovery_failed');
      if (response.status !== 404) record(response);
      scopes.forEach(scope => advertisedScopes.add(scope));
      resourceCache.set(service, resource); return resource;
    };
    if (doc.apis !== undefined) {
      requirePap(Array.isArray(doc.apis) && doc.apis.length <= 32, 'discovery_failed');
      for (const item of doc.apis) {
        const api = object(item); const apiUrl = httpsUrl(api.url).href;
        if (api.type === 'mcp') {
          // MCP target metadata is checked independently; an account token targets the exact MCP URL.
          await serviceResource(apiUrl, true);
          routes.push({ method: 'POST', template: apiUrl, resource: apiUrl, channel: 'mcp' }, { method: 'GET', template: apiUrl, resource: apiUrl, channel: 'mcp' }, { method: 'DELETE', template: apiUrl, resource: apiUrl, channel: 'mcp' });
        } else if (api.type === 'openapi') {
          const spec = await read(apiUrl); requirePap(typeof spec.openapi === 'string' && spec.openapi.startsWith('3.'), 'unsupported_profile');
          const servers = spec.servers === undefined ? [{ url: new URL(apiUrl).origin }] : spec.servers;
          requirePap(Array.isArray(servers) && servers.length > 0 && servers.length <= 16, 'discovery_failed');
          const paths = object(spec.paths);
          if (spec.components !== undefined) {
            const schemes = object(spec.components).securitySchemes;
            if (schemes !== undefined) for (const scheme of Object.values(object(schemes))) {
              const entry = object(scheme);
              if (entry.type === 'oauth2' && entry.flows !== undefined) for (const flow of Object.values(object(entry.flows))) {
                const scopes = object(flow).scopes;
                if (scopes !== undefined) Object.keys(object(scopes)).forEach(value => discoveredScopes.add(value));
              }
            }
          }
          for (const server of servers) {
            const base = httpsUrl(new URL(String(object(server).url), apiUrl).href);
            requirePap(!base.search && !base.hash, 'discovery_failed');
            const resource = await serviceResource(base.href.replace(/\/$/, ''));
            for (const [path, value] of Object.entries(paths)) {
              requirePap(path.startsWith('/') && !path.startsWith('//') && !/[?#\\]/.test(path), 'discovery_failed');
              const pathItem = object(value);
              requirePap(pathItem.servers === undefined, 'unsupported_profile');
              for (const [method, operation] of Object.entries(pathItem)) if (['get','post','put','patch','delete','head','options'].includes(method)) {
                requirePap(object(operation).servers === undefined, 'unsupported_profile');
                const parameters: NonNullable<Route['parameters']> = [];
                for (const list of [pathItem.parameters, object(operation).parameters]) if (list !== undefined) {
                  requirePap(Array.isArray(list) && list.length <= 64, 'discovery_failed');
                  for (const raw of list) {
                    const parameter = object(raw);
                    // Unsupported references are not converted into a permissive tool parameter.
                    if (parameter.$ref !== undefined) continue;
                    if (parameter.in !== 'path' && parameter.in !== 'query') continue;
                    requirePap(typeof parameter.name === 'string' && /^[A-Za-z0-9_.-]{1,128}$/.test(parameter.name), 'discovery_failed');
                    const value = { name: parameter.name, in: parameter.in, required: parameter.required === true } as const;
                    const index = parameters.findIndex(p => p.name === value.name && p.in === value.in);
                    if (index >= 0) parameters[index] = value; else parameters.push(value);
                  }
                }
                const security = object(operation).security === undefined ? spec.security : object(operation).security;
                const requiresConsent = object(operation).requestBody !== undefined || security !== undefined &&
                  (!Array.isArray(security) || security.some(requirement => !requirement || typeof requirement !== 'object' || Array.isArray(requirement)
                    || Object.values(requirement).some(scopes => !Array.isArray(scopes) || scopes.length > 0)));
                const schema = publicBodySchema(object(operation),262144-schemaBytes);
                if(schema.bodySchema!==undefined)schemaBytes+=Buffer.byteLength(JSON.stringify(schema.bodySchema));
                routes.push({ method: method.toUpperCase(), template: `${base.href.replace(/\/$/, '')}${path}`, resource, parameters, channel: 'openapi', ...(requiresConsent ? { requiresConsent: true } : {}),
                  ...(typeof object(operation).operationId==='string'?{operationId:String(object(operation).operationId).slice(0,256)}:{}),...schema,
                  policyEvidence: {hasRequestBody:object(operation).requestBody!==undefined,...(security===undefined?{}:{security}),
                    ...(object(operation)['x-agent-effect']===undefined?{}:{declaredEffect:object(operation)['x-agent-effect']}),
                    ...(object(operation)['x-agent-annotations']===undefined?{}:{annotations:object(operation)['x-agent-annotations']})} });
              }
            }
          }
        }
      }
    }
    const protocols = doc.agent === undefined ? [] : object(doc.agent).protocols;
    if (Array.isArray(protocols)) for (const item of protocols) {
      const protocol = object(item);
      if (protocol.type === 'poppy') {
        const endpoint = httpsUrl(protocol.endpoint).href.replace(/\/$/, '');
        const resource = await serviceResource(endpoint);
        for (const [method, suffix] of [['POST',''],['GET','/{id}'],['GET','/{id}/messages'],['POST','/{id}/messages'],['POST','/{id}/close']] as const) routes.push({ method, template: endpoint + suffix, resource, channel: 'poppy' });
      }
    }
    let ucp: Company['ucp'];
    if (extensions.ucp) {
      let profileUrl = `${origin}/.well-known/ucp`;
      const platformUrl = httpsUrl(this.platformProfileUrl!).href;
      let business = await read(profileUrl);
      if (object(business.ucp).version !== '2026-08-25') {
        const alternatives = object(object(business.ucp).supported_versions);
        const target = httpsUrl(alternatives['2026-08-25']);
        requirePap(target.host.toLowerCase() === url.host.toLowerCase(), 'unsafe_destination');
        profileUrl = target.href; business = await read(profileUrl);
      }
      const platform = await read(platformUrl);
      const negotiated = negotiateUcp(business, platform, profileUrl, platformUrl, origin);
      ucp = negotiated.ucp;
      const previousRouteCount = routes.length;
      for (const route of negotiated.routes) {
        if (!isUcpAsk(route)) {
          routes.push({...route, resource:await serviceResource(ucp.endpoint)});
          continue;
        }
        try {
          routes.push({...route, resource:await serviceResource(ucp.commonEndpoint!)});
        } catch (error) {
          if (!(error instanceof PapError)) throw error;
          const {commonEndpoint: _, ...shopping} = ucp;
          ucp = {...shopping, capabilities:shopping.capabilities.filter(name => name !== ASK_CAPABILITY)};
        }
      }
      requirePap(routes.length > previousRouteCount, 'unsupported_profile');
    }
    requirePap(routes.length > 0 && routes.length <= 2048, 'unsupported_profile');
    const scopes = [...new Set([...(auth.scopes === undefined ? [] : Object.keys(object(auth.scopes))), ...discoveredScopes, ...advertisedScopes])];
    return { protocolVersion, extensions, ...(ucp ? {ucp} : {}), ref: id('cmp'), discoveryOrigin, domain: url.host.toLowerCase(), name: organization.name, companyId: issuer ?? origin, issuer,
      authDisabled: auth.disabled === true, authMode: issuer ? auth.disabled === true ? 'disabled' : 'account' : 'no_as', metadata,
      routes, scopes, metadataDigest: sha256Hex(JSON.stringify([discoveryOrigin,sources])), sources, expiresAt: this.clock() + 300000, generation: 1 };
  }
}

/** Bounded inline JSON schemas, including local $defs, are documentation rather than an execution permission. */
function publicBodySchema(operation:JsonObject,budget:number):Pick<Route,'bodySchema'|'bodySchemaUnavailable'> {
  if(operation.requestBody===undefined)return {};
  try{
    const body=object(operation.requestBody),content=object(body.content),json=object(content['application/json']),schema=json.schema;
    requirePap(typeof schema==='boolean'||schema!==null&&typeof schema==='object'&&!Array.isArray(schema),'unsupported_profile');
    const bytes=Buffer.byteLength(JSON.stringify(schema));requirePap(bytes<=32768&&bytes<=budget,'unsupported_profile');
    let nodes=0;
    const inspect=(value:unknown,depth=0):void=>{
      requirePap(depth<=24&&++nodes<=4096,'unsupported_profile');
      if(!value||typeof value!=='object')return;
      if(Array.isArray(value)){for(const item of value)inspect(item,depth+1);return;}
      const record=value as Record<string,unknown>;
      if(record.$ref!==undefined)requirePap(typeof record.$ref==='string'&&record.$ref.startsWith('#/$defs/'),'unsupported_profile');
      for(const child of Object.values(record))inspect(child,depth+1);
    };
    inspect(schema);return {bodySchema:schema};
  }catch{return {bodySchemaUnavailable:true};}
}
