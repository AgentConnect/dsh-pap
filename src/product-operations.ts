import { PapError, requirePap } from './errors.js';
import { httpsUrl, htu, matchesNegotiatedSession, sha256, sha256Hex } from './util.js';
import { isUcpAsk, isUcpRead, supportsFrontviaConfirmation } from './ucp.js';
import { FRONTVIA_CONFIRMATION_HEADER } from './frontvia-checkout.js';
import { strictJson } from './strict-json.js';
import { orderPdfMaxBytes } from './network.js';
import { isOperationsRoute } from './operations-approval.js';
import type { Company, HttpResponse, Operation, PapState, ProductOperationApproval, Route, Session } from './types.js';
import type { PapOperationRequest } from './product-api.js';

export function operationRef(company: Company, route: Route): string {
  return `op_${sha256(JSON.stringify([company.ref, route.method, route.template, route.resource, route.parameters ?? [], route.channel, ...(route.requiresConsent ? [true] : [])]))}`;
}
function supported(company: Company, route: Route): boolean {
  const reserved = [...company.sources.map(x => x.url), company.metadata?.token_endpoint, company.metadata?.authorization_endpoint, company.metadata?.revocation_endpoint, company.metadata?.pushed_authorization_request_endpoint].filter((value): value is string => Boolean(value));
  return route.channel !== 'mcp' && !reserved.some(value => htu(value) === htu(route.template.replace(/\{[^{}]+\}/g, '__parameter__')));
}
export function findOperation(state: PapState, reference: string): { company: Company; route: Route } {
  for (const company of Object.values(state.companies)) for (const route of company.routes) {
    if (operationRef(company, route) === reference && supported(company, route)) return { company, route };
  }
  throw new PapError('unsafe_destination');
}
// Resolve the same approval or implicit public session for discovery and dispatch.
export function operationSession(state: PapState, company: Company, approval?: ProductOperationApproval) {
  return approval ? state.sessions[approval.sessionRef] : Object.values(state.sessions).find(session =>
    session.connected && !session.accountSlot && state.subjects[session.subjectRef]?.companyRef === company.ref &&
    matchesNegotiatedSession(session, company));
}

function supportsAsk(session: Session, company: Company): boolean {
  return session.connected && !session.accountSlot && session.extensions?.ucp === '1' && matchesNegotiatedSession(session, company);
}

export function matchesOperationSession(session: Session, company: Company, route: Route): boolean {
  return isUcpAsk(route) ? supportsAsk(session, company) : session.protocolVersion === company.protocolVersion;
}

function askBinding(state: PapState, company: Company, reference: string, approval?: ProductOperationApproval) {
  if (!approval) return;
  const session = operationSession(state, company, approval);
  if (!session || !supportsAsk(session, company)) return;
  return sha256Hex(JSON.stringify([reference, session.ref, session.generation]));
}

// Disconnect erases the anonymous subject, but its approval must still block
// implicit dispatch until the owner explicitly chooses a fresh anonymous Ask.
export function retiredAnonymousAsk(state: PapState, company: Company, route: Route, approval: ProductOperationApproval): boolean {
  const old = state.sessions[approval.sessionRef];
  return isUcpAsk(route) && approval.companyRef === company.ref && !approval.scopes.length &&
    !!old && !old.connected && !old.accountSlot && !state.subjects[old.subjectRef];
}

export function publicOperations(state: PapState, enabledOnly = false, management = false, business = false): object[] {
  const entries: object[] = [];
  let schemaBytes=0;
  for (const company of Object.values(state.companies)) for (const route of company.routes) {
    if (!supported(company, route)) continue;
    const reference = operationRef(company, route); const approval = state.product?.operations[reference];
    const session = approval && state.sessions[approval.sessionRef];
    const retired = approval && retiredAnonymousAsk(state, company, route, approval);
    const needsReauthorization = Boolean(retired || (!session && isUcpAsk(route)) || (session && !matchesOperationSession(session, company, route)));
    if (enabledOnly && (!approval || needsReauthorization)) continue;
    const subject = session && state.subjects[session.subjectRef];
    let reauthorization: { scopes: string[]; sessionRef?: string; anonymousSessionRef?: string } | undefined;
    if (management && retired && session) {
      reauthorization = { scopes: [], anonymousSessionRef: session.ref };
    } else if (management && needsReauthorization && session && approval && subject?.companyRef === company.ref) {
      if (subject.mode === 'anonymous') {
        if (session.connected) reauthorization = { scopes: [], anonymousSessionRef: session.ref };
      } else {
        const replacement = Object.values(state.sessions).find(candidate => candidate.connected && candidate.subjectRef === session.subjectRef &&
          candidate.accountSlot === session.accountSlot && matchesNegotiatedSession(candidate, company));
        reauthorization = { scopes: approval.scopes, ...(replacement ? { sessionRef: replacement.ref } : {}) };
      }
    }
    const bytes=route.bodySchema===undefined?0:Buffer.byteLength(JSON.stringify(route.bodySchema));
    const includeSchema=route.bodySchema!==undefined&&bytes<=32768&&schemaBytes+bytes<=262144;
    if(includeSchema)schemaBytes+=bytes;
    const binding = business && isUcpAsk(route) && askBinding(state, company, reference, approval);
    entries.push({ ...(binding ? {askBinding:binding} : {}), operationRef: reference, companyRef: company.ref, method: route.method, channel: route.channel, path: new URL(route.template).pathname.replace(/%7b/gi, '{').replace(/%7d/gi, '}'),
      ...(route.operationId?{operationId:route.operationId}:{}),...(includeSchema?{bodySchema:route.bodySchema}:route.bodySchemaUnavailable||route.bodySchema!==undefined?{bodySchemaUnavailable:true}:{}),
      pathParameters: [...route.template.matchAll(/\{([A-Za-z0-9_.-]+)\}/g)].map(x => x[1]),
      queryParameters: (route.parameters ?? []).filter(x => x.in === 'query').map(x => ({ name: x.name, required: x.required })),
      enabled: Boolean(approval) && !needsReauthorization, account: Boolean(session?.accountSlot),
      ...(needsReauthorization ? { unavailableReason: 'operation_reauthorization_required' } : {}),
      ...(reauthorization ? { reauthorization } : {}),
      requiresApproval: !isUcpRead(route) && (!['GET','HEAD'].includes(route.method) || Boolean(route.requiresConsent)),
      ...(isOperationsRoute(company, route) ? { approvalProtocol: 'pap-operations-v3' } : {}),
      blocked: state.product?.disabled?.includes(reference) ?? false });
  }
  return entries;
}
export function assertApproval(state: PapState, reference: string, expected: ProductOperationApproval): void {
  const current = state.product?.operations[reference];
  requirePap(current && JSON.stringify(current) === JSON.stringify(expected), 'permission_denied');
  const { company, route } = findOperation(state, reference);
  requirePap(company.ref === current.companyRef && route.method === current.method && route.template === current.template && route.resource === current.resource, 'permission_denied');
  const session = state.sessions[current.sessionRef]; const subject = session && state.subjects[session.subjectRef];
  requirePap(session && subject?.companyRef === company.ref, 'disconnected');
  requirePap(matchesOperationSession(session, company, route), 'operation_reauthorization_required');
  requirePap(session.connected, 'disconnected');
}
export function prepareOperation(state: PapState, input: PapOperationRequest): { operation: Operation; approval: ProductOperationApproval } {
  const approval = state.product?.operations[input.operationRef]; requirePap(approval, 'permission_denied');
  assertApproval(state, input.operationRef, approval);
  return prepareDiscoveredOperation(state, input, approval);
}
/** Exact transient approval from the Host consent path; never persists a route permission. */
export function prepareDiscoveredOperation(state: PapState, input: PapOperationRequest, approval: ProductOperationApproval): { operation: Operation; approval: ProductOperationApproval } {
  const { company, route } = findOperation(state, input.operationRef);
  if (input.expectedAskDiscoveryGeneration !== undefined) {
    requirePap(input.expectedAskBinding && input.expectedAskDiscoveryGeneration === company.generation, 'state_conflict');
  }
  if (input.expectedAskBinding !== undefined) {
    requirePap(isUcpAsk(route) && input.expectedAskBinding === askBinding(state, company, input.operationRef, approval), 'state_conflict');
  }
  const confirmation = input.checkoutConfirmation;
  requirePap(confirmation === undefined || supportsFrontviaConfirmation(company, route), 'permission_denied');
  const pathNames = [...route.template.matchAll(/\{([A-Za-z0-9_.-]+)\}/g)].map(x => x[1]!);
  const path = input.path ?? {}; const query = input.query ?? {};
  requirePap(Object.keys(path).every(key => pathNames.includes(key)) && pathNames.every(key => typeof path[key] === 'string'), 'unsafe_destination');
  let destination = route.template.replace(/\{([A-Za-z0-9_.-]+)\}/g, (_all, key: string) => {
    const value = path[key]!;
    requirePap(value.length > 0 && value !== '.' && value !== '..' && !/[\/%\\\x00-\x20\x7f]/.test(value), 'unsafe_destination');
    return encodeURIComponent(value);
  });
  requirePap(!/[{}]/.test(destination), 'unsupported_profile');
  const url = httpsUrl(destination);
  requirePap(!url.search, 'unsafe_destination');
  const allowedQuery = (route.parameters ?? []).filter(x => x.in === 'query');
  requirePap(Object.keys(query).every(key => allowedQuery.some(x => x.name === key)) && allowedQuery.filter(x => x.required).every(x => query[x.name] !== undefined), 'unsafe_destination');
  for (const [key, value] of Object.entries(query)) { requirePap(!/[\x00-\x1f\x7f]/.test(value), 'unsafe_destination'); url.searchParams.set(key, value); }
  requirePap(url.href.length <= 8192, 'unsafe_destination');
  const body = input.body === undefined ? undefined : JSON.stringify(input.body);
  requirePap(body === undefined || ['POST','PUT','PATCH','DELETE'].includes(route.method) && Buffer.byteLength(body) <= 65536, 'permission_denied');
  const headers: Record<string, string> = {};
  if (body !== undefined) headers['content-type'] = 'application/json';
  if (input.ifMatch !== undefined) headers['if-match'] = input.ifMatch;
  if (confirmation !== undefined) headers[FRONTVIA_CONFIRMATION_HEADER] = confirmation;
  return { approval: structuredClone(approval), operation: { url: url.href, method: route.method, resource: route.resource, scopes: [...approval.scopes],
    ...(input.idempotencyKey === undefined ? {} : { idempotencyKey: input.idempotencyKey }),
    ...(body === undefined ? {} : { body }),
    ...(Object.keys(headers).length ? { headers } : {}) } };
}

const privateFields = /^(?:token|access[_-]?token|refresh[_-]?token|id[_-]?token|authorization|proxy[_-]?authorization|dpop|poppy[_-]?(?:session|approval)|private[_-]?key|client[_-]?secret|client[_-]?assertion|code[_-]?verifier|claim[_-]?secret|callbackRef)$/i;
export function privateValues(state: PapState, includeOAuthState = true): string[] {
  const values: (string | undefined)[] = [];
  for (const grant of Object.values(state.grants)) values.push(grant.accessToken, grant.refreshToken, grant.dpopKey?.handle);
  for (const subject of Object.values(state.subjects)) values.push(subject.userId, subject.agentId);
  for (const session of Object.values(state.sessions)) values.push(session.sid);
  for (const delegation of Object.values(state.delegations)) values.push(delegation.compact, delegation.key.handle);
  for (const tx of Object.values(state.transactions)) {
    values.push(includeOAuthState ? tx.state : undefined, tx.verifier, tx.callbackRef, tx.dpopKey?.handle);
    if (tx.callbackRef) try { const claim = JSON.parse(tx.callbackRef); if (typeof claim.claimSecret === 'string') values.push(claim.claimSecret); } catch { /* No cleartext fallback for an unknown callback reference. */ }
  }
  return [...new Set(values.filter((value): value is string => typeof value === 'string' && value.length > 0))];
}
export function sanitizePublicValue(value: unknown, secrets: readonly string[]): unknown { return redact(value,secrets); }
/** Angle-bracket documentation placeholders are invalid bearer credential lexemes. */
function credentialShape(text: string, markdown: boolean): boolean {
  if (/eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/.test(text)) return true;
  for (const match of text.matchAll(/(?:^|\s)(Bearer|DPoP)\s+(\S+)/g)) {
    const value = match[2]!;
    if (/^<[A-Za-z_][A-Za-z0-9_.-]{0,63}>$/.test(value)) continue;
    if (markdown && match[1] === 'Bearer') {
      // Only explicit documentation placeholders may occur in header examples.
      if (/^(?:\{[a-z_]+\}`?|BASE64URL_TICKET|ticket\|)$/.test(value)) continue;
      const before = text.slice(Math.max(0, match.index - 32), match.index);
      const phrase = text.slice(match.index + match[0].length - value.length);
      if (!/authorization:\s*$/i.test(before) &&
          /^(?:\p{Script=Han}|(?:Access Token|tokens?|Ticket|download request|reception or distribution)(?=$|[\s,;，。；]|\.(?:\s|$)))/u.test(phrase)) continue;
    }
    return true;
  }
  return false;
}
/** Only business JSON crosses the tool boundary. Protocol headers and credential-shaped fields do not. */
function redact(value: unknown, secrets: readonly string[], depth = 0, markdown = false): unknown {
  requirePap(depth <= 32, 'unsupported_profile');
  const sensitive = (text: string) => secrets.some(secret => text.includes(secret)) || credentialShape(text, markdown);
  if (typeof value === 'string' && sensitive(value)) return '[redacted]';
  if (Array.isArray(value)) return value.map(item => redact(item, secrets, depth + 1));
  if (value && typeof value === 'object') {
    const document = (value as Record<string, unknown>).contentType === 'text/markdown';
    return Object.fromEntries(Object.entries(value).map(([key, item]) => [
      sensitive(key) ? '[redacted]' : key,
      privateFields.test(key) ? '[redacted]' : redact(item, secrets, depth + 1, document && key === 'content' && typeof item === 'string'),
    ]));
  }
  return value;
}
export function publicResponse(response: HttpResponse, secrets: readonly string[] = [], maxBytes = 65536): object {
  requirePap(Number.isSafeInteger(maxBytes) && maxBytes >= 65536 && maxBytes <= 8*1024*1024, 'unsupported_profile');
  const type = response.headers['content-type']?.split(';')[0]?.trim().toLowerCase();
  if (type !== 'application/json' && type !== 'application/problem+json') return { status: response.status, bodyAvailable: false };
  try { return { status: response.status, ...(typeof response.headers.etag === 'string' && response.headers.etag.length <= 256 && !secrets.some(secret => secret.length > 0 && response.headers.etag!.includes(secret)) && /^(?:"[A-Za-z0-9._:-]+"|[A-Za-z0-9._:-]+)$/.test(response.headers.etag) ? {etag:response.headers.etag} : {}), body: redact(strictJson(response.body, maxBytes), secrets) }; }
  catch { return { status: response.status, bodyAvailable: false }; }
}

export function isOrderPdfRoute(route: Route): boolean {
  return route.channel === 'openapi' && route.method === 'GET' && route.operationId === 'commerce.orders.file' &&
    new URL(route.template).pathname.replace(/%7b/gi, '{').replace(/%7d/gi, '}') ===
      '/commerce/v1/stores/{store_id}/orders/{order_id}/lines/{line_id}/files/{sha256}';
}

/** Only an installed business UI can request an immutable order PDF by its exact digest. */
export function orderPdf(response: HttpResponse, route: Route, path: Record<string, string> | undefined, secrets: string[]) {
  requirePap(isOrderPdfRoute(route), 'permission_denied');
  const bytes = Buffer.from(response.body);
  requirePap(response.status === 200 && response.headers['content-type']?.split(';')[0] === 'application/pdf' &&
    bytes.length <= orderPdfMaxBytes && bytes.subarray(0, 5).toString('ascii') === '%PDF-' &&
    /^[a-f0-9]{64}$/.test(path?.sha256 ?? '') && sha256Hex(bytes) === path?.sha256 &&
    response.headers['x-frontvia-sha256'] === path.sha256 && !secrets.some(secret => secret && bytes.includes(Buffer.from(secret))), 'permission_denied');
  return { status: 200, body: { bytes_base64: bytes.toString('base64'), sha256: path.sha256 } };
}
