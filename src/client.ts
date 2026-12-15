import { setTimeout as delay } from 'node:timers/promises';
import { isUcpAsk, supportsFrontviaConfirmation } from './ucp.js';
import { FRONTVIA_CONFIRMATION_HEADER, FRONTVIA_CONFIRMATION_VALUE } from './frontvia-checkout.js';
import { asCooldownKey, assertCooldownElapsed, cooldownError, recordCooldown, remainingCooldownMs, resourceCooldownKey, responseHeader } from './cooldown.js';
import { protocolFailure } from './auth-challenge.js';
import type { CredentialObservation } from './credential-history.js';
import { archiveCredentials } from './credential-history.js';
import { randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';
import { PapDiscovery } from './discovery.js';
import { PapError, requirePap, type PapAuthHint } from './errors.js';
import type { PapHostOptions, PapSigningLease } from './host.js';
import { PapStore } from './store.js';
import { DelegationAttemptFailure, newDelegation, thumbprint, verifyCompact } from './delegation.js';
import { findOperation, isOrderPdfRoute, matchesOperationSession, operationRef, retiredAnonymousAsk } from './product-operations.js';
import { POPPY_APPROVAL, approvalHeader, isOperationsRoute, type OperationChallenge } from './operations-approval.js';
import { SafeHttpsTransport } from './network.js';
import type { AuthTransaction, Company, Delegation, Grant, HttpResponse, HttpTransport, KeyRef, KeyScope, Operation, PapState, Session, Subject } from './types.js';
import { httpsUrl, htu, id, isPapLoopbackRedirect, jwtParts, matchedRoute, matchesNegotiatedSession, parseJson, scopeFor, sha256, waitForGuard } from './util.js';

function secureEqual(a: unknown, b: string): boolean {
  return typeof a === 'string' && Buffer.byteLength(a) === Buffer.byteLength(b) && timingSafeEqual(Buffer.from(a), Buffer.from(b));
}
const protectedHeaders = new Set(['authorization','dpop','poppy-session','poppy-version','poppy-extensions',POPPY_APPROVAL,'ucp-agent','signature','signature-input','content-digest','request-id','host','cookie','proxy-authorization','content-length','connection','transfer-encoding']);
interface WaitContext { pendingTransaction?: boolean; subjectRef: string; sessionRef?: string; accountSlot?: string; accountEpoch?: number; allowSignedOut?: boolean; grantRef?: string; grantGeneration?: number; transactionRef?: string }
interface AccountRequestControl { purpose?: 'token'|'revoke'|'par'; scopes: readonly string[]; accountEpoch?: number; sessionRef?: string; grantRef?: string; grantGeneration?: number; transactionRef?: string }
/** Same-process permission fence, never a wire input. */
export interface PapDispatchControl {
  signal?: AbortSignal;
  operationRef?: string;
  orderPdf?: boolean;
  assertAllowed?: (state: PapState) => void;
  /** Repeatable check of the consumed permit. Never request or consume another approval here. */
  assertConsent?: () => Promise<void>;
  /** Constructed from a checked server challenge inside the Host approval path. */
  operationsApproval?: OperationChallenge;
  /** A single owner decision never authorizes an automatic second business send. */
  singleOperation?: boolean;
  /** Business dispatch observations only; an attempted transport call is not proof of delivery. */
  observeBusiness?: (event: 'attempted' | 'response', status?: number) => void;
  /** Host-only in-memory response redaction set; never register this callback on a wire surface. */
  captureSecrets?: (values: readonly string[], credentials?: CredentialObservation) => void;
}
function authenticationError(code: string | undefined, hint?: PapAuthHint): PapError {
  if (code === 'insufficient_scope' || code === 'invalid_scope' || code === 'invalid_target' || code === 'invalid_client' || code === 'invalid_token' || code === 'invalid_dpop_proof' || code === 'unauthorized_client') return new PapError(code, undefined, hint);
  if (code === 'invalid_grant') return new PapError('reauthorization_required', undefined, hint);
  if (code === 'access_denied') return new PapError('permission_denied', undefined, hint);
  return new PapError('oauth_error', undefined, hint);
}
function sameBinding(subject: Subject, options: PapHostOptions): boolean {
  return JSON.stringify(subject.binding) === JSON.stringify(options.binding);
}

/** Host-only engine. UI receives safe summaries, never this object or signer capabilities. */
export class PapClient {
  readonly store: PapStore;
  private readonly discovery: PapDiscovery;
  private readonly clock: () => number;
  private closed = false;
  private readonly discoveryFlights = new Map<string, Promise<void>>();
  private readonly recentJtis = new Map<string, number>();
  private readonly cooldownWaiters = new Set<{ controller: AbortController; context: WaitContext }>();
  private readonly refreshFlights = new Map<string, Promise<void>>();
  private readonly abortedSessions = new Map<string, Set<AbortController>>();
  constructor(private readonly options: PapHostOptions, private readonly transport: HttpTransport) {
    requirePap(options.inlineCooldownWaitMs === undefined || Number.isInteger(options.inlineCooldownWaitMs) && options.inlineCooldownWaitMs >= 0 && options.inlineCooldownWaitMs <= 5000, 'permission_denied');
    this.clock = options.clock ?? (() => Date.now());
    this.store = new PapStore(options.stateRoot, options.secretStore, sha256(JSON.stringify(options.binding)));
    this.discovery = new PapDiscovery(transport, this.clock, options.ucpPlatformProfileUrl);
  }
  close(): void { this.closed = true; for (const waiter of this.cooldownWaiters) waiter.controller.abort(new PapError('disconnected')); for (const active of this.abortedSessions.values()) for (const controller of active) controller.abort(new PapError('disconnected')); this.options.identityHost.dispose?.(); }
  async recover(): Promise<void> { await this.store.recover(); }
  async resolvePapCompany(domain: string): Promise<{ companyRef: string; companyId: string; name: string; authMode: Company['authMode']; scopes: string[]; ucpCapabilities?: string[]; ucpFulfillmentParents?: string[] }> {
    const company = await this.discoverCompany(domain);
    return { companyRef: company.ref, companyId: company.companyId, name: company.name, authMode: company.authMode, scopes: company.scopes, ...(company.ucp ? {ucpCapabilities:company.ucp.capabilities, ucpFulfillmentParents:company.ucp.fulfillmentParents} : {}) };
  }
  private async discoverCompany(domain: string, expected?: Company): Promise<Company> {
    // Failed discovery never commits or erases a previous issuer.
    const discovered = await this.discovery.resolve(domain);
    return this.store.transaction(state => {
      if (expected) {
        const current = this.company(state, expected.ref);
        // An explicit discovery may have published a newer profile while this refresh was pending.
        if (current.generation !== expected.generation) return current;
        requirePap(discovered.domain === current.domain && discovered.companyId === current.companyId, 'namespace_changed');
      }
      const previous = expected ??
        Object.values(state.companies).find(x => x.domain === discovered.domain && x.companyId === discovered.companyId);
      if (previous) discovered.ref = previous.ref;
      discovered.generation = state.generation + 1;
      state.companies[discovered.ref] = discovered;
      return discovered;
    });
  }
  async getOrCreatePapUser(companyRef: string, mode: 'regular' | 'anonymous' = 'regular', agent = false): Promise<{ subjectRef: string }> {
    requirePap(mode === 'regular' || mode === 'anonymous', 'permission_denied');
    return this.store.transaction(state => {
      const company = this.company(state, companyRef);
      let subject = Object.values(state.subjects).find(x => x.companyRef === companyRef && x.companyId === company.companyId && sameBinding(x, this.options) && mode !== 'anonymous' && x.mode === mode && Boolean(x.agentId) === agent);
      if (!subject) {
        const sameUser = mode === 'regular' ? Object.values(state.subjects).find(x => x.companyId === company.companyId && sameBinding(x, this.options) && x.mode === 'regular') : undefined;
        subject = this.newSubject(state, company, mode, agent, sameUser?.userId);
      }
      return { subjectRef: subject.ref };
    });
  }
  private newSubject(state: PapState, company: Company, mode: Subject['mode'], agent: boolean, userId = id('usr')): Subject {
    const subject: Subject = { ref: id('subj'), companyRef: company.ref, companyId: company.companyId,
      binding: this.options.binding, mode, userId, ...(agent ? { agentId: id('agt') } : {}) };
    state.subjects[subject.ref] = subject;
    return subject;
  }
  private newSession(state: PapState, subject: Subject, accountSlot?: string): Session {
    requirePap(!accountSlot || subject.mode === 'regular', 'permission_denied');
    requirePap(subject.mode !== 'anonymous' || !Object.values(state.sessions).some(x => x.subjectRef === subject.ref), 'permission_denied');
    if (accountSlot) requirePap(Object.values(state.grants).some(x => this.sameUser(state, x.subjectRef, subject) && x.accountSlot === accountSlot && x.status === 'active'), 'reauthorization_required');
    const company = this.company(state, subject.companyRef);
    const session: Session = { protocolVersion: company.protocolVersion, extensions: structuredClone(company.extensions ?? {}), ref: id('sesref'), subjectRef: subject.ref, sid: id('ses'), generation: 1, connected: true, ...(accountSlot ? { accountSlot } : {}) };
    state.sessions[session.ref] = session;
    return session;
  }
  async openPapSession(subjectRef: string, accountSlot?: string): Promise<{ sessionRef: string }> {
    return this.store.transaction(state => ({ sessionRef: this.newSession(state, this.subject(state, subjectRef), accountSlot).ref }));
  }
  async reconnectPapSession(sessionRef: string, check: () => void): Promise<{ sessionRef: string }> {
    return this.store.transaction(state => {
      check();
      const previous = state.sessions[sessionRef];
      requirePap(previous, 'disconnected');
      const subject = this.subject(state, previous.subjectRef);
      const company = this.company(state, subject.companyRef);
      requirePap(subject.mode === 'regular' && !matchesNegotiatedSession(previous, company), 'permission_denied');
      const existing = Object.values(state.sessions).find(session => session.connected && session.subjectRef === subject.ref &&
        session.accountSlot === previous.accountSlot && matchesNegotiatedSession(session, company));
      return { sessionRef: (existing ?? this.newSession(state, subject, previous.accountSlot)).ref };
    });
  }
  /** An explicit owner approval for a fresh anonymous session. No prior identity or account authority is carried. */
  async restartAnonymousOperation(reference: string, previousSessionRef: string, check: () => void): Promise<{ operationRef: string; enabled: true }> {
    return this.store.transaction(state => {
      check();
      const product = state.product;
      const approval = product?.operations[reference];
      requirePap(product && approval && !product.disabled?.includes(reference), 'permission_denied');
      requirePap(approval.sessionRef === previousSessionRef, 'state_conflict');
      const previous = state.sessions[previousSessionRef];
      const { company, route } = findOperation(state, reference);
      let agent = true;
      if (!retiredAnonymousAsk(state, company, route, approval)) {
        requirePap(previous?.connected && !previous.accountSlot, 'disconnected');
        const subject = this.subject(state, previous.subjectRef);
        requirePap(subject.mode === 'anonymous' && subject.companyRef === company.ref && !approval.scopes.length &&
          !matchesOperationSession(previous, company, route), 'permission_denied');
        agent = Boolean(subject.agentId);
      }
      const replacement = this.newSession(state, this.newSubject(state, company, 'anonymous', agent));
      product.operations[reference] = { companyRef: company.ref, method: route.method, template: route.template,
        resource: route.resource, sessionRef: replacement.ref, scopes: [], generation: state.generation + 1 };
      return { operationRef: reference, enabled: true };
    });
  }
  private company(state: PapState, ref: string): Company {
    const company = state.companies[ref]; requirePap(company, 'discovery_failed');
    const latest = Object.values(state.companies).filter(x => x.domain === company.domain).sort((a,b) => b.generation - a.generation)[0];
    requirePap(!latest || latest.companyId === company.companyId, 'namespace_changed'); return company;
  }
  private subject(state: PapState, ref: string): Subject {
    const subject = state.subjects[ref]; requirePap(subject && sameBinding(subject, this.options), 'permission_denied');
    this.company(state, subject.companyRef); return subject;
  }
  private sameUser(state: PapState, subjectRef: string, expected: Subject): boolean {
    const subject = state.subjects[subjectRef];
    return Boolean(subject && sameBinding(subject, this.options) && subject.companyId === expected.companyId && subject.userId === expected.userId);
  }
  private assertAccountEpoch(state: PapState, subject: Subject, accountSlot: string, epoch: number): void {
    const slot = state.accountSlots[accountSlot];
    requirePap(slot && this.sameUser(state, slot.subjectRef, subject) && slot.epoch === epoch && !slot.signedOut, 'reauthorization_required');
  }
  private session(state: PapState, ref: string): Session {
    const session = state.sessions[ref]; requirePap(session?.connected, 'disconnected'); this.subject(state, session.subjectRef); return session;
  }
  private async ensureCompanyFresh(subjectRef: string, force = false): Promise<void> {
    const state = await this.store.read(); const subject = this.subject(state, subjectRef); const company = this.company(state, subject.companyRef);
    if (!force && company.expiresAt > this.clock()) return;
    const discoveryDomain=company.discoveryOrigin?new URL(company.discoveryOrigin).host:company.domain;
    const existing = this.discoveryFlights.get(company.ref); if (existing) return existing;
    const flight = this.discoverCompany(discoveryDomain, company).then(() => undefined);
    this.discoveryFlights.set(company.ref, flight);
    try { await flight; } finally { if (this.discoveryFlights.get(company.ref) === flight) this.discoveryFlights.delete(company.ref); }
  }
  private async lease(subject: Subject, purpose: 'pap_session' | 'pap_account', resource: string, destination?: string, requestedScopes: readonly string[] = [], signal?: AbortSignal): Promise<PapSigningLease> {
    requirePap(!this.closed, 'disconnected');
    const state = await this.store.read(signal); const company = this.company(state, subject.companyRef);
    requirePap(company.expiresAt > this.clock(), 'discovery_failed');
    const lease = await waitForGuard(signal, () => this.options.identityHost.acquire(subject.binding, company, purpose, resource, destination, requestedScopes));
    const identity = await waitForGuard(signal, () => lease.getOAuthClientIdentity());
    requirePap(identity.clientId === subject.binding.clientId, 'permission_denied');
    await waitForGuard(signal, () => lease.assertActive());
    return lease;
  }
  private assertWaitActive(state: PapState, context: WaitContext): void {
    requirePap(!this.closed, 'disconnected'); const subject = this.subject(state, context.subjectRef);
    if (context.sessionRef) { const session = this.session(state, context.sessionRef); requirePap(this.sameUser(state, session.subjectRef, subject), 'permission_denied'); if (context.accountSlot) requirePap(session.accountSlot === context.accountSlot, 'reauthorization_required'); }
    if (context.accountSlot && context.accountEpoch !== undefined) {
      const slot = state.accountSlots[context.accountSlot]; requirePap(slot && this.sameUser(state, slot.subjectRef, subject) && slot.epoch === context.accountEpoch && slot.signedOut === Boolean(context.allowSignedOut), 'reauthorization_required');
    }
    if (context.transactionRef) { const transaction = state.transactions[context.transactionRef]; requirePap(transaction?.status === (context.pendingTransaction ? 'pending' : 'exchanging') && transaction.expiresAt > this.clock() && transaction.accountSlot === context.accountSlot && transaction.accountEpoch === context.accountEpoch, 'reauthorization_required'); }
    if (context.grantRef) { const grant = state.grants[context.grantRef]; requirePap(grant && grant.generation === context.grantGeneration && grant.status === (context.allowSignedOut ? 'revocation_pending' : 'refreshing'), 'state_conflict'); }
  }
  // A pinned SDK request can reject a long wait before entering the main transaction.
  // Short waits and every actual dispatch still pass through the normal admission path.
  checkCooldown(state: PapState, key: string): bigint {
    const remaining = remainingCooldownMs(state, key, this.clock());
    if (remaining > BigInt(this.options.inlineCooldownWaitMs ?? 1500)) throw cooldownError(state, key, this.clock());
    return remaining;
  }
  private async awaitCooldown(key: string, context: WaitContext, includePending = false): Promise<void> {
    const controller = new AbortController(); const waiter = { controller, context }; this.cooldownWaiters.add(waiter);
    try {
      for (;;) {
        if (controller.signal.aborted) throw controller.signal.reason;
        const state = includePending ? await this.store.askSnapshot() : await this.store.read();
        this.assertWaitActive(state, context); const remaining = this.checkCooldown(state, key);
        if (remaining === 0n) return;
        try { await delay(Math.min(Number(remaining), 50), undefined, { signal: controller.signal }); }
        catch { if (controller.signal.aborted) throw controller.signal.reason; throw new PapError('disconnected'); }
      }
    } finally { this.cooldownWaiters.delete(waiter); }
  }
  async rotateDelegation(subjectRef: string): Promise<void> {
    const subject = this.subject(await this.store.read(), subjectRef);
    const lease = await this.lease(subject, 'pap_session', subject.companyId);
    await this.delegation(subject, lease, true);
  }
  private async delegation(subject: Subject, lease: PapSigningLease, force = false, assertAllowed?: (state: PapState) => void, signal?: AbortSignal): Promise<Delegation> {
    await this.cleanupRetirements(subject, lease, signal);
    // Reserve before creating a key: failure/retirement must never roll back the create operation id.
    const reservation = await this.store.transaction(state => {
      signal?.throwIfAborted(); this.subject(state, subject.ref); assertAllowed?.(state);
      const existing = state.delegations[subject.ref];
      if (!force && existing && existing.expiresAt > this.clock() + 30000) return { existing };
      requirePap(!Object.values(state.retirements).some(x => x.subjectRef === subject.ref), 'delegation_blocked');
      const current = state.delegationAttempts[subject.ref];
      const attempt = current?.status === 'reserved' ? current : { sequence: (current?.sequence ?? 0) + 1, status: 'reserved' as const };
      state.delegationAttempts[subject.ref] = attempt;
      return { attempt };
    }, signal);
    if (reservation.existing) { await this.cleanupRetirements(subject, lease, signal); return reservation.existing; }
    const attempt = reservation.attempt!;
    const result = await this.store.transaction(async state => {
      signal?.throwIfAborted(); this.subject(state, subject.ref); assertAllowed?.(state);
      const current = state.delegationAttempts[subject.ref];
      requirePap(current?.sequence === attempt.sequence, 'state_conflict');
      const existing = state.delegations[subject.ref];
      if (current.status === 'issued' && existing) return { delegation: existing };
      requirePap(current.status === 'reserved', 'delegation_blocked');
      try {
        const next = await newDelegation(subject, lease, (existing?.generation ?? 0) + 1, this.clock(), `pap-delegation/${subject.ref}/attempt-${attempt.sequence}`, signal);
        state.delegations[subject.ref] = next; current.status = 'issued';
        if (existing) state.retirements[existing.key.handle] = { subjectRef: subject.ref, key: existing.key };
        return { delegation: next };
      } catch (error) {
        if (error instanceof DelegationAttemptFailure) {
          current.status = 'failed';
          if (!error.retired) state.retirements[error.key.handle] = { subjectRef: subject.ref, key: error.key };
        }
        // Before a handle was returned, creation may have succeeded: preserve its operation id for recovery.
        // Commit the reservation or pending retirement even on interruption.
        // A cancelled renewal must never fall back to the old delegation.
        if (signal?.aborted) return { errorCode: (signal.reason as PapError).code };
        if (!force && existing && existing.expiresAt > this.clock()) {
          try { await waitForGuard(signal, () => lease.assertActive()); return { delegation: existing }; }
          catch (authorizationError) { return { errorCode: authorizationError instanceof PapError ? authorizationError.code : 'permission_denied' as const }; }
        }
        return { errorCode: error instanceof PapError || error instanceof DelegationAttemptFailure ? error.code : 'delegation_blocked' as const };
      }
    }, signal);
    if (result.errorCode) throw new PapError(result.errorCode);
    await this.cleanupRetirements(subject, lease, signal);
    return result.delegation!;
  }
  private async cleanupRetirements(subject: Subject, lease: PapSigningLease, signal?: AbortSignal): Promise<void> {
    const pending = Object.values((await this.store.read(signal)).retirements).filter(x => x.subjectRef === subject.ref);
    for (const item of pending) {
      try {
        await waitForGuard(signal, () => lease.retireTemporaryKey(item.key, scopeFor(subject)));
        await this.store.transaction(state => { delete state.retirements[item.key.handle]; });
      } catch { signal?.throwIfAborted(); /* Keep the durable retirement until recovery. */ }
    }
  }
  async dispatchPap(sessionRef: string, operation: Operation, control: PapDispatchControl = {}): Promise<HttpResponse> {
    // Freeze all caller inputs before any await, including the exact body and business idempotency key.
    const frozen = structuredClone(operation);
    const reference = control.operationRef;
    const orderPdf = control.orderPdf === true;
    const headers: Record<string,string> = {};
    for (const [name, value] of Object.entries(frozen.headers ?? {})) { requirePap(!protectedHeaders.has(name.toLowerCase()) && !/[\r\n]/.test(value), 'permission_denied'); headers[name.toLowerCase()] = value; }
    if (frozen.idempotencyKey !== undefined) { requirePap(/^[A-Za-z0-9._:-]{1,128}$/.test(frozen.idempotencyKey), 'permission_denied'); requirePap(!headers['idempotency-key'] || headers['idempotency-key'] === frozen.idempotencyKey, 'permission_denied'); headers['idempotency-key'] = frozen.idempotencyKey; }
    let retriedSession = false; let retriedToken = false; let retriedNonce = false;
    let accountContext: { slot: string; epoch: number } | undefined;
    for (;;) {
      requirePap(!control.signal?.aborted, 'disconnected');
      const initial = await this.store.read(); const initialSession = this.session(initial, sessionRef); const initialSubject = this.subject(initial, initialSession.subjectRef); const initialCompany = this.company(initial, initialSubject.companyRef);
      control.assertAllowed?.(initial);
      const initialMethod = (frozen.method ?? 'GET').toUpperCase(); const initialUrl = httpsUrl(frozen.url).href;
      const initialRoute = initialCompany.routes.find(route => route.method === initialMethod && matchedRoute(route.template, initialUrl)
        && (reference === undefined || operationRef(initialCompany, route) === reference)); requirePap(initialRoute, 'unsafe_destination');
      const waitContext: WaitContext = { subjectRef: initialSubject.ref, sessionRef, accountSlot: initialSession.accountSlot, accountEpoch: initialSession.accountSlot ? initial.accountSlots[initialSession.accountSlot]?.epoch : undefined };
      if (waitContext.accountSlot) { requirePap(waitContext.accountEpoch !== undefined, 'reauthorization_required'); accountContext ??= { slot: waitContext.accountSlot, epoch: waitContext.accountEpoch }; }
      // A pending Ask 429 still applies to this resource after discovery drops Common.
      await this.awaitCooldown(resourceCooldownKey(initialCompany.companyId, initialRoute.resource), waitContext, true);
      await this.ensureCompanyFresh(initialSession.subjectRef);
      const state = await this.store.read(); const session = this.session(state, sessionRef); const subject = this.subject(state, session.subjectRef); const company = this.company(state, subject.companyRef);
      const bound = reference !== undefined && state.product?.operations[reference]?.sessionRef === sessionRef;
      requirePap((company.protocolVersion === '0.4' || company.protocolVersion === '1.0') &&
        session.protocolVersion === company.protocolVersion, bound ? 'operation_reauthorization_required' : 'version_unsupported');
      const method = (frozen.method ?? 'GET').toUpperCase(); const url = httpsUrl(frozen.url).href;
      requirePap(/^[A-Z]+$/.test(method), 'unsafe_destination');
      const reserved = [...company.sources.map(x => x.url), company.metadata?.token_endpoint, company.metadata?.authorization_endpoint, company.metadata?.revocation_endpoint, company.metadata?.pushed_authorization_request_endpoint].filter((x): x is string => Boolean(x));
      requirePap(!reserved.some(value => htu(value) === htu(url)), 'unsafe_destination');
      const route = company.routes.find(x => x.method === method && matchedRoute(x.template, url)
        && (reference === undefined || operationRef(company, x) === reference)); requirePap(route, 'unsafe_destination');
      requirePap(!frozen.resource || frozen.resource === route.resource, 'unsafe_destination');
      if (control.operationsApproval) {
        requirePap(isOperationsRoute(company, route) && session.extensions?.operations === '3' &&
          control.assertConsent && control.singleOperation, 'permission_denied');
        requirePap(control.operationsApproval.expiresAt > this.clock(), 'identity_authorization_expired');
      }
      const publicAsk = isUcpAsk(route);
      if (publicAsk) requirePap(!session.accountSlot && !frozen.scopes?.length, 'permission_denied');
      if (publicAsk || route.channel === 'ucp' && (route.operationId === 'get_store_context' || route.operationId === 'list_orders')) {
        const keys = [...new URL(url).searchParams.keys()];
        requirePap(keys.length <= (route.parameters?.length ?? 0) &&
          new Set(keys).size === keys.length && keys.every(key => route.parameters?.some(parameter => parameter.name === key)),
          'unsafe_destination');
      }
      const checkoutConfirmation = headers[FRONTVIA_CONFIRMATION_HEADER];
      requirePap(checkoutConfirmation === undefined || (supportsFrontviaConfirmation(company, route)
        && FRONTVIA_CONFIRMATION_VALUE.test(checkoutConfirmation)), 'permission_denied');
      let grant = session.accountSlot ? Object.values(state.grants).find(x => this.sameUser(state, x.subjectRef, subject) && x.accountSlot === session.accountSlot && x.resource === route.resource && ['active','refreshing'].includes(x.status)) : undefined;
      if (session.accountSlot && !grant) {
        const shared = Object.values(state.grants).find(x => this.sameUser(state, x.subjectRef, subject) && x.accountSlot === session.accountSlot && ['active','refreshing'].includes(x.status));
        requirePap(shared?.refreshToken && !retriedToken, 'reauthorization_required');
        await this.refreshAccountGrant(shared.ref, sessionRef, route.resource); retriedToken = true; continue;
      }
      if (route.channel === 'ucp') requirePap(session.extensions?.ucp === '1' && company.ucp && this.options.ucpPlatformProfileUrl, 'unsupported_profile');
      if (!session.accountSlot) requirePap(!accountContext, 'reauthorization_required');
      if (grant) {
        this.assertAccountEpoch(state, subject, grant.accountSlot, grant.accountEpoch);
        requirePap(!accountContext || accountContext.slot === grant.accountSlot && accountContext.epoch === grant.accountEpoch, 'reauthorization_required');
        accountContext ??= { slot: grant.accountSlot, epoch: grant.accountEpoch };
        if (grant.status === 'refreshing') { await this.waitForRefresh(grant.ref, grant.accountEpoch, grant.generation); retriedToken = true; continue; }
        requirePap(subject.mode === 'regular' && grant.clientId === subject.binding.clientId && grant.issuer === company.issuer, 'permission_denied');
        requirePap((frozen.scopes ?? []).every(x => grant!.scope.includes(x)), 'insufficient_scope');
        if ((grant.expiresAt !== undefined && grant.expiresAt <= this.clock()) || grant.usableUntil <= this.clock()) {
          if (!retriedToken && grant.refreshToken) { await this.refreshAccountGrant(grant.ref, sessionRef); retriedToken = true; continue; }
          throw new PapError('reauthorization_required');
        }
      } else requirePap((frozen.scopes?.length ?? 0) === 0, 'reauthorization_required');
      const cooldownKey = resourceCooldownKey(company.companyId, route.resource);
      const assertActive = (current: PapState) => {
        requirePap(!control.signal?.aborted, 'disconnected');
        control.assertAllowed?.(current);
        this.assertWaitActive(current, waitContext);
      };
      const allowed = (current: PapState) => {
        assertActive(current);
        assertCooldownElapsed(current, cooldownKey, this.clock());
      };
      const controller = new AbortController();
      const cancel = () => controller.abort(new PapError('disconnected'));
      control.signal?.addEventListener('abort', cancel, { once: true });
      if (control.signal?.aborted) cancel();
      const active = this.abortedSessions.get(sessionRef) ?? new Set(); active.add(controller); this.abortedSessions.set(sessionRef, active);
      // Bound the Host preflight even before the transport owns an HTTPS slot.
      const timeout = this.transport instanceof SafeHttpsTransport
        ? setTimeout(() => controller.abort(new PapError('request_not_sent')), this.transport.timeoutMs) : undefined;
      const wait = <T>(guard: () => Promise<T>) => waitForGuard(controller.signal, guard);
      let response: HttpResponse;
      let businessAttempted = false;
      try {
        const lease = await this.lease(subject, 'pap_session', route.resource, url, [], controller.signal);
        const delegation = await this.delegation(subject, lease, false, allowed, controller.signal);
        let dpopLease: PapSigningLease | undefined;
        // Both a signature and an HTTPS handoff must recheck admission after
        // waiting on Host custody, including on every lock retry.
        const authorize = async (signal = controller.signal) => {
          const consent = control.assertConsent;
          if (consent) await waitForGuard(signal, consent);
          await waitForGuard(signal, async () => {
            try { await Promise.all([lease.assertActive(), dpopLease?.assertActive()]); }
            catch { throw new PapError('permission_denied'); }
          });
          if (consent) await waitForGuard(signal, consent);
        };
        const assertResource = (current: PapState) => {
          controller.signal.throwIfAborted();
          allowed(current);
          if (control.operationsApproval) requirePap(control.operationsApproval.expiresAt > this.clock(), 'identity_authorization_expired');
          const currentSession = this.session(current, sessionRef);
          requirePap(this.company(current, subject.companyRef).generation === company.generation &&
            currentSession.generation === session.generation &&
            current.delegations[subject.ref]?.generation === delegation.generation, 'state_conflict');
          if (grant) {
            this.assertAccountEpoch(current, subject, grant.accountSlot, grant.accountEpoch);
            const live = current.grants[grant.ref];
            requirePap(live?.generation === grant.generation && live.status === 'active', 'state_conflict');
          }
        };
        const signForResource = async (signer: PapSigningLease, key: KeyRef, scope: KeyScope,
                                       sign: (current: PapState) => Promise<string>) => {
          // A different route can share a resource but need a fresh Host key reference.
          // Restoration must finish before the last cooldown and permission checks.
          if (signer.prepareResourceKey) await wait(() => signer.prepareResourceKey!(scope, key));
          let signing!: Promise<string>;
          await this.store.resourceTransaction(controller.signal, admit => admit(current => {
            assertResource(current);
            signing = sign(current);
            // Never hold either lock while waiting on the signer.
            void signing.catch(() => {});
          }, authorize));
          return wait(() => signing);
        };
        const sessionScope = scopeFor(subject);
        const sessionJwt = await signForResource(lease, delegation.key, sessionScope,
          () => lease.signPapSessionRequest({ key: delegation.key, scope: sessionScope, delegation: delegation.compact, clientId: subject.binding.clientId, sid: session.sid, sub: subject.userId, agentId: subject.agentId, httpMethod: method, httpUri: url, accessToken: grant?.accessToken }));
        this.checkSessionJwt(sessionJwt, delegation, subject, session, method, url, grant?.accessToken);
        const sentHeaders: Record<string, string> = { ...headers, 'poppy-session': sessionJwt, 'poppy-version': session.protocolVersion };
        if (control.operationsApproval) sentHeaders[POPPY_APPROVAL] = approvalHeader(control.operationsApproval);
        const extensions = Object.entries(session.extensions ?? {}).sort(([a],[b]) => a.localeCompare(b));
        if (extensions.length) sentHeaders['poppy-extensions'] = extensions.map(([name,version]) => `${JSON.stringify(name)};v=${JSON.stringify(version)}`).join(', ');
        if (route.channel === 'ucp') {
          sentHeaders['ucp-agent'] = `profile=${JSON.stringify(company.ucp!.platformProfileUrl)}`;
          sentHeaders['request-id'] = randomUUID();
          if (!['GET','HEAD'].includes(method) && !route.operationId?.match(/^(search_catalog|lookup_catalog|get_product)$/)) requirePap(typeof frozen.idempotencyKey === 'string' && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(frozen.idempotencyKey), 'permission_denied');
        }
        if (grant) {
          if (route.channel === 'ucp') requirePap(grant.tokenType === 'Bearer', 'unsupported_profile');
          sentHeaders.authorization = `${grant.tokenType} ${grant.accessToken}`;
          if (grant.tokenType === 'DPoP') {
            requirePap(grant.dpopKey, 'credential_unavailable');
            dpopLease = await this.lease(subject, 'pap_account', grant.resource, url, grant.scope, controller.signal);
            try {
              const accountScope = scopeFor(subject, grant.accountSlot);
              sentHeaders.dpop = await signForResource(dpopLease, grant.dpopKey, accountScope, current => dpopLease!.signDpopProof({
                key: grant.dpopKey!, scope: accountScope, httpMethod: method, httpUri: url,
                accessToken: grant.accessToken, nonce: current.nonces[`resource:${new URL(url).origin}`],
              }));
            } catch (error) {
              if (error instanceof PapError && error.code === 'credential_unavailable') await this.store.transaction(current => { const item = current.grants[grant.ref]; if (item?.generation === grant.generation) { item.status = 'reauthorization_required'; item.generation++; } });
              throw error;
            }
          }
        }
        let pending: Promise<HttpResponse> | undefined;
        // This unlocked preflight can only reject. Revalidate the full local
        // binding under the main lock after DNS and the last Host checks.
        if (this.transport instanceof SafeHttpsTransport) {
          await authorize();
          assertResource(await wait(() => this.store.askSnapshot()));
        }
        const immediate = await this.store.resourceTransaction(controller.signal, async (admit, prepareAsk) => {
          let dispatched!: PapState;
          clearTimeout(timeout); // HTTPS now owns the deadline, including the final Host checks.
          const dispatch = (start: () => void, signal?: AbortSignal) => admit(current => {
            assertResource(current);
            control.captureSecrets?.([sessionJwt, sentHeaders.dpop, sentHeaders.authorization, grant?.accessToken, grant?.refreshToken, subject.userId, subject.agentId, session.sid].filter((value): value is string => Boolean(value)), grant ? { accessToken: grant.accessToken, refreshToken: grant.refreshToken, accessExpiresInMs: grant.expiresAt === undefined ? undefined : Math.max(0, grant.expiresAt - this.clock()) } : undefined);
            dispatched = current;
            control.observeBusiness?.('attempted');
            businessAttempted = true;
            start();
          }, authorize, signal);
          const request = { method, headers: sentHeaders, body: frozen.body, signal: controller.signal };
          if (publicAsk && this.transport instanceof SafeHttpsTransport) {
            // Release the main lock once HTTPS starts, before model inference.
            let started!: () => void;
            const barrier = new Promise<void>(resolve => { started = resolve; });
            const record = prepareAsk(cooldownKey);
            pending = this.transport.requestAsk(url, request, started, dispatch).then(async answer => {
              // Register the deadline when HTTPS sees the headers, even if the
              // dispatch transaction has not finished saving its own state.
              try {
                if (answer.status === 429) await record(answer, this.clock());
              } finally {
                control.observeBusiness?.('response',answer.status);
              }
              return answer;
            });
            await Promise.race([barrier, pending]);
            return;
          }
          let response: HttpResponse;
          if (this.transport instanceof SafeHttpsTransport) {
            response = orderPdf && method === 'GET' && isOrderPdfRoute(route)
              ? await this.transport.requestOrderPdf(url, request, dispatch)
              : await this.transport.request(url, request, dispatch);
          } else {
            let sent!: Promise<HttpResponse>;
            await dispatch(() => {
              sent = this.transport.request(url, request);
              void sent.catch(() => {});
            });
            response = await sent;
          }
          control.observeBusiness?.('response',response.status);
          if (response.status === 429) recordCooldown(dispatched, cooldownKey, response, this.clock());
          return response;
        });
        if (pending) {
          const answer = await pending;
          await lease.assertActive();
          const validateDelivery = (current: PapState) => {
            // A parallel 429 gates new dispatches, not a response already in flight.
            assertActive(current);
            requirePap(!controller.signal.aborted, 'disconnected');
            const live = this.session(current, sessionRef);
            // Rediscovery advances generation even when the signed destination and metadata are identical.
            const latest = this.company(current, subject.companyRef);
            requirePap(live.generation === session.generation && live.sid === session.sid &&
              live.subjectRef === subject.ref && !live.accountSlot &&
              latest.metadataDigest === company.metadataDigest && latest.protocolVersion === company.protocolVersion &&
              latest.routes.some(candidate => isUcpAsk(candidate) && operationRef(latest, candidate) === operationRef(company, route)) &&
              current.delegations[subject.ref]?.generation === delegation.generation, 'state_conflict');
            return answer;
          };
          if (answer.status === 429) {
            const current = await this.store.askSnapshot();
            validateDelivery(current);
            throw cooldownError(current, cooldownKey, this.clock());
          }
          response = await this.store.transaction(validateDelivery);
        } else {
          requirePap(immediate, 'request_uncertain');
          response = immediate;
        }
      } catch (error) { if (error instanceof PapError || !businessAttempted) throw error; throw new PapError('request_uncertain'); }
      finally { clearTimeout(timeout); control.signal?.removeEventListener('abort', cancel); active.delete(controller); if (active.size === 0) this.abortedSessions.delete(sessionRef); }
      if (response.status >= 300 && response.status < 400) throw new PapError('redirect_blocked');
      if (response.status === 429) { const limited = await this.store.read(); throw cooldownError(limited, cooldownKey, this.clock()); }
      const failure = protocolFailure(response, company, route.resource, grant?.tokenType, route.channel); const error = failure.code;
      if (error === 'version_unsupported') {
        if (response.status !== 400) throw new PapError('version_unsupported');
        // Refresh the public profile immediately, but leave rejected operations to the owner to reauthorize.
        try { await this.ensureCompanyFresh(subject.ref, true); }
        catch (failure) {
          if (failure instanceof PapError && failure.code === 'namespace_changed') {
            await this.store.transaction(current => {
              const cached = current.companies[company.ref];
              if (cached?.generation === company.generation) cached.expiresAt = 0;
            });
            throw failure;
          }
          throw new PapError('version_unsupported');
        }
        const current = await this.store.read();
        const updated = this.company(current, subject.companyRef);
        const stillBound = reference !== undefined && current.product?.operations[reference]?.sessionRef === sessionRef;
        throw new PapError(stillBound && updated.protocolVersion !== session.protocolVersion
          ? 'operation_reauthorization_required' : 'version_unsupported');
      }
      if (error === 'session_ended') {
        if (retriedSession) throw new PapError('session_ended'); retriedSession = true;
        await this.store.transaction(current => { const value = this.session(current, sessionRef); requirePap(value.generation === session.generation, 'state_conflict'); value.sid = id('ses'); value.generation++; });
        if (control.singleOperation) throw new PapError('session_ended');
        continue;
      }
      if (error === 'invalid_session') throw new PapError('invalid_session');
      if (grant && error === 'use_dpop_nonce' && responseHeader(response, 'dpop-nonce') && !retriedNonce) {
        retriedNonce = true; await this.saveNonce(`resource:${new URL(url).origin}`, responseHeader(response, 'dpop-nonce')!); if (!control.singleOperation && ['GET','HEAD','OPTIONS'].includes(method)) continue; throw authenticationError('invalid_dpop_proof', failure.hint);
      }
      if (grant && error === 'invalid_token') {
        if (!control.singleOperation && !retriedToken && grant.refreshToken && ['GET','HEAD','OPTIONS'].includes(method)) { retriedToken = true; await this.refreshAccountGrant(grant.ref, sessionRef); continue; }
        throw authenticationError('invalid_token', failure.hint);
      }
      if (error === 'insufficient_scope' || error === 'unauthorized_client' || failure.challenge) throw authenticationError(error, failure.hint);
      return response;
    }
  }
  private checkSessionJwt(jwt: string, delegation: Delegation, subject: Subject, session: Session, method: string, url: string, token?: string): void {
    const { header, payload } = jwtParts(jwt);
    requirePap(header.typ === 'poppy-session+jwt' && header.alg === 'ES256' && header.kid === delegation.key.thumbprint && header.poppy_dlg === delegation.compact && verifyCompact(jwt, delegation.key.public_jwk), 'delegation_blocked');
    requirePap(payload.iss === subject.binding.clientId && payload.aud === subject.companyId && payload.sid === session.sid && payload.sub === subject.userId && payload.agent_id === subject.agentId && payload.htm === method && payload.htu === htu(url), 'delegation_blocked');
    requirePap(Number.isSafeInteger(payload.iat) && Math.abs(Number(payload.iat) * 1000 - this.clock()) <= 10000 && typeof payload.jti === 'string' && payload.jti.length >= 16, 'delegation_blocked');
    requirePap(Object.keys(payload).every(key => ['iss','aud','sid','sub','agent_id','htm','htu','iat','jti','ath'].includes(key)), 'delegation_blocked');
    for (const [jti, expires] of this.recentJtis) if (expires < this.clock()) this.recentJtis.delete(jti);
    requirePap(!this.recentJtis.has(String(payload.jti)) && this.recentJtis.size < 8192, 'delegation_blocked');
    this.recentJtis.set(String(payload.jti), this.clock() + 120000);
    requirePap(token ? payload.ath === sha256(token) : !Object.hasOwn(payload, 'ath'), 'delegation_blocked');
  }
  private async saveNonce(target: string, nonce: string): Promise<void> {
    requirePap(nonce.length > 0 && nonce.length <= 1024 && !/[\r\n]/.test(nonce), 'oauth_error');
    await this.store.transaction(state => { state.nonces[target] = nonce; });
  }
  async startSignIn(subjectRef: string, input: { scopes: string[]; resource: string; redirectUri: string; callbackMode: 'handoff' | 'loopback'; method?: 'direct' | 'device'; accountSlot?: string }): Promise<{ transactionRef: string; authorizationUrl: string; accountSlot: string }> {
    requirePap(input.method === undefined || input.method === 'direct', 'unsupported_sign_in');
    await this.ensureCompanyFresh(subjectRef);
    const state = await this.store.read(); const subject = this.subject(state, subjectRef); const company = this.company(state, subject.companyRef);
    requirePap(subject.mode === 'regular' && company.issuer && company.metadata && !company.authDisabled, 'unsupported_sign_in');
    const metadata = company.metadata;
    requirePap(metadata.grant_types_supported.includes('authorization_code') && metadata.grant_types_supported.includes('refresh_token') && metadata.revocation_endpoint && metadata.authorization_endpoint && metadata.token_endpoint_auth_methods_supported?.includes('private_key_jwt') && metadata.code_challenge_methods_supported?.includes('S256'), 'unsupported_sign_in');
    requirePap(!metadata.dpop_signing_alg_values_supported?.length || metadata.dpop_signing_alg_values_supported.includes('ES256'), 'unsupported_sign_in');
    const retained = input.accountSlot ? Object.values(state.grants).filter(grant => this.sameUser(state, grant.subjectRef, subject) && grant.accountSlot === input.accountSlot && grant.status === 'active').flatMap(grant => grant.scope) : [];
    if (input.accountSlot) this.assertAccountEpoch(state, subject, input.accountSlot, state.accountSlots[input.accountSlot]?.epoch ?? -1);
    const scope = [...new Set([...retained,...input.scopes])].sort();
    requirePap(scope.length > 0 && scope.every(x => company.scopes.includes(x) && /^[\x21\x23-\x5b\x5d-\x7e]+$/.test(x)) && company.routes.some(x => x.resource === input.resource), 'insufficient_scope');
    const lease = await this.lease(subject, 'pap_account', input.resource, undefined, scope); const identity = await lease.getOAuthClientIdentity();
    const client = httpsUrl(subject.binding.clientId);
    const loopback = isPapLoopbackRedirect(input.redirectUri);
    requirePap(input.callbackMode === 'handoff' ? httpsUrl(input.redirectUri).hostname === client.hostname && this.options.callbackHandoff : loopback, 'unsupported_sign_in');
    requirePap(identity.redirectUris?.some(value => {
      if (value === input.redirectUri) return true;
      if (!loopback || !isPapLoopbackRedirect(value)) return false;
      const configured = new URL(value); configured.port = ''; const actual = new URL(input.redirectUri); actual.port = ''; return configured.href === actual.href;
    }), 'unsupported_sign_in');
    const tx: AuthTransaction = { ref: id('auth'), subjectRef, accountSlot: id('acct'), issuer: company.issuer, clientId: subject.binding.clientId, redirectUri: input.redirectUri, state: id('state'), verifier: randomBytes(32).toString('base64url'), resource: input.resource, scope, expiresAt: this.clock() + 600000, accountEpoch: 1, status: 'pending' };
    if (metadata.dpop_signing_alg_values_supported?.includes('ES256')) tx.dpopKey = await lease.createDpopKey(scopeFor(subject, tx.accountSlot), `pap-dpop/${tx.ref}`);
    await this.store.transaction(current => { this.subject(current, subjectRef); current.accountSlots[tx.accountSlot] = { subjectRef, epoch: tx.accountEpoch, signedOut: false }; current.transactions[tx.ref] = tx; });
    if (input.callbackMode === 'handoff') {
      const registered = await this.options.callbackHandoff!.register({ transactionId: tx.ref, issuer: tx.issuer, clientId: tx.clientId, redirectUri: tx.redirectUri, state: tx.state, expiresAt: tx.expiresAt });
      await this.store.transaction(current => { requirePap(current.transactions[tx.ref]?.status === 'pending', 'state_conflict'); current.transactions[tx.ref]!.callbackRef = registered.callbackRef; });
    }
    const authorize = httpsUrl(metadata.authorization_endpoint); const params = authorize.searchParams;
    for (const [key,value] of Object.entries({ response_type: 'code', client_id: tx.clientId, redirect_uri: tx.redirectUri, scope: scope.join(' '), state: tx.state, code_challenge: sha256(tx.verifier), code_challenge_method: 'S256', resource: tx.resource })) params.set(key,value);
    if (input.callbackMode === 'handoff') params.set('prompt', 'consent');
    if (metadata.pushed_authorization_request_endpoint) {
      requirePap(tx.dpopKey, 'unsupported_sign_in');
      const pushed = await this.tokenRequest(subject, company, tx.resource, tx.accountSlot, tx.dpopKey, Object.fromEntries(params), {purpose:'par',scopes:tx.scope,accountEpoch:tx.accountEpoch,transactionRef:tx.ref});
      const result = parseJson(pushed);
      requirePap(pushed.status === 201 && typeof result.request_uri === 'string' && result.request_uri.length > 0 && typeof result.expires_in === 'number' && result.expires_in > 0, 'oauth_error');
      authorize.search = ''; authorize.searchParams.set('client_id', tx.clientId); authorize.searchParams.set('request_uri', result.request_uri);
    } else requirePap(!metadata.require_pushed_authorization_requests, 'unsupported_sign_in');
    // This is user-only browser data. It must not be emitted to an LLM tool response.
    return { transactionRef: tx.ref, authorizationUrl: authorize.href, accountSlot: tx.accountSlot };
  }
  async collectSignIn(transactionRef: string): Promise<{ grantRef: string; accountSlot: string }> {
    const tx = (await this.store.read()).transactions[transactionRef]; requirePap(tx?.callbackRef && this.options.callbackHandoff, 'invalid_authorization_response');
    return this.completeSignIn(transactionRef, await this.options.callbackHandoff.collect(tx.callbackRef));
  }
  /** Called only by an authenticated Host callback listener or handoff, never an arbitrary model tool. */
  async completeSignIn(transactionRef: string, response: { state?: string; iss?: string; code?: string; error?: string }): Promise<{ grantRef: string; accountSlot: string }> {
    const tx = await this.store.transaction(state => {
      const tx = state.transactions[transactionRef]; requirePap(tx && tx.status === 'pending' && tx.expiresAt > this.clock(), 'invalid_authorization_response');
      const subject = this.subject(state, tx.subjectRef); this.assertAccountEpoch(state, subject, tx.accountSlot, tx.accountEpoch);
      requirePap(secureEqual(response.state, tx.state) && secureEqual(response.iss, tx.issuer), 'invalid_authorization_response');
      if (response.error) { tx.status = 'failed'; return { ...tx, status: 'failed' as const }; }
      requirePap(typeof response.code === 'string' && response.code.length > 0 && response.code.length <= 8192, 'invalid_authorization_response'); tx.status = 'exchanging'; tx.exchangeInFlight = true; return tx;
    });
    if (tx.status === 'failed') throw new PapError('oauth_error');
    const state = await this.store.read(); const subject = this.subject(state, tx.subjectRef); const company = this.company(state, subject.companyRef);
    try {
      const result = await this.tokenRequest(subject, company, tx.resource, tx.accountSlot, tx.dpopKey, { grant_type: 'authorization_code', code: response.code!, redirect_uri: tx.redirectUri, code_verifier: tx.verifier, resource: tx.resource }, { scopes: tx.scope, accountEpoch: tx.accountEpoch, transactionRef: tx.ref });
      const grant = this.parseGrant(result, tx, tx.dpopKey);
      requirePap(grant.refreshToken, 'oauth_error');
      const committed = await this.store.transaction(current => {
        archiveCredentials(current, [grant.accessToken,grant.refreshToken]);
        const subject = this.subject(current, tx.subjectRef); const active = current.transactions[tx.ref]; const slot = current.accountSlots[tx.accountSlot];
        const valid = active?.status === 'exchanging' && active.expiresAt > this.clock() && slot?.epoch === tx.accountEpoch && !slot.signedOut && this.sameUser(current, slot.subjectRef, subject);
        if (valid) current.grants[grant.ref] = grant;
        else current.grants[grant.ref] = { ...grant, accessToken: '', status: 'revocation_pending' };
        delete current.transactions[tx.ref]; return valid;
      });
      requirePap(committed, 'revocation_pending');
      return { grantRef: grant.ref, accountSlot: grant.accountSlot };
    } catch (error) {
      await this.store.transaction(current => {
        const active = current.transactions[tx.ref];
        if (active) { if (active.status !== 'cancelled') active.status = 'failed'; active.verifier = ''; active.exchangeInFlight = error instanceof PapError && error.code === 'request_uncertain'; }
      }); throw error;
    }
  }
  private parseGrant(response: HttpResponse, tx: Pick<AuthTransaction,'subjectRef'|'accountSlot'|'issuer'|'clientId'|'resource'|'scope'|'accountEpoch'>, dpopKey?: KeyRef, prior?: Grant): Grant {
    const body = parseJson(response);
    requirePap(response.status === 200 && body.error === undefined && typeof body.access_token === 'string' && body.access_token.length > 0 && body.access_token.length <= 65536 && !/[\r\n]/.test(body.access_token), 'oauth_error');
    requirePap(typeof body.token_type === 'string' && ['bearer','dpop'].includes(body.token_type.toLowerCase()), 'oauth_error');
    const type = body.token_type.toLowerCase() === 'dpop' ? 'DPoP' : 'Bearer'; requirePap(type !== 'DPoP' || dpopKey, 'credential_unavailable');
    requirePap(!prior || prior.tokenType !== 'DPoP' || type === 'DPoP', 'credential_unavailable');
    const scope = body.scope === undefined ? tx.scope : typeof body.scope === 'string' ? [...new Set(body.scope.split(' ').filter(Boolean))].sort() : [];
    requirePap(scope.length > 0 && scope.every(x => tx.scope.includes(x)), 'insufficient_scope');
    requirePap(body.expires_in === undefined || typeof body.expires_in === 'number' && Number.isFinite(body.expires_in) && body.expires_in > 0, 'oauth_error');
    requirePap(body.refresh_token === undefined || typeof body.refresh_token === 'string' && body.refresh_token.length > 0 && body.refresh_token.length <= 65536, 'oauth_error');
    const grant: Grant = { ref: prior?.ref ?? id('grant'), subjectRef: tx.subjectRef, accountSlot: tx.accountSlot, issuer: tx.issuer, clientId: tx.clientId, resource: tx.resource, scope,
      accessToken: body.access_token, refreshToken: body.refresh_token as string | undefined ?? prior?.refreshToken, tokenType: type, dpopKey,
      expiresAt: body.expires_in === undefined ? undefined : this.clock() + Number(body.expires_in) * 1000,
      usableUntil: this.clock() + 86400000, accountEpoch: tx.accountEpoch, generation: (prior?.generation ?? 0) + 1, status: 'active' };
    this.options.observeCredentials?.({ accessToken: grant.accessToken, refreshToken: grant.refreshToken, accessExpiresInMs: body.expires_in === undefined ? undefined : Number(body.expires_in) * 1000 });
    return grant;
  }
  private async tokenRequest(subject: Subject, company: Company, resource: string, accountSlot: string, key: KeyRef | undefined, fields: Record<string,string>, control: AccountRequestControl): Promise<HttpResponse> {
    requirePap(company.issuer, 'unsupported_sign_in'); const cooldownKey = asCooldownKey(company.companyId, company.issuer);
    const context: WaitContext = { pendingTransaction: control.purpose === 'par', subjectRef: subject.ref, sessionRef: control.sessionRef, accountSlot, accountEpoch: control.accountEpoch, allowSignedOut: control.purpose === 'revoke', grantRef: control.grantRef, grantGeneration: control.grantGeneration, transactionRef: control.transactionRef };
    let retriedNonce = false;
    for (;;) {
      await this.awaitCooldown(cooldownKey, context); await this.ensureCompanyFresh(subject.ref);
      const latest = await this.store.read(); const currentSubject = this.subject(latest, subject.ref); const currentCompany = this.company(latest, currentSubject.companyRef); this.assertWaitActive(latest, context);
      requirePap(currentCompany.issuer === company.issuer && currentCompany.routes.some(route => route.resource === resource), 'namespace_changed');
      if (control.purpose !== 'revoke') { const currentScopes = control.grantRef ? latest.grants[control.grantRef]?.scope : control.transactionRef ? latest.transactions[control.transactionRef]?.scope : undefined; requirePap(currentScopes && control.scopes.every(scope => currentScopes.includes(scope)), 'insufficient_scope'); }
      const target = control.purpose === 'revoke' ? currentCompany.metadata?.revocation_endpoint : control.purpose === 'par' ? currentCompany.metadata?.pushed_authorization_request_endpoint : currentCompany.metadata?.token_endpoint; requirePap(target, 'unsupported_sign_in'); httpsUrl(target);
      const lease = await this.lease(currentSubject, 'pap_account', resource, target, control.scopes);
      await this.store.transaction(state => { this.assertWaitActive(state, context); assertCooldownElapsed(state, cooldownKey, this.clock()); });
      const assertion = await lease.signOAuthClientAssertion(); const parts = jwtParts(assertion);
      requirePap(parts.payload.iss === subject.binding.clientId && parts.payload.sub === subject.binding.clientId && parts.payload.aud === company.issuer && typeof parts.payload.iat === 'number' && typeof parts.payload.exp === 'number' && parts.payload.exp > this.clock()/1000 && parts.payload.exp-parts.payload.iat <= 300, 'permission_denied');
      const body = new URLSearchParams({ ...fields, client_id: subject.binding.clientId, client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer', client_assertion: assertion }).toString();
      const headers: Record<string,string> = { 'content-type': 'application/x-www-form-urlencoded', accept: 'application/json' };
      if (key) {
        requirePap(key.purpose === 'pap_dpop' && thumbprint(key.public_jwk) === key.thumbprint, 'credential_unavailable');
        const nonce = await this.store.transaction(state => { this.assertWaitActive(state, context); assertCooldownElapsed(state, cooldownKey, this.clock()); return state.nonces[`authorization:${company.issuer}`]; });
        headers.dpop = await lease.signDpopProof({ key, scope: scopeFor(subject, accountSlot), httpMethod: 'POST', httpUri: target, nonce });
      }
      await lease.assertActive(); const signed = { body, headers };
      let sent: Promise<{ response: HttpResponse } | { error: PapError }> | undefined;
      await this.store.transaction(async state => {
        try { await lease.assertActive(); } catch { throw new PapError('permission_denied'); }
        this.assertWaitActive(state, context); assertCooldownElapsed(state, cooldownKey, this.clock());
        archiveCredentials(state, [fields.refresh_token, control.purpose === 'revoke' ? fields.token : undefined]);
        sent = this.transport.request(target, { method: 'POST', headers: signed.headers, body: signed.body }).then(
          response => ({ response }),
          error => ({ error: error instanceof PapError && error.code === 'request_not_sent' ? error : new PapError('request_uncertain') }),
        );
      });
      const outcome = await sent!;
      if ('error' in outcome) throw outcome.error;
      const result = outcome.response;
      if (control.purpose !== 'revoke' && result.status === 200) {
        const received = parseJson(result);
        const values = [received.access_token,received.refresh_token].filter((value): value is string => typeof value === 'string' && value.length > 0 && value.length <= 65536);
        if (values.length) await this.store.transaction(state => archiveCredentials(state,values));
      }
      if (result.status === 429) { await this.store.transaction(state => recordCooldown(state, cooldownKey, result, this.clock())); throw cooldownError(await this.store.read(), cooldownKey, this.clock()); }
      requirePap(result.status < 300 || result.status >= 400, 'redirect_blocked');
      const failure = protocolFailure(result, currentCompany, resource, key ? 'DPoP' : undefined);
      if (key && failure.code === 'use_dpop_nonce' && responseHeader(result,'dpop-nonce') && !retriedNonce) { retriedNonce = true; await this.saveNonce(`authorization:${company.issuer}`, responseHeader(result,'dpop-nonce')!); continue; }
      if (failure.code === 'invalid_grant' || failure.code === 'unauthorized_client' || failure.challenge) throw authenticationError(failure.code, failure.hint);
      return result;
    }
  }
  async refreshAccountGrant(grantRef: string, sessionRef?: string, resource?: string): Promise<void> {
    const prior = this.refreshFlights.get(grantRef);
    if (prior) {
      await prior;
      if (!resource || (await this.store.read()).grants[grantRef]?.resource === resource) return;
      return this.refreshAccountGrant(grantRef, sessionRef, resource);
    }
    const flight = this.refresh(grantRef, sessionRef, resource); this.refreshFlights.set(grantRef, flight);
    try { await flight; } finally { if (this.refreshFlights.get(grantRef) === flight) this.refreshFlights.delete(grantRef); }
  }
  private async waitForRefresh(grantRef: string, accountEpoch: number, refreshingGeneration: number, joinLocal = true): Promise<void> {
    const local = joinLocal ? this.refreshFlights.get(grantRef) : undefined;
    if (local) await local;
    for (let attempt = 0; attempt < 120; attempt++) {
      const state = await this.store.read(); const grant = state.grants[grantRef];
      requirePap(grant && grant.accountEpoch === accountEpoch, 'reauthorization_required');
      this.assertAccountEpoch(state, this.subject(state, grant.subjectRef), grant.accountSlot, accountEpoch);
      if (grant.status === 'active' && grant.generation > refreshingGeneration) { const subject = this.subject(state, grant.subjectRef); assertCooldownElapsed(state, asCooldownKey(subject.companyId, grant.issuer), this.clock()); return; }
      requirePap(grant.status === 'refreshing' && grant.generation === refreshingGeneration, 'reauthorization_required');
      await new Promise(resolve => setTimeout(resolve, 100));
    }
    throw new PapError('reauthorization_required');
  }
  private async refresh(grantRef: string, sessionRef?: string, resource?: string): Promise<void> {
    const claim = await this.store.transaction(state => {
      const grant = state.grants[grantRef]; requirePap(grant && grant.refreshToken, 'reauthorization_required');
      this.assertAccountEpoch(state, this.subject(state, grant.subjectRef), grant.accountSlot, grant.accountEpoch);
      if (grant.status === 'refreshing') return { waiting: grant };
      requirePap(grant.status === 'active', 'reauthorization_required');
      grant.status = 'refreshing'; grant.generation++; return { claimed: grant };
    });
    if (claim.waiting) {
      await this.waitForRefresh(grantRef, claim.waiting.accountEpoch, claim.waiting.generation, false);
      if (resource && (await this.store.read()).grants[grantRef]?.resource !== resource) return this.refresh(grantRef, sessionRef, resource);
      return;
    }
    const claimed = claim.claimed!;
    const state = await this.store.read(); const subject = this.subject(state, claimed.subjectRef); const company = this.company(state, subject.companyRef);
    try {
      const response = await this.tokenRequest(subject, company, resource ?? claimed.resource, claimed.accountSlot, claimed.dpopKey, { grant_type: 'refresh_token', refresh_token: claimed.refreshToken!, resource: resource ?? claimed.resource, scope: claimed.scope.join(' ') }, { scopes: claimed.scope, accountEpoch: claimed.accountEpoch, sessionRef, grantRef: claimed.ref, grantGeneration: claimed.generation });
      const next = this.parseGrant(response, {...claimed,resource:resource ?? claimed.resource}, claimed.dpopKey, claimed);
      const committed = await this.store.transaction(current => {
        archiveCredentials(current, [claimed.accessToken,claimed.refreshToken,next.accessToken,next.refreshToken]);
        const grant = current.grants[grantRef];
        if (grant?.generation === claimed.generation && grant.status === 'refreshing' && current.accountSlots[claimed.accountSlot]?.epoch === claimed.accountEpoch && !current.accountSlots[claimed.accountSlot]?.signedOut) { current.grants[grantRef] = next; return true; }
        if (grant && ['signed_out','revocation_pending'].includes(grant.status) && next.refreshToken) {
          const pending = { ...next, ref: id('pending_revoke'), accessToken: '', status: 'revocation_pending' as const };
          current.grants[pending.ref] = pending;
        }
        return false;
      });
      requirePap(committed, 'revocation_pending');
    } catch (error) {
      await this.store.transaction(current => {
        const grant = current.grants[grantRef];
        if (grant?.generation !== claimed.generation || grant.status !== 'refreshing') return;
        const code = error instanceof PapError ? error.code : undefined;
        if (code === 'request_uncertain') grant.status = 'uncertain';
        else if (code === 'request_not_sent' || code === 'rate_limited' || code === 'disconnected')
          grant.status = 'active';
        else grant.status = 'reauthorization_required';
        grant.generation++;
      });
      throw error;
    }
  }
  async signOutAccount(subjectRef: string, accountSlot: string): Promise<{ status: 'signed_out' | 'revocation_pending' }> {
    let refreshInFlight = false;
    const grants = await this.store.transaction(state => {
      const subject = this.subject(state, subjectRef);
      const slot = state.accountSlots[accountSlot];
      requirePap(!slot || this.sameUser(state, slot.subjectRef, subject), 'permission_denied');
      state.accountSlots[accountSlot] = { subjectRef, epoch: (slot?.epoch ?? 0) + 1, signedOut: true };
      for (const tx of Object.values(state.transactions)) if (this.sameUser(state, tx.subjectRef, subject) && tx.accountSlot === accountSlot) {
        if (tx.status === 'exchanging' || tx.exchangeInFlight) refreshInFlight = true;
        tx.status = 'cancelled'; tx.verifier = ''; delete tx.callbackRef;
      }
      const grants = Object.values(state.grants).filter(x => this.sameUser(state, x.subjectRef, subject) && x.accountSlot === accountSlot && x.status !== 'signed_out');
      for (const grant of grants) { archiveCredentials(state, [grant.accessToken,grant.refreshToken]); if (grant.status === 'refreshing') refreshInFlight = true; grant.status = grant.refreshToken ? 'revocation_pending' : 'signed_out'; grant.accessToken = ''; grant.generation++; }
      for (const session of Object.values(state.sessions)) if (this.sameUser(state, session.subjectRef, subject) && session.accountSlot === accountSlot) { delete session.accountSlot; session.generation++; }
      return grants;
    });
    for (const waiter of this.cooldownWaiters) if (waiter.context.accountSlot === accountSlot) waiter.controller.abort(new PapError('reauthorization_required'));
    let pending = refreshInFlight;
    for (const grant of grants) {
      if (!grant.refreshToken) continue;
      const state = await this.store.read(); const subject = this.subject(state, subjectRef); const company = this.company(state, subject.companyRef);
      try {
        requirePap(company.metadata?.revocation_endpoint, 'revocation_pending');
        const result = await this.tokenRequest(subject, company, grant.resource, grant.accountSlot, grant.dpopKey, { token: grant.refreshToken, token_type_hint: 'refresh_token' }, { purpose: 'revoke', scopes: grant.scope, accountEpoch: state.accountSlots[grant.accountSlot]!.epoch, grantRef: grant.ref, grantGeneration: grant.generation });
        requirePap(result.status === 200, 'revocation_pending');
        await this.store.transaction(current => { const item = current.grants[grant.ref]; if (item && item.generation === grant.generation && item.status === 'revocation_pending') { item.status = 'signed_out'; delete item.refreshToken; item.generation++; } });
      } catch { pending = true; }
    }
    return { status: pending ? 'revocation_pending' : 'signed_out' };
  }
  async disconnectPap(sessionRef: string): Promise<void> {
    for (const waiter of this.cooldownWaiters) if (waiter.context.sessionRef === sessionRef) waiter.controller.abort(new PapError('disconnected'));
    for (const controller of this.abortedSessions.get(sessionRef) ?? []) controller.abort(new PapError('disconnected'));
    const ended = await this.store.transaction(state => { const session = state.sessions[sessionRef]; requirePap(session, 'disconnected'); const subject = this.subject(state, session.subjectRef); session.connected = false; session.generation++; return { subject, delegation: state.delegations[subject.ref] }; });
    if (ended.subject.mode === 'anonymous') {
      try { if (ended.delegation) { const lease = await this.lease(ended.subject, 'pap_session', ended.subject.companyId); await lease.retireTemporaryKey(ended.delegation.key, scopeFor(ended.subject)); } }
      finally { await this.store.transaction(state => { delete state.subjects[ended.subject.ref]; delete state.delegations[ended.subject.ref]; delete state.delegationAttempts[ended.subject.ref]; for (const [key,value] of Object.entries(state.retirements)) if (value.subjectRef === ended.subject.ref) delete state.retirements[key]; }); }
    }
  }
  async getPapStatus(): Promise<{ companies: { companyRef: string; name: string; authMode: Company['authMode'] }[]; sessions: { sessionRef: string; connected: boolean; account: boolean }[]; accounts: { grantRef: string; status: Grant['status']; scopes: string[] }[]; supportedSignIn: ['direct'] }> {
    const state = await this.store.read();
    return { companies: Object.values(state.companies).map(x => ({ companyRef: x.ref, name: x.name, authMode: x.authMode })),
      sessions: Object.values(state.sessions).map(x => ({ sessionRef: x.ref, connected: x.connected, account: Boolean(x.accountSlot) })),
      accounts: Object.values(state.grants).map(x => ({ grantRef: x.ref, status: x.status, scopes: x.scope })), supportedSignIn: ['direct'] };
  }
}
