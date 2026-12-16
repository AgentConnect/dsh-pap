import { createCipheriv, createDecipheriv, createHmac, randomBytes } from 'node:crypto';
import { mkdirSync, readdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { mkdir, open, readFile, rename, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import lockfile from 'proper-lockfile';
import type { HostSecretStore } from './host.js';
import { recordCooldown } from './cooldown.js';
import type { HttpResponse, PapState } from './types.js';
import { PapError, requirePap } from './errors.js';
import { syncDirectory } from './file-secrets.js';
import { waitForGuard } from './util.js';
import { ensureCredentialVault } from './credential-history.js';
const empty = (): PapState => ({ schemaVersion: 1, generation: 0, companies: {}, subjects: {}, sessions: {}, delegations: {}, grants: {}, transactions: {}, nonces: {}, cooldowns: {}, retirements: {}, accountSlots: {}, delegationAttempts: {},credentialVault:{version:1,completeness:'complete',entries:{},blocked:false} });

const lockOptions = { stale: 30000, update: 5000, retries: { retries: 80, minTimeout: 10, maxTimeout: 100 } };

async function waitForLockRetry(failure: unknown, attempt: number, signal: AbortSignal) {
  const { retries, minTimeout, maxTimeout } = lockOptions.retries;
  if ((failure as NodeJS.ErrnoException).code !== 'ELOCKED' || attempt >= retries) throw failure;
  try { await delay(Math.min(maxTimeout, minTimeout * 2 ** attempt), undefined, { signal }); }
  catch (error) { signal.throwIfAborted(); throw error; }
}

type Retirement = PapState['retirements'][string];
type RecordAsk = (response: HttpResponse, receivedAt: number) => Promise<void>;
type PrepareAsk = (resource: string) => RecordAsk;
type AdmitResource = (start: (current: PapState) => void, authorize: (signal: AbortSignal) => Promise<void>, signal?: AbortSignal) => Promise<void>;
type FileKind = 'state' | 'ask-cooldowns' | 'ask-pending';

/** Encrypted, cross-process serialized transactions. The master key stays in Host secret storage. */
export class PapStore {
  private readonly path: string;
  private readonly askPath: string;
  private readonly pendingPath: string;
  constructor(readonly root: string, private readonly secrets: HostSecretStore, private readonly namespace: string) {
    this.path = join(root, 'pap-state.enc');
    this.askPath = join(root, 'pap-ask-cooldowns.enc');
    this.pendingPath = join(root, 'pap-ask-pending');
  }
  private async key(existing: boolean, signal?: AbortSignal): Promise<Buffer> {
    try {
      const read = () => existing ? this.secrets.getEncryptionKey(`pap/${this.namespace}`) : this.secrets.getOrCreateEncryptionKey(`pap/${this.namespace}`);
      const material = await waitForGuard(signal, read);
      requirePap(material, 'credential_unavailable');
      const key = Buffer.from(material);
      requirePap(key.length === 32, 'credential_unavailable'); return key;
    } catch { signal?.throwIfAborted(); throw new PapError('credential_unavailable'); }
  }
  private async bytes(path: string): Promise<Buffer | undefined> {
    try { return await readFile(path); }
    catch (error) { if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw new PapError('state_corrupt'); }
  }
  private decrypt(bytes: Buffer, key: Buffer, kind: FileKind) {
    try {
      requirePap(bytes.length > 33 && bytes.subarray(0, 5).toString() === 'PAP01', 'state_corrupt');
      const decipher = createDecipheriv('aes-256-gcm', key, bytes.subarray(5, 17));
      decipher.setAAD(Buffer.from(`pap-${kind}/1/${this.namespace}`));
      decipher.setAuthTag(bytes.subarray(17, 33));
      return JSON.parse(Buffer.concat([decipher.update(bytes.subarray(33)), decipher.final()]).toString());
    } catch { throw new PapError('state_corrupt'); }
  }
  private sealer(kind: FileKind, key: Buffer) {
    const iv = randomBytes(12); const cipher = createCipheriv('aes-256-gcm', key, iv);
    cipher.setAAD(Buffer.from(`pap-${kind}/1/${this.namespace}`));
    return (value: PapState | PapState['cooldowns']) => {
      const encrypted = Buffer.concat([cipher.update(JSON.stringify(value)), cipher.final()]);
      return Buffer.concat([Buffer.from('PAP01'), iv, cipher.getAuthTag(), encrypted]);
    };
  }
  private async save(kind: 'state' | 'ask-cooldowns', key: Buffer, value: PapState | PapState['cooldowns']) {
    const bytes = this.sealer(kind, key)(value);
    const temp = join(this.root, `.pap-${randomBytes(12).toString('hex')}.tmp`);
    try {
      const file = await open(temp, 'wx', 0o600);
      try { await file.writeFile(bytes); await file.sync(); } finally { await file.close(); }
      await rename(temp, kind === 'state' ? this.path : this.askPath);
      await syncDirectory(this.root);
    } finally { await rm(temp, { force: true }); }
  }
  private decodeState(bytes: Buffer, key: Buffer): PapState {
    try {
      const state: PapState = this.decrypt(bytes, key, 'state');
      requirePap(state.schemaVersion === 1 && Number.isSafeInteger(state.generation) && state.companies && state.subjects && state.sessions && state.delegations && state.grants && state.transactions && state.nonces && state.retirements, 'state_corrupt');
      // Additive migration of the first private candidate; closed slots stay closed.
      state.accountSlots ??= {}; state.delegationAttempts ??= {}; state.cooldowns ??= {};
      for (const grant of Object.values(state.grants)) {
        grant.accountEpoch ??= 1;
        const slot = state.accountSlots[grant.accountSlot] ??= { subjectRef: grant.subjectRef, epoch: grant.accountEpoch, signedOut: false };
        if (['signed_out','revocation_pending'].includes(grant.status)) slot.signedOut = true;
      }
      for (const tx of Object.values(state.transactions)) {
        tx.accountEpoch ??= 1;
        const slot = state.accountSlots[tx.accountSlot] ??= { subjectRef: tx.subjectRef, epoch: tx.accountEpoch, signedOut: false };
        if (slot.signedOut) { tx.status = 'cancelled'; tx.verifier = ''; delete tx.callbackRef; }
      }
      ensureCredentialVault(state);
      return state;
    } catch { throw new PapError('state_corrupt'); }
  }
  private merge(state: PapState, records: PapState['cooldowns']) {
    for (const [resource, record] of Object.entries(records)) {
      const current = state.cooldowns[resource];
      if (!current) state.cooldowns[resource] = record;
      else if (BigInt(record.notBeforeMs) > BigInt(current.notBeforeMs)) {
        state.cooldowns[resource] = { ...record, generation: Math.max(record.generation, current.generation + 1) };
      }
    }
  }
  private async mergeAskCooldowns(state: PapState, key: Buffer) {
    const bytes = await this.bytes(this.askPath);
    if (bytes) this.merge(state, this.decrypt(bytes, key, 'ask-cooldowns'));
  }
  private pendingKey(key: Buffer) {
    return createHmac('sha256', key).update(`pap-ask-pending/1/${this.namespace}`).digest();
  }
  // A one-use cipher survives dispatch, never the store key. Publish before
  // waiting for the key provider or the lock held by another process's handoff.
  private prepareAsk(key: Buffer, resource: string): RecordAsk {
    const derived = this.pendingKey(key);
    try {
      const seal = this.sealer('ask-pending', derived);
      return (response, at) => this.recordAskCooldown(resource, response, at, seal);
    } finally { derived.fill(0); }
  }
  private publishPending(bytes: Buffer) {
    mkdirSync(this.pendingPath, { recursive: true, mode: 0o700 });
    const path = join(this.pendingPath, randomBytes(16).toString('hex'));
    try {
      writeFileSync(path + '.tmp', bytes, { flag: 'wx', mode: 0o600 });
      renameSync(path + '.tmp', path + '.enc');
    } catch (error) { rmSync(path + '.tmp', { force: true }); throw error; }
  }
  // Scan only the pending directory at the final handoff, never the full store.
  // Failed or interrupted commits stay readable until a successful merge.
  private pendingFiles(): string[] {
    let names: string[];
    try { names = readdirSync(this.pendingPath); }
    catch (error) {
      if ((error as NodeJS.ErrnoException).code === 'ENOENT') return [];
      throw new PapError('state_corrupt');
    }
    return names.filter(name => name.endsWith('.enc')).map(name => join(this.pendingPath, name));
  }
  private mergePending(state: PapState, key: Buffer): string[] {
    const paths = this.pendingFiles();
    if (!paths.length) return paths;
    const derived = this.pendingKey(key);
    try {
      for (const path of paths) {
        let bytes: Buffer;
        try { bytes = readFileSync(path); }
        catch (error) {
          // An unlocked rejection snapshot reads the committed file next.
          if ((error as NodeJS.ErrnoException).code === 'ENOENT') continue;
          throw new PapError('state_corrupt');
        }
        this.merge(state, this.decrypt(bytes, derived, 'ask-pending'));
      }
      return paths;
    } finally { derived.fill(0); }
  }
  // Only for rejecting a request. Sending or delivering business data still requires the main lock.
  async askSnapshot(): Promise<PapState> {
    const key = await this.key(true);
    try {
      const bytes = await this.bytes(this.path);
      requirePap(bytes, 'state_corrupt');
      const state = this.decodeState(bytes, key);
      this.mergePending(state, key);
      await this.mergeAskCooldowns(state, key);
      return state;
    } finally { key.fill(0); }
  }
  // Never hold this lock during DNS or while waiting for a merchant response.
  // It orders 429 commits and the final handoff to HTTPS across processes.
  private lockAskCooldowns() {
    return lockfile.lock(this.askPath, { ...lockOptions, realpath: false });
  }
  private async recordAskCooldown(resource: string, response: HttpResponse, receivedAt: number,
                                  seal: (records: PapState['cooldowns']) => Buffer): Promise<void> {
    const state = empty();
    recordCooldown(state, resource, response, receivedAt);
    this.publishPending(seal(state.cooldowns));
    await this.commitCooldowns();
  }
  private async commitCooldowns() {
    const state = empty();
    const key = await this.key(true);
    try {
      const release = await this.lockAskCooldowns();
      try {
        await this.mergeAskCooldowns(state, key);
        const paths = this.mergePending(state, key);
        if (!paths.length) return;
        await this.save('ask-cooldowns', key, state.cooldowns);
        for (const path of paths) await rm(path, { force: true });
      } finally { await release(); }
    } finally { key.fill(0); }
  }
  // Host checks and DNS may suspend. Take both locks only when the caller is
  // ready to start a proof or hand a request to HTTPS, then read the live state.
  async resourceTransaction<T>(preflight: AbortSignal, run: (admit: AdmitResource, prepareAsk: PrepareAsk) => Promise<T>): Promise<T> {
    const key = await this.key(true, preflight);
    let release: (() => void) | undefined;
    let current: PapState | undefined;
    const admit: AdmitResource = async (start, authorize, signal = preflight) => {
      for (let attempt = 0; ; attempt++) {
        await authorize(signal);
        // A late Host result cannot take a lock after its caller timed out.
        signal.throwIfAborted();
        requirePap(!release, 'state_conflict');
        let unlock: () => void;
        try {
          release = lockfile.lockSync(this.root, { ...lockOptions, realpath: true, retries: 0 });
          unlock = lockfile.lockSync(this.askPath, { ...lockOptions, realpath: false, retries: 0 });
        } catch (error) {
          release?.(); release = undefined;
          await waitForLockRetry(error, attempt, signal);
          continue; // Neither lock is held. Discard the previous authorization.
        }
        try {
          let bytes: Buffer;
          try { bytes = readFileSync(this.path); } catch { throw new PapError('state_corrupt'); }
          current = this.decodeState(bytes, key);
          let committed: Buffer | undefined;
          try { committed = readFileSync(this.askPath); }
          catch (error) {
            if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw new PapError('state_corrupt');
          }
          if (committed) this.merge(current, this.decrypt(committed, key, 'ask-cooldowns'));
          this.mergePending(current, key);
          start(current);
          return;
        } finally { unlock(); }
      }
    };
    try {
      preflight.throwIfAborted();
      const result = await run(admit, resource => this.prepareAsk(key, resource));
      requirePap(current, 'state_conflict');
      current.generation++;
      await this.save('state', key, current);
      return result;
    } finally { key.fill(0); release?.(); }
  }
  // The Host cannot retire the same generation twice. A positive receipt
  // must survive cancellation before the next encrypted state write. The
  // opaque file name is an authenticator, never a handle or a signing key.
  private retirementReceipt(key: Buffer, item: Retirement) {
    const { handle, generation, thumbprint, purpose } = item.key;
    const tag = createHmac('sha256', key).update(JSON.stringify([
      'pap-retired/1', this.namespace, item.subjectRef, handle, generation, thumbprint, purpose,
    ])).digest('hex');
    return 'pap-retired-' + tag;
  }
  async retire(item: Retirement, retire: () => Promise<void>, signal?: AbortSignal) {
    const key = await this.key(true, signal);
    let name: string;
    try {
      // Authenticate the current key and pending entry before calling the Host.
      const bytes = await this.bytes(this.path);
      requirePap(bytes, 'state_corrupt');
      const live = this.decodeState(bytes, key).retirements[item.key.handle];
      name = this.retirementReceipt(key, item);
      if (!live || this.retirementReceipt(key, live) !== name) return;
    } finally { key.fill(0); }
    await waitForGuard(signal, async () => {
      await retire();
      // Only this local receipt can complete late. No state lock is held.
      writeFileSync(join(this.root, name), '', { flag: 'wx', mode: 0o600, flush: true });
      await syncDirectory(this.root);
    });
    // The next ordinary state transaction will consume the receipt.
  }
  private applyRetirements(state: PapState, key: Buffer, sweep: boolean) {
    if (!sweep && !Object.keys(state.retirements).length) return [];
    // Only files observed under this lock can be removed after the commit.
    // Concurrent acknowledgments arriving later survive for the next reader.
    const receipts = readdirSync(this.root, { withFileTypes: true })
      .filter(file => file.isFile() && /^pap-retired-[a-f0-9]{64}$/.test(file.name)).map(file => file.name);
    for (const [handle, item] of Object.entries(state.retirements)) {
      if (receipts.includes(this.retirementReceipt(key, item))) delete state.retirements[handle];
    }
    return receipts;
  }
  private async lockState(signal?: AbortSignal) {
    if (!signal) return lockfile.lock(this.root, { ...lockOptions, realpath: true });
    // The lock library's internal backoff is not cancellable. Never leave a
    // detached lock promise behind when a preflight ends during contention.
    for (let attempt = 0; ; attempt++) {
      signal.throwIfAborted();
      try { return await lockfile.lock(this.root, { ...lockOptions, realpath: true, retries: 0 }); }
      catch (error) { await waitForLockRetry(error, attempt, signal); }
    }
  }
  async transaction<T>(fn: (state: PapState, refreshCooldowns: () => Promise<void>, prepareAsk: PrepareAsk) => T | Promise<T>, signal?: AbortSignal, sweepRetirements = false): Promise<T> {
    signal?.throwIfAborted();
    await mkdir(this.root, { recursive: true, mode: 0o700 });
    const release = await this.lockState(signal);
    let key: Buffer | undefined;
    try {
      const bytes = await this.bytes(this.path);
      key = await this.key(bytes !== undefined, signal);
      const state = bytes ? this.decodeState(bytes, key) : empty();
      const receipts = this.applyRetirements(state, key, sweepRetirements);
      const refreshCooldowns = () => this.mergeAskCooldowns(state, key!);
      await refreshCooldowns();
      const result = await fn(state, refreshCooldowns, resource => this.prepareAsk(key!, resource));
      state.generation++;
      await this.save('state', key, state);
      // Failure to remove an already committed receipt cannot undo the transaction.
      for (const file of receipts) await rm(join(this.root, file), { force: true }).catch(() => {});
      return structuredClone(result);
    } finally { key?.fill(0); await release(); }
  }
  async read(signal?: AbortSignal): Promise<PapState> { return this.transaction(state => state, signal); }
  async recover(): Promise<void> {
    await this.transaction(state => {
      for (const grant of Object.values(state.grants)) if (grant.status === 'refreshing') { grant.status = 'uncertain'; grant.generation++; }
      for (const tx of Object.values(state.transactions)) if (tx.status === 'exchanging') tx.status = 'failed';
    }, undefined, true);
    // Fold interrupted writes into the canonical file even without a new 429.
    if (this.pendingFiles().length) await this.commitCooldowns();
  }
}
