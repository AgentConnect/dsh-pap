import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import { mkdir, open, readFile, rename, rm } from 'node:fs/promises';
import { join } from 'node:path';
import lockfile from 'proper-lockfile';
import type { HostSecretStore } from './host.js';
import { recordCooldown } from './cooldown.js';
import type { HttpResponse, PapState } from './types.js';
import { PapError, requirePap } from './errors.js';
import { syncDirectory } from './file-secrets.js';
import { ensureCredentialVault } from './credential-history.js';
const empty = (): PapState => ({ schemaVersion: 1, generation: 0, companies: {}, subjects: {}, sessions: {}, delegations: {}, grants: {}, transactions: {}, nonces: {}, cooldowns: {}, retirements: {}, accountSlots: {}, delegationAttempts: {},credentialVault:{version:1,completeness:'complete',entries:{},blocked:false} });

const lockOptions = { stale: 30000, update: 5000, retries: { retries: 80, minTimeout: 10, maxTimeout: 100 } };

/** Encrypted, cross-process serialized transactions. The master key stays in Host secret storage. */
export class PapStore {
  private readonly path: string;
  private readonly askPath: string;
  private readonly pendingAskCooldowns = new Set<(state: PapState) => void>();
  constructor(readonly root: string, private readonly secrets: HostSecretStore, private readonly namespace: string) {
    this.path = join(root, 'pap-state.enc');
    this.askPath = join(root, 'pap-ask-cooldowns.enc');
  }
  private async key(existing: boolean): Promise<Buffer> {
    try {
      const material = existing ? await this.secrets.getEncryptionKey(`pap/${this.namespace}`) : await this.secrets.getOrCreateEncryptionKey(`pap/${this.namespace}`);
      requirePap(material, 'credential_unavailable');
      const key = Buffer.from(material);
      requirePap(key.length === 32, 'credential_unavailable'); return key;
    } catch { throw new PapError('credential_unavailable'); }
  }
  private async bytes(path: string): Promise<Buffer | undefined> {
    try { return await readFile(path); }
    catch (error) { if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw new PapError('state_corrupt'); }
  }
  private decrypt(bytes: Buffer, key: Buffer, kind: 'state' | 'ask-cooldowns') {
    try {
      requirePap(bytes.length > 33 && bytes.subarray(0, 5).toString() === 'PAP01', 'state_corrupt');
      const decipher = createDecipheriv('aes-256-gcm', key, bytes.subarray(5, 17));
      decipher.setAAD(Buffer.from(`pap-${kind}/1/${this.namespace}`));
      decipher.setAuthTag(bytes.subarray(17, 33));
      return JSON.parse(Buffer.concat([decipher.update(bytes.subarray(33)), decipher.final()]).toString());
    } catch { throw new PapError('state_corrupt'); }
  }
  private async save(kind: 'state' | 'ask-cooldowns', key: Buffer, value: PapState | PapState['cooldowns']) {
    const iv = randomBytes(12); const cipher = createCipheriv('aes-256-gcm', key, iv);
    cipher.setAAD(Buffer.from(`pap-${kind}/1/${this.namespace}`));
    const encrypted = Buffer.concat([cipher.update(JSON.stringify(value)), cipher.final()]);
    const temp = join(this.root, `.pap-${randomBytes(12).toString('hex')}.tmp`);
    try {
      const file = await open(temp, 'wx', 0o600);
      try { await file.writeFile(Buffer.concat([Buffer.from('PAP01'), iv, cipher.getAuthTag(), encrypted])); await file.sync(); } finally { await file.close(); }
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
  private async mergeAskCooldowns(state: PapState, key: Buffer) {
    const bytes = await this.bytes(this.askPath);
    if (!bytes) return;
    const records: PapState['cooldowns'] = this.decrypt(bytes, key, 'ask-cooldowns');
    for (const [resource, record] of Object.entries(records)) {
      const current = state.cooldowns[resource];
      if (!current || BigInt(record.notBeforeMs) > BigInt(current.notBeforeMs)) state.cooldowns[resource] = record;
    }
  }
  // Only for rejecting a request. Sending or delivering business data still requires the main lock.
  async askSnapshot(): Promise<PapState> {
    const key = await this.key(true);
    try {
      const bytes = await this.bytes(this.path);
      requirePap(bytes, 'state_corrupt');
      const state = this.decodeState(bytes, key);
      await this.mergeAskCooldowns(state, key);
      return state;
    } finally { key.fill(0); }
  }
  // Never hold this lock during DNS or while waiting for a merchant response.
  // It orders 429 commits and the final handoff to HTTPS across processes.
  private lockAskCooldowns() {
    return lockfile.lock(this.askPath, { ...lockOptions, realpath: false });
  }
  async recordAskCooldown(resource: string, response: HttpResponse, receivedAt: number): Promise<void> {
    // Order this write before any asynchronous key retrieval. A local handoff
    // may already own the lock and still be reading the previous file.
    const apply = (state: PapState) => recordCooldown(state, resource, response, receivedAt);
    this.pendingAskCooldowns.add(apply);
    try {
      const release = await this.lockAskCooldowns();
      let key: Buffer | undefined;
      try {
        key = await this.key(true);
        const state = empty();
        await this.mergeAskCooldowns(state, key);
        apply(state);
        await this.save('ask-cooldowns', key, state.cooldowns);
      } finally { key?.fill(0); await release(); }
    } finally { this.pendingAskCooldowns.delete(apply); }
  }
  async transaction<T>(fn: (state: PapState, refreshCooldowns: (dispatch?: () => void) => Promise<void>) => T | Promise<T>): Promise<T> {
    await mkdir(this.root, { recursive: true, mode: 0o700 });
    const release = await lockfile.lock(this.root, { ...lockOptions, realpath: true });
    let key: Buffer | undefined;
    try {
      const bytes = await this.bytes(this.path);
      key = await this.key(bytes !== undefined);
      const state = bytes ? this.decodeState(bytes, key) : empty();
      const refreshCooldowns = async (dispatch?: () => void) => {
        if (!dispatch) return this.mergeAskCooldowns(state, key!);
        const unlock = await this.lockAskCooldowns();
        try {
          await this.mergeAskCooldowns(state, key!);
          // No await between observing pending response headers and HTTPS.
          for (const apply of this.pendingAskCooldowns) apply(state);
          dispatch();
        } finally { await unlock(); }
      };
      await refreshCooldowns();
      const result = await fn(state, refreshCooldowns);
      state.generation++;
      await this.save('state', key, state);
      return structuredClone(result);
    } finally { key?.fill(0); await release(); }
  }
  async read(): Promise<PapState> { return this.transaction(state => state); }
  async recover(): Promise<void> {
    await this.transaction(state => {
      for (const grant of Object.values(state.grants)) if (grant.status === 'refreshing') { grant.status = 'uncertain'; grant.generation++; }
      for (const tx of Object.values(state.transactions)) if (tx.status === 'exchanging') tx.status = 'failed';
    });
  }
}
