import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { test } from 'node:test';
import { withPublishedIdentity } from '../support/published-identity.mjs';
import { operations, request, tool } from '../support/protocol-tools.mjs';
import { protocolDocument } from '../support/protocol-document.mjs';

test('PAP-S13 one published identity reads intact website documents through ANP and PAP', { timeout: 300000 }, () =>
  withPublishedIdentity('e1', async (runtime, published) => {
    const checkIdentity = async () => {
      const identities = await runtime.rpc('manager/listIdentities');
      assert.equal(identities.length, 1);
      assert.ok(identities[0].reference.did === published.reference.did);
    };
    await checkIdentity();
    await runtime.rpc('network/reset');
    const directory = await tool(runtime, 'anp_discover', { domain: 'agent-network-protocol.com' });
    const agent = directory.agents.find(a => a.url === 'https://agent.agent-network-protocol.com/agents/official/ad.json');
    assert.ok(agent);
    const description = await tool(runtime, 'anp_describe', { agentRef: agent.agentRef });
    const api = description.links.find(link => link.kind === 'interface' && link.protocol === 'OpenAPI');
    assert.ok(api);
    const anp = (await tool(runtime, 'anp_read', { resourceRef: api.resourceRef })).operations;
    const pap = await operations(runtime);
    const readBoth = async (id, args) => {
      const operation = anp.find(op => op.operationId === id);
      const other = pap.find(op => op.operationId === id);
      assert.ok(operation && other);
      const result = await tool(runtime, 'anp_call', { operationRef: operation.operationRef, ...args });
      return [result.content, await request(runtime, other, args)];
    };
    const query = { language: 'zh' };
    const lists = await readBoth('protocol_list', { query });
    assert.deepEqual(lists[0].versions, lists[1].versions);
    for (const document of ['agent-description', 'agent-discovery']) {
      const path = { version: '1.2', document };
      for (const list of lists) assert.ok(list.documents.some(d => d.version === path.version && d.document === document));
      const expected = await protocolDocument({ ...path, ...query });
      for (const result of await readBoth('protocol_get', { path, query })) {
        assert.equal(result.version, path.version);
        assert.equal(result.document, document);
        assert.equal(result.language, query.language);
        assert.equal(Buffer.byteLength(result.content), expected.utf8Bytes);
        assert.equal(createHash('sha256').update(result.content).digest('hex'), expected.sha256);
      }
    }
    const headers = await runtime.rpc('proof/header-status');
    assert.ok(headers.length && headers.every(h => h.poppy && h.version === '1.0' && !h.bearer && !h.signature));
    const audit = await runtime.rpc('network/status');
    assert.ok(audit.anpBusinessRequests > 0);
    assert.equal(audit.postWrites, 0);
    assert.equal(audit.oauthRequests, 0);
    await checkIdentity();
  }, { withAnp: true }));
