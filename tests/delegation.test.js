import assert from 'node:assert/strict';
import { sign } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { canonical } from '../wire/value.js';
import { code, fixture } from './setup.js';

const WIN_FROM = '2026-12-03T00:00:00.000Z';
const WIN_UNTIL = '2026-12-04T00:00:00.000Z';

function signedGrant(factory, claimsPatch) {
  const claims = {
    version: 1,
    grantId: 'g-manual',
    origin: 'factory',
    relay: 'mediation',
    receiver: 'receiving',
    stream: 'design',
    keyId: 'signing',
    validFrom: WIN_FROM,
    validUntil: WIN_UNTIL,
    items: [{ id: 'alpha', digest: '0'.repeat(64) }],
    ...claimsPatch
  };
  const signature = sign(null, Buffer.from(canonical(claims)), factory.privatePem).toString('base64');
  return { claims, signature };
}

function batch(t, f) {
  const origin = f.sendStation('factory');
  const alpha = origin.stage('design', { id: 'alpha', mediaType: 'text/plain', handling: 'routine' },
    Buffer.from('代递批次甲：设计说明'));
  const beta = origin.stage('design', { id: 'beta', mediaType: 'text/plain', handling: 'review-required' },
    Buffer.from('代递批次乙：待复核说明'));
  const gamma = origin.stage('design', { id: 'gamma', mediaType: 'text/plain', handling: 'routine' },
    Buffer.from('代递批次丙：补充说明'));
  const omega = origin.stage('design', { id: 'omega', mediaType: 'text/plain', handling: 'routine' },
    Buffer.from('未列入代递授权的同流材料'));
  return { origin, alpha, beta, gamma, omega };
}

test('有限代递全流程：审批、双路径汇入同一流水、签收一次、限权查收、复核放行、撤回', t => {
  const f = fixture(t);
  const { origin, alpha, beta, gamma, omega } = batch(t, f);
  const factoryPin = f.pins.factory.pin;
  const relayPin = f.pins.mediation.pin;

  // 审批前：代递站证书提交原站帧仍按连接绑定拒绝，且网关没有任何凭据。
  assert.throws(() => f.gateway.receive(relayPin, origin.pending('design', 'alpha')),
    code('station_binding', 403));
  assert.equal(f.gateway.audit().tail, 0);

  // 安全员登记原站签发的有限授权（同编号重复登记取回原记录）。
  const grant = origin.issueGrant({
    grantId: 'grant-batch-1', relay: 'mediation', stream: 'design',
    validFrom: WIN_FROM, validUntil: WIN_UNTIL, ids: ['alpha', 'beta', 'gamma']
  });
  const approved = f.gateway.registerDelegation(grant, { operator: 'safety-officer' });
  assert.equal(approved.replayed, false);
  assert.equal(approved.delegation.grantId, 'grant-batch-1');
  assert.equal(approved.delegation.status, 'active');
  assert.equal(approved.delegation.approval.statement.kind, 'delegation-approved');
  assert.equal(f.gateway.registerDelegation(grant, { operator: 'safety-officer' }).replayed, true);

  // 原站先自行直送 alpha：正式放行回执第 1 号，路径记为 direct。
  const direct = f.gateway.receive(factoryPin, origin.pending('design', 'alpha'));
  assert.equal(direct.receipt.statement.kind, 'released');
  assert.equal(direct.receipt.index, 1);
  assert.equal(direct.delivery.path, 'direct');

  // 代递站接手后投递同一份 alpha：同一签发件、同一回执、replayed，路径记为 relay。
  const relayedAlpha = f.gateway.receive(relayPin, origin.pending('design', 'alpha'));
  assert.equal(relayedAlpha.replayed, true);
  assert.equal(relayedAlpha.receipt.index, 1);
  assert.equal(relayedAlpha.delivery.path, 'relay');
  assert.equal(relayedAlpha.delivery.grantId, 'grant-batch-1');

  // 复核标记件经代递到达仍进入 held，代递授权不能让它直接出库。
  const relayedBeta = f.gateway.receive(relayPin, origin.pending('design', 'beta'));
  assert.equal(relayedBeta.receipt.statement.kind, 'held');
  assert.deepEqual(relayedBeta.receipt.statement.detail.reasons, ['local_review']);
  assert.equal(relayedBeta.delivery.path, 'relay');

  // gamma 序号靠后进入暂存。
  const relayedGamma = f.gateway.receive(relayPin, origin.pending('design', 'gamma'));
  assert.equal(relayedGamma.receipt.statement.kind, 'buffered');

  // 未授权的同流材料被清单范围拒绝，且不产生回执或流水。
  assert.throws(() => f.gateway.receive(relayPin, origin.pending('design', 'omega')),
    code('delegation_item_not_listed', 403));
  assert.equal(f.gateway.audit().tail, 3);

  // 路径可查事实：alpha 有 direct+relay 两条，beta/gamma 各一条 relay。
  const paths = f.gateway.deliveryPaths('factory', 'design', { limit: 100 });
  assert.equal(paths.items.length, 4);
  const fact = (id, path) => paths.items.find(item => item.id === id && item.path === path);
  assert.equal(fact('alpha', 'direct').peer, 'factory');
  assert.equal(fact('alpha', 'relay').peer, 'mediation');
  assert.equal(fact('alpha', 'relay').grantId, 'grant-batch-1');
  assert.equal(fact('beta', 'relay').grantId, 'grant-batch-1');
  assert.equal(fact('gamma', 'relay').seenCount, 1);

  // 限权查收：授权清单内 beta 可取回执；清单外 omega 被拒；普通端点只查连接站自己的路由；
  // 工厂证书不能使用 mediation 的授权编号。
  assert.equal(f.gateway.grantReceipt(relayPin, 'grant-batch-1', 'beta').receipt.statement.kind, 'held');
  assert.throws(() => f.gateway.grantReceipt(relayPin, 'grant-batch-1', 'omega'),
    code('delegation_out_of_scope', 403));
  assert.throws(() => f.gateway.receipt(relayPin, 'design', 'alpha'),
    code('receipt_absent', 404));
  assert.throws(() => f.gateway.grantReceipt(factoryPin, 'grant-batch-1', 'alpha'),
    code('delegation_peer_mismatch', 403));
  assert.throws(() => f.gateway.grantReceipt(relayPin, 'grant-missing', 'alpha'),
    code('delegation_unknown', 404));

  // 本地安全员对隔离中的 beta 复核放行：beta 第 4 号放行，drain 后 gamma 第 5 号放行。
  const reviewed = f.gateway.review('factory', 'design', {
    id: 'beta', digest: beta.digest, decision: 'release',
    operator: 'local-auditor', reason: '核对合成批次用途'
  });
  assert.equal(reviewed.watermark, 3);
  assert.equal(reviewed.reviewed.statement.kind, 'released');
  assert.equal(reviewed.reviewed.index, 4);
  const betaDone = f.gateway.grantReceipt(relayPin, 'grant-batch-1', 'beta');
  const gammaDone = f.gateway.grantReceipt(relayPin, 'grant-batch-1', 'gamma');
  assert.equal(betaDone.receipt.index, 4);
  assert.equal(betaDone.receipt.statement.kind, 'released');
  assert.equal(gammaDone.receipt.index, 5);
  assert.equal(gammaDone.receipt.statement.kind, 'released');

  // 两条路径的合法重试都落入同一流水：回执尾端仍为 5，路径计数累加。
  f.gateway.receive(factoryPin, origin.pending('design', 'alpha'));
  f.gateway.receive(relayPin, origin.pending('design', 'alpha'));
  const retried = f.gateway.deliveryPaths('factory', 'design', { limit: 100 });
  assert.equal(retried.items.find(i => i.id === 'alpha' && i.path === 'direct').seenCount, 2);
  assert.equal(retried.items.find(i => i.id === 'alpha' && i.path === 'relay').seenCount, 2);
  assert.equal(f.gateway.audit().tail, 5);
  assert.deepEqual(f.gateway.audit().issues, []);
  assert.deepEqual(f.gateway.auditStream('factory', 'design').issues, []);
  assert.deepEqual(f.gateway.delegationAudit().issues, []);

  // 导出仍只走受信本地 CLI/API，正文正确且每件带路径事实。
  const exported = f.gateway.export('factory', 'design', { limit: 20 });
  assert.deepEqual(exported.items.map(item => item.id), ['alpha', 'beta', 'gamma']);
  assert.equal(Buffer.from(exported.items[0].content, 'base64').toString(), '代递批次甲：设计说明');
  const alphaExport = exported.items.find(item => item.id === 'alpha');
  assert.equal(alphaExport.deliveryPaths.length, 2);
  assert.ok(alphaExport.deliveryPaths.some(p => p.path === 'relay' && p.grantId === 'grant-batch-1'));
  assert.ok(exported.items.find(i => i.id === 'beta').deliveryPaths
    .every(p => p.path === 'relay' && p.grantId === 'grant-batch-1'));

  // 撤回：新的代递动作被拒；原站直连与授权清单查收继续；撤回凭据可审计。
  const revoked = f.gateway.revokeDelegation({
    grantId: 'grant-batch-1', operator: 'safety-officer', reason: '批次全部签收，撤回有限代递'
  });
  assert.equal(revoked.revocation.statement.kind, 'delegation-revoked');
  assert.equal(f.gateway.revokeDelegation({
    grantId: 'grant-batch-1', operator: 'safety-officer', reason: '批次全部签收，撤回有限代递'
  }).replayed, true);
  assert.equal(f.gateway.delegations('grant-batch-1').grants[0].status, 'revoked');
  assert.throws(() => f.gateway.receive(relayPin, origin.pending('design', 'alpha')),
    code('delegation_revoked', 403));
  const originAfterRevoke = f.gateway.receive(factoryPin, origin.pending('design', 'alpha'));
  assert.equal(originAfterRevoke.replayed, true);
  assert.equal(f.gateway.grantReceipt(relayPin, 'grant-batch-1', 'beta').receipt.statement.kind, 'released');
  assert.deepEqual(f.gateway.delegationAudit().issues, []);
  assert.deepEqual(f.gateway.audit().issues, []);
});

test('使用期外拒绝新代递（过期与未生效），原站直连按原授权继续', t => {
  const f = fixture(t);
  const origin = f.sendStation('factory');
  const item = origin.stage('design', { id: 'time-a', mediaType: 'text/plain', handling: 'routine' },
    Buffer.from('时窗件'));
  const grant = origin.issueGrant({
    grantId: 'g-time', relay: 'mediation', stream: 'design',
    validFrom: WIN_FROM, validUntil: '2026-12-03T02:00:00.000Z', ids: ['time-a']
  });
  f.gateway.registerDelegation(grant, { operator: 'officer' });

  const active = f.gateway.receive(f.pins.mediation.pin, origin.pending('design', 'time-a'));
  assert.equal(active.receipt.statement.kind, 'released');

  f.at('2026-12-03T02:00:00.001Z');
  assert.throws(() => f.gateway.receive(f.pins.mediation.pin, origin.pending('design', 'time-a')),
    code('delegation_expired', 403));
  // 原站自己的合法重试不受代递使用期影响。
  const direct = f.gateway.receive(f.pins.factory.pin, origin.pending('design', 'time-a'));
  assert.equal(direct.replayed, true);

  const future = origin.issueGrant({
    grantId: 'g-future', relay: 'mediation', stream: 'design',
    validFrom: '2026-12-04T00:00:00.000Z', validUntil: '2026-12-05T00:00:00.000Z', ids: ['time-a']
  });
  f.gateway.registerDelegation(future, { operator: 'officer' });
  assert.throws(() => f.gateway.receive(f.pins.mediation.pin, origin.pending('design', 'time-a')),
    code('delegation_not_active', 403));
  assert.equal(f.gateway.delegations('g-future').grants[0].status, 'pending');
});

test('授权书必须由原站登记密钥签名且维度与信任目录一致', t => {
  const f = fixture(t);
  const validClaims = signedGrant(f.factory, {}).claims;
  assert.throws(() => f.gateway.registerDelegation({ claims: validClaims, signature: 'not-base64!!' }),
    error => error.code === 'invalid_bytes');
  assert.throws(() => f.gateway.registerDelegation({
    claims: validClaims, signature: Buffer.alloc(64, 1).toString('base64')
  }), code('grant_signature_unverified', 403));

  const tampered = signedGrant(f.factory, { receiver: 'other-window' });
  assert.throws(() => f.gateway.registerDelegation(tampered), code('grant_receiver_mismatch', 403));

  const unknownRelay = signedGrant(f.factory, { relay: 'ghost-station' });
  assert.throws(() => f.gateway.registerDelegation(unknownRelay), code('grant_relay_unknown', 403));

  const selfRelay = signedGrant(f.factory, { relay: 'factory' });
  assert.throws(() => f.gateway.registerDelegation(selfRelay), code('grant_self_relay', 400));

  const wrongKey = signedGrant(f.mediation, {});
  assert.throws(() => f.gateway.registerDelegation(wrongKey), code('grant_signature_unverified', 403));

  const unknownOriginRoute = signedGrant(f.factory, { stream: 'nowhere' });
  assert.throws(() => f.gateway.registerDelegation(unknownOriginRoute), code('route_unknown', 403));

  // 同一授权编号登记另一份有效签名的授权书时拒绝，不静默覆盖。
  const sender = f.sendStation('factory');
  sender.stage('design', { id: 'alpha', mediaType: 'text/plain', handling: 'routine' }, Buffer.from('x'));
  const real = sender.issueGrant({
    grantId: 'g-dup-2', relay: 'mediation', stream: 'design',
    validFrom: WIN_FROM, validUntil: WIN_UNTIL, ids: ['alpha']
  });
  assert.equal(f.gateway.registerDelegation(real, { operator: 'o' }).replayed, false);
  const different = signedGrant(f.factory, {
    grantId: 'g-dup-2', validUntil: '2026-12-10T00:00:00.000Z',
    items: [{ id: 'alpha', digest: real.claims.items[0].digest }]
  });
  assert.throws(() => f.gateway.registerDelegation(different), code('grant_id_used', 409));
  // 原授权书重复登记幂等。
  assert.equal(f.gateway.registerDelegation(real, { operator: 'o' }).replayed, true);
});

test('真实 mTLS 链路：代递证书提交授权帧并查收，越权与未登记证书被拒', async t => {
  const f = fixture(t, true);
  const origin = f.sendStation('factory');
  const a = origin.stage('design', { id: 'tls-a', mediaType: 'text/plain', handling: 'routine' },
    Buffer.from('TLS 代递件正文'));
  origin.stage('design', { id: 'tls-secret', mediaType: 'text/plain', handling: 'routine' },
    Buffer.from('TLS 未授权件'));
  const grant = origin.issueGrant({
    grantId: 'g-tls', relay: 'mediation', stream: 'design',
    validFrom: WIN_FROM, validUntil: WIN_UNTIL, ids: ['tls-a']
  });
  f.gateway.registerDelegation(grant, { operator: 'safety-officer' });

  const tls = await f.transport();
  const relay = tls.client('mediation');

  const accepted = await relay.transmit(origin.pending('design', 'tls-a'));
  assert.equal(accepted.status, 200);
  assert.equal(accepted.data.watermark, 1);
  assert.equal(accepted.data.receipt.statement.kind, 'released');
  assert.equal(accepted.data.delivery.path, 'relay');

  const queried = await relay.grantReceipt('g-tls', 'tls-a');
  assert.equal(queried.status, 200);
  assert.deepEqual(queried.data.receipt.digest, accepted.data.receipt.digest);

  const outOfScope = await relay.grantReceipt('g-tls', 'tls-secret');
  assert.equal(outOfScope.status, 403);
  assert.equal(outOfScope.error.code, 'delegation_out_of_scope');

  const unlisted = await relay.transmit(origin.pending('design', 'tls-secret'));
  assert.equal(unlisted.status, 403);
  assert.equal(unlisted.error.code, 'delegation_item_not_listed');

  const ownRoute = await relay.receipt('design', 'tls-a');
  assert.equal(ownRoute.status, 404);
  assert.equal(ownRoute.error.code, 'receipt_absent');

  const unregistered = await tls.client('unstaged').transmit(origin.pending('design', 'tls-a'));
  assert.equal(unregistered.status, 403);
  assert.equal(unregistered.error.code, 'station_not_allowed');
  assert.equal(f.gateway.audit().tail, 1);
  assert.deepEqual(f.gateway.delegationAudit().issues, []);
});

test('路径事实链被改写时代递审计报 path_chain，且并入总审计', t => {
  const f = fixture(t);
  const { origin } = batch(t, f);
  const grant = origin.issueGrant({
    grantId: 'g-tamper', relay: 'mediation', stream: 'design',
    validFrom: WIN_FROM, validUntil: WIN_UNTIL, ids: ['alpha', 'beta', 'gamma', 'omega']
  });
  f.gateway.registerDelegation(grant, { operator: 'o' });
  f.gateway.receive(f.pins.mediation.pin, origin.pending('design', 'alpha'));
  f.gateway.receive(f.pins.mediation.pin, origin.pending('design', 'beta'));
  assert.deepEqual(f.gateway.delegationAudit().issues, []);

  // 直接篡改路径链哈希（模拟库内尾部/链改动）。
  const db = new DatabaseSync(f.settings.database);
  try {
    db.prepare('UPDATE delivery_paths SET fact_hash=? WHERE idx=1').run('c'.repeat(64));
    const report = f.gateway.delegationAudit();
    assert.ok(report.issues.some(i => i.code === 'path_chain' && i.pathIdx === 1));
    const audit = f.gateway.audit();
    assert.ok(audit.issues.some(i => i.code === 'path_chain'));
  } finally {
    db.close();
  }
});
