import assert from 'node:assert/strict';
import { execFile, spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { localAuthority, registry, sampleKeys } from './local-authority.js';

const exec = promisify(execFile);
const root = join(dirname(fileURLToPath(import.meta.url)), '..');

async function writeJson(dir, name, value) {
  const path = join(dir, name);
  await writeFile(path, JSON.stringify(value, null, 2), { mode: 0o600 });
  return path;
}

async function writeBody(dir, name, value) {
  const path = join(dir, name);
  await writeFile(path, value, { mode: 0o600 });
  return path;
}

function parseCliError(stderr, stdout) {
  const text = stderr?.toString() ?? '';
  const line = text.split('\n').find(item => item.trimStart().startsWith('{"error"'));
  if (line) {
    try {
      return JSON.parse(line).error;
    } catch {
      // fall through
    }
  }
  if (stdout) {
    try {
      const parsed = JSON.parse(stdout.toString());
      if (parsed?.error) return parsed.error;
    } catch {
      // ignore
    }
  }
  return { code: 'cli_failure', message: text.slice(0, 300) };
}

// 运行项目 CLI；业务拒绝以 { ok:false, code, status } 返回而不是抛出。
async function run(tool, args) {
  try {
    const { stdout } = await exec(process.execPath, [join(root, 'bin', `${tool}.js`), ...args], {
      timeout: 20_000,
      maxBuffer: 16 * 1024 * 1024
    });
    return { ok: true, value: JSON.parse(stdout) };
  } catch (error) {
    return { ok: false, error: parseCliError(error.stderr, error.stdout), status: error.status };
  }
}

const dir = await mkdtemp(join(tmpdir(), 'station-delegation-'));
let receiver;
let stopped;
const facts = {};
try {
  // ---------- 本机合成 PKI：网关、原站 factory、代递站 mediation ----------
  const pki = localAuthority(dir);
  const factoryKeys = sampleKeys();
  const mediationKeys = sampleKeys();
  const receiptKeys = sampleKeys();
  await writeFile(join(dir, 'receipt-key.pem'), receiptKeys.privatePem, { mode: 0o600 });
  await writeFile(join(dir, 'receipt-public.pem'), receiptKeys.publicPem, { mode: 0o600 });
  await writeFile(join(dir, 'signing-key.pem'), factoryKeys.privatePem, { mode: 0o600 });

  const receiveConfig = await writeJson(dir, 'receive.json', {
    trust: registry(pki, factoryKeys, mediationKeys, receiptKeys),
    database: 'receiver.sqlite',
    sealKey: 'receipt-key.pem',
    tls: pki.server.paths,
    port: 0
  });
  receiver = spawn(process.execPath, [join(root, 'bin', 'gateway.js'), 'serve', receiveConfig], {
    stdio: ['ignore', 'pipe', 'pipe']
  });
  stopped = once(receiver, 'exit');
  let ready = '';
  let diagnostic = '';
  receiver.stdout.on('data', chunk => { ready += chunk; });
  receiver.stderr.on('data', chunk => { diagnostic += chunk; });
  const deadline = Date.now() + 8000;
  while (!ready.trim().endsWith('}') && receiver.exitCode === null && Date.now() < deadline) {
    await new Promise(resolve => setTimeout(resolve, 20));
  }
  assert.ok(ready.includes('HTTPS/mTLS'), diagnostic);
  const endpoint = JSON.parse(ready);
  facts.transport = endpoint.protocol;

  // 原站发送配置（同一发送簿覆盖 design 与 identity 两条原传输流）。
  const sendConfig = await writeJson(dir, 'send.json', {
    identity: { source: 'factory', destination: 'receiving', keyId: 'signing', streams: ['design', 'identity'] },
    database: 'factory.sqlite',
    signKey: 'signing-key.pem',
    receiverSeal: { id: 'receipt-seal', publicKey: 'receipt-public.pem' },
    tls: pki.factory.paths,
    serverPin: pki.server.pin,
    port: endpoint.port
  });
  // 代递站配置：只携带 mediation 自己的 TLS 凭据，没有原站签名密钥与发送簿。
  const relayConfig = await writeJson(dir, 'relay.json', {
    port: endpoint.port,
    serverPin: pki.server.pin,
    tls: pki.mediation.paths
  });

  // ---------- 同一批已由原站签发的材料 ----------
  const bodyAlpha = await writeBody(dir, 'body-alpha.txt', '代递批次 Alpha：车架设计说明（原站编号 alpha）');
  const bodyBeta = await writeBody(dir, 'body-beta.txt', '代递批次 Beta：含待人工复核标记的说明');
  const bodyGamma = await writeBody(dir, 'body-gamma.txt', '代递批次 Gamma：侧视补充说明');
  const bodyOmega = await writeBody(dir, 'body-omega.txt', '同流但未获代递授权的材料 omega');
  const bodyDelta = await writeBody(dir, 'body-delta.txt', '撤回后代原站直送 identity 流的新件 delta');
  const bodyEpsilon = await writeBody(dir, 'body-epsilon.txt', '到期授权试图代递的 identity 流件 epsilon');

  const stage = async (stream, id, handling, body) => {
    const result = await run('sender', ['stage', sendConfig, stream, id, 'text/plain', handling, body]);
    assert.ok(result.ok, JSON.stringify(result.error));
    return result.value;
  };
  const alpha = await stage('design', 'alpha', 'routine', bodyAlpha);
  const beta = await stage('design', 'beta', 'review-required', bodyBeta);
  const gamma = await stage('design', 'gamma', 'routine', bodyGamma);
  const omega = await stage('design', 'omega', 'routine', bodyOmega);
  const delta = await stage('identity', 'delta', 'routine', bodyDelta);
  const epsilon = await stage('identity', 'epsilon', 'routine', bodyEpsilon);
  assert.equal(alpha.sequence, 1);
  assert.equal(beta.sequence, 2);
  assert.equal(gamma.sequence, 3);
  assert.equal(omega.sequence, 4);
  assert.equal(delta.sequence, 1);
  assert.equal(epsilon.sequence, 2);

  const frameFile = async (stream, id) => {
    const result = await run('sender', ['frame', sendConfig, stream, id]);
    assert.ok(result.ok, JSON.stringify(result.error));
    return writeJson(dir, `frame-${stream}-${id}.json`, result.value);
  };
  const frameAlpha = await frameFile('design', 'alpha');
  const frameBeta = await frameFile('design', 'beta');
  const frameGamma = await frameFile('design', 'gamma');
  const frameOmega = await frameFile('design', 'omega');
  const frameEpsilon = await frameFile('identity', 'epsilon');

  // ---------- 1. 审批前：代递站 TLS 投递被“连接方=声明方”基线规则拒绝 ----------
  const preApproval = await run('relay', ['deliver', relayConfig, frameAlpha]);
  assert.equal(preApproval.ok, false);
  assert.equal(preApproval.error.code, 'station_binding');
  const auditEmpty = await run('gateway', ['audit', receiveConfig]);
  assert.ok(auditEmpty.ok);
  assert.equal(auditEmpty.value.tail, 0);
  facts.preApprovalRelayRejected = preApproval.error.code;

  // ---------- 2. 原站签发有限代递授权，安全员登记批准 ----------
  const nowMs = Date.now();
  const grantWindow = {
    from: new Date(nowMs - 3600_000).toISOString(),
    until: new Date(nowMs + 86_400_000).toISOString()
  };
  const grantResult = await run('sender', ['grant', sendConfig, 'grant-batch-001', 'mediation',
    'design', grantWindow.from, grantWindow.until, 'alpha', 'beta', 'gamma']);
  assert.ok(grantResult.ok, JSON.stringify(grantResult.error));
  const grantDoc = grantResult.value;
  assert.deepEqual(grantDoc.claims.items.map(i => i.id), ['alpha', 'beta', 'gamma']);
  const grantFile = await writeJson(dir, 'grant-batch-001.json', grantDoc);
  const approved = await run('gateway', ['delegate', receiveConfig, grantFile, 'safety-officer']);
  assert.ok(approved.ok, JSON.stringify(approved.error));
  assert.equal(approved.value.replayed, false);
  assert.equal(approved.value.delegation.status, 'active');
  const approvedAgain = await run('gateway', ['delegate', receiveConfig, grantFile, 'safety-officer']);
  assert.equal(approvedAgain.value.replayed, true);
  facts.grantApproved = 'grant-batch-001: factory -> mediation -> receiving / design / alpha,beta,gamma';

  // ---------- 3. 代递接手时原站已开始自行发送：alpha 直送签收 ----------
  const directAlpha = await run('sender', ['send', sendConfig, 'design', 'alpha']);
  assert.ok(directAlpha.ok, JSON.stringify(directAlpha.error));
  assert.equal(directAlpha.value.state, 'released');
  assert.equal(directAlpha.value.receipt.index, 1);
  facts.originDirectFirst = { id: 'alpha', receiptIndex: directAlpha.value.receipt.index };

  // ---------- 4. 代递站投递同一 alpha：同签发件、同回执、路径事实 relay ----------
  const relayAlpha = await run('relay', ['deliver', relayConfig, frameAlpha]);
  assert.ok(relayAlpha.ok, JSON.stringify(relayAlpha.error));
  assert.equal(relayAlpha.value.replayed, true);
  assert.equal(relayAlpha.value.receipt.index, 1);
  assert.equal(relayAlpha.value.delivery.path, 'relay');
  assert.equal(relayAlpha.value.delivery.grantId, 'grant-batch-001');

  // ---------- 5. 复核标记件经代递仍隔离，授权不放行 ----------
  const relayBeta = await run('relay', ['deliver', relayConfig, frameBeta]);
  assert.ok(relayBeta.ok, JSON.stringify(relayBeta.error));
  assert.equal(relayBeta.value.receipt.statement.kind, 'held');
  assert.deepEqual(relayBeta.value.receipt.statement.detail.reasons, ['local_review']);

  // ---------- 6. gamma 乱序暂存 ----------
  const relayGamma = await run('relay', ['deliver', relayConfig, frameGamma]);
  assert.ok(relayGamma.ok, JSON.stringify(relayGamma.error));
  assert.equal(relayGamma.value.receipt.statement.kind, 'buffered');

  // ---------- 7. 未授权的同流 omega 被清单拒绝，不开放任何流水 ----------
  const relayOmega = await run('relay', ['deliver', relayConfig, frameOmega]);
  assert.equal(relayOmega.ok, false);
  assert.equal(relayOmega.error.code, 'delegation_item_not_listed');
  const auditMid = await run('gateway', ['audit', receiveConfig]);
  assert.equal(auditMid.value.tail, 3);
  const holdings = await run('gateway', ['holdings', receiveConfig, 'factory', 'design']);
  const holdingIds = holdings.value.items.map(item => item.id);
  assert.ok(holdingIds.includes('beta'));
  assert.ok(holdingIds.includes('gamma'));
  assert.ok(!holdingIds.includes('omega'));
  facts.unlistedSameStreamRejected = relayOmega.error.code;

  // ---------- 8. 限权查收：清单内可取，清单外/他人路由不可取 ----------
  const betaReceipt = await run('relay', ['grant-receipt', relayConfig, 'grant-batch-001', 'beta']);
  assert.ok(betaReceipt.ok, JSON.stringify(betaReceipt.error));
  assert.equal(betaReceipt.value.receipt.statement.kind, 'held');
  const omegaQuery = await run('relay', ['grant-receipt', relayConfig, 'grant-batch-001', 'omega']);
  assert.equal(omegaQuery.ok, false);
  assert.equal(omegaQuery.error.code, 'delegation_out_of_scope');
  const ordinaryQuery = await run('relay', ['receipt', relayConfig, 'design', 'alpha']);
  assert.equal(ordinaryQuery.ok, false);
  assert.equal(ordinaryQuery.error.code, 'receipt_absent');
  facts.relayScopedReads = 'listed beta OK; omega 403; ordinary factory/design route 404';

  // ---------- 9. 隔离中的 beta 之后由安全员复核放行，gamma 随之正式签收 ----------
  const reviewFile = await writeJson(dir, 'review-beta.json', {
    id: 'beta', digest: beta.digest, decision: 'release',
    operator: 'local-auditor', reason: '核对本机合成批次的提交用途与摘要一致'
  });
  const reviewed = await run('gateway', ['review', receiveConfig, 'factory', 'design', reviewFile]);
  assert.ok(reviewed.ok, JSON.stringify(reviewed.error));
  assert.equal(reviewed.value.watermark, 3);
  assert.equal(reviewed.value.reviewed.statement.kind, 'released');
  assert.equal(reviewed.value.reviewed.index, 4);
  const betaAfter = await run('relay', ['grant-receipt', relayConfig, 'grant-batch-001', 'beta']);
  const gammaAfter = await run('relay', ['grant-receipt', relayConfig, 'grant-batch-001', 'gamma']);
  assert.equal(betaAfter.value.receipt.index, 4);
  assert.equal(betaAfter.value.receipt.statement.kind, 'released');
  assert.equal(gammaAfter.value.receipt.index, 5);
  assert.equal(gammaAfter.value.receipt.statement.kind, 'released');

  // ---------- 10. 两条路径的合法重试落入同一流水，路径事实计数 ----------
  const directRetry = await run('sender', ['send', sendConfig, 'design', 'alpha']);
  assert.ok(directRetry.ok, JSON.stringify(directRetry.error));
  assert.equal(directRetry.value.state, 'released');
  assert.equal(directRetry.value.receipt.index, 1);
  const relayRetry = await run('relay', ['deliver', relayConfig, frameAlpha]);
  assert.ok(relayRetry.ok, JSON.stringify(relayRetry.error));
  assert.equal(relayRetry.value.replayed, true);
  assert.equal(relayRetry.value.receipt.index, 1);
  const paths = await run('gateway', ['paths', receiveConfig, 'factory', 'design']);
  assert.ok(paths.ok, JSON.stringify(paths.error));
  const countOf = (id, path) => {
    const row = paths.value.items.find(item => item.id === id && item.path === path);
    return row?.seenCount ?? 0;
  };
  assert.equal(countOf('alpha', 'direct'), 2);
  assert.equal(countOf('alpha', 'relay'), 2);
  assert.equal(countOf('beta', 'relay'), 1);
  assert.equal(countOf('gamma', 'relay'), 1);
  assert.equal(paths.value.items.length, 4);
  facts.pathFacts = paths.value.items.map(item => ({
    id: item.id, path: item.path, peer: item.peer, grantId: item.grantId, seen: item.seenCount
  }));

  // ---------- 11. 撤回授权：新代递拒绝；原站直接交付与历史清单查收继续 ----------
  const revokeFile = await writeJson(dir, 'revoke-grant-001.json', {
    grantId: 'grant-batch-001', operator: 'safety-officer',
    reason: '同一批次已由两条路径合法送达并正式签收，撤回有限代递'
  });
  const revoked = await run('gateway', ['revoke-delegation', receiveConfig, revokeFile]);
  assert.ok(revoked.ok, JSON.stringify(revoked.error));
  assert.equal(revoked.value.revocation.statement.kind, 'delegation-revoked');
  const relayAfterRevoke = await run('relay', ['deliver', relayConfig, frameGamma]);
  assert.equal(relayAfterRevoke.ok, false);
  assert.equal(relayAfterRevoke.error.code, 'delegation_revoked');
  const betaHistory = await run('relay', ['grant-receipt', relayConfig, 'grant-batch-001', 'beta']);
  assert.ok(betaHistory.ok, JSON.stringify(betaHistory.error));
  assert.equal(betaHistory.value.receipt.statement.kind, 'released');
  // 原站在另一条原传输流 identity 上按原授权直接交付新件。
  const deltaSend = await run('sender', ['send', sendConfig, 'identity', 'delta']);
  assert.ok(deltaSend.ok, JSON.stringify(deltaSend.error));
  assert.equal(deltaSend.value.state, 'released');
  assert.equal(deltaSend.value.receipt.index, 6);
  facts.afterRevoke = { relayNewDelivery: 'delegation_revoked', originDirectDeltaReceipt: 6 };

  // ---------- 12. 到期授权：新代递拒绝；原站同批编号体系内直送成功 ----------
  const expiredGrant = await run('sender', ['grant', sendConfig, 'grant-expired-002', 'mediation',
    'identity', new Date(nowMs - 7200_000).toISOString(), new Date(nowMs - 3600_000).toISOString(), 'epsilon']);
  assert.ok(expiredGrant.ok, JSON.stringify(expiredGrant.error));
  const expiredGrantFile = await writeJson(dir, 'grant-expired-002.json', expiredGrant.value);
  const expiredApproval = await run('gateway', ['delegate', receiveConfig, expiredGrantFile, 'safety-officer']);
  assert.ok(expiredApproval.ok, JSON.stringify(expiredApproval.error));
  const epsilonRelay = await run('relay', ['deliver', relayConfig, frameEpsilon]);
  assert.equal(epsilonRelay.ok, false);
  assert.equal(epsilonRelay.error.code, 'delegation_expired');
  const epsilonDirect = await run('sender', ['send', sendConfig, 'identity', 'epsilon']);
  assert.ok(epsilonDirect.ok, JSON.stringify(epsilonDirect.error));
  assert.equal(epsilonDirect.value.state, 'released');
  assert.equal(epsilonDirect.value.receipt.index, 7);
  facts.afterExpiry = { relayNewDelivery: 'delegation_expired', originDirectEpsilonReceipt: 7 };

  // ---------- 13. 台账完整性、导出与授权清单状态 ----------
  const audit = await run('gateway', ['audit', receiveConfig]);
  assert.ok(audit.ok, JSON.stringify(audit.error));
  assert.deepEqual(audit.value.issues, []);
  assert.equal(audit.value.tail, 7);
  const delegationAudit = await run('gateway', ['delegation-audit', receiveConfig]);
  assert.ok(delegationAudit.ok, JSON.stringify(delegationAudit.error));
  assert.deepEqual(delegationAudit.value.issues, []);
  assert.equal(delegationAudit.value.grants, 2);
  // design 流水 4 条路径事实（alpha 双路径 + beta/gamma 代递），identity 流水另有 delta/epsilon 两条直连事实。
  assert.equal(delegationAudit.value.paths, 6);
  const streamAuditDesign = await run('gateway', ['audit-stream', receiveConfig, 'factory', 'design']);
  assert.deepEqual(streamAuditDesign.value.issues, []);
  assert.equal(streamAuditDesign.value.stream.sequence, 3);
  const streamAuditIdentity = await run('gateway', ['audit-stream', receiveConfig, 'factory', 'identity']);
  assert.deepEqual(streamAuditIdentity.value.issues, []);
  assert.equal(streamAuditIdentity.value.stream.sequence, 2);

  const exported = await run('gateway', ['export', receiveConfig, 'factory', 'design', '0', '20']);
  assert.ok(exported.ok, JSON.stringify(exported.error));
  assert.deepEqual(exported.value.items.map(item => item.id), ['alpha', 'beta', 'gamma']);
  const bodies = { alpha: bodyAlpha, beta: bodyBeta, gamma: bodyGamma };
  for (const item of exported.value.items) {
    assert.equal(Buffer.from(item.content, 'base64').toString(), await readFile(bodies[item.id], 'utf8'));
  }
  const alphaExport = exported.value.items.find(item => item.id === 'alpha');
  assert.deepEqual(alphaExport.deliveryPaths.map(p => p.path).sort(), ['direct', 'relay']);
  assert.ok(alphaExport.deliveryPaths.some(p => p.path === 'relay' && p.grantId === 'grant-batch-001'));
  for (const id of ['beta', 'gamma']) {
    const item = exported.value.items.find(i => i.id === id);
    assert.equal(item.deliveryPaths.length, 1);
    assert.equal(item.deliveryPaths[0].path, 'relay');
    assert.equal(item.deliveryPaths[0].grantId, 'grant-batch-001');
  }
  const exportedIdentity = await run('gateway', ['export', receiveConfig, 'factory', 'identity']);
  assert.deepEqual(exportedIdentity.value.items.map(item => item.id), ['delta', 'epsilon']);
  assert.ok(exportedIdentity.value.items.every(item => item.deliveryPaths.every(p => p.path === 'direct')));

  const delegations = await run('gateway', ['delegations', receiveConfig]);
  assert.ok(delegations.ok, JSON.stringify(delegations.error));
  const statusOf = Object.fromEntries(delegations.value.grants.map(g => [g.grantId, g.status]));
  assert.equal(statusOf['grant-batch-001'], 'revoked');
  assert.equal(statusOf['grant-expired-002'], 'expired');
  facts.exportedDesign = exported.value.items.map(item => ({
    id: item.id,
    paths: item.deliveryPaths.map(p => `${p.path}${p.grantId ? ':' + p.grantId : ''}`)
  }));
  facts.audit = { receiptsTail: audit.value.tail, issues: audit.value.issues.length,
    delegationIssues: delegationAudit.value.issues.length };

  console.log(JSON.stringify({
    scenario: '有限代递（审批-递送-限权查收-撤回/到期）',
    ...facts,
    result: 'PASS'
  }, null, 2));
} finally {
  if (receiver && receiver.exitCode === null) {
    receiver.kill('SIGTERM');
    await stopped;
  }
  await rm(dir, { force: true, recursive: true });
}
