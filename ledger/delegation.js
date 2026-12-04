import { verify } from 'node:crypto';
import { ZERO } from '../wire/envelope.js';
import { grantDocument } from '../wire/delegation.js';
import { canonical, demand, instant, label, Refusal, sha, shape, text } from '../wire/value.js';

// ---------- 印鉴 attestation（接收站回执印鉴对审批/撤回行为签名） ----------

export function signAttestation(seal, statement) {
  const body = canonical({ sealId: seal.id, statement });
  return { sealId: seal.id, statement, signature: seal.sign(Buffer.from(body)) };
}

export function verifyAttestation(attestation, trustSeal) {
  if (!attestation || attestation.sealId !== trustSeal.id || typeof attestation.signature !== 'string'
      || !attestation.statement || typeof attestation.statement !== 'object') {
    return false;
  }
  const signature = Buffer.from(attestation.signature, 'base64');
  if (signature.length !== 64 || signature.toString('base64') !== attestation.signature) {
    return false;
  }
  const bytes = Buffer.from(canonical({ sealId: attestation.sealId, statement: attestation.statement }));
  return verify(null, bytes, trustSeal.key, signature);
}

// ---------- 授权书核验 ----------

export function parseGrant(raw) {
  return grantDocument(raw);
}

export function verifyGrantSignature(trust, grant) {
  const { claims } = grant;
  const origin = trust.station(claims.origin);
  demand(origin, 'grant_origin_unknown', '代递授权的原站未在信任目录登记', 403);
  const candidate = origin.keys.get(claims.keyId);
  demand(candidate, 'grant_key_unknown', '代递授权使用的原站报文密钥未登记', 403);
  // 授权开始时签名密钥必须处于生效区间。
  demand(grant.validFromMs >= candidate.notBefore && grant.validFromMs < candidate.notAfter,
    'key_inactive', '授权签名密钥在授权开始时点不适用', 403);
  demand(verify(null, Buffer.from(grant.signed), candidate.key, grant.signatureBytes),
  'grant_signature_unverified', '代递授权签名未通过原站密钥验证', 403);
  return { origin, key: candidate };
}

function validateGrantDimensions(trust, grant) {
  const { claims } = grant;
  demand(claims.receiver === trust.localStation, 'grant_receiver_mismatch',
    '代递授权的接收站不是本网关', 403);
  const relay = trust.station(claims.relay);
  demand(relay && relay.certificatePins.length > 0, 'grant_relay_unknown',
    '代递站未登记或没有 TLS 证书指纹', 403);
  demand(claims.origin !== claims.relay, 'grant_self_relay',
    '代递站不能与原站相同，原站可直接交付', 400);
  trust.route(claims.origin, claims.stream);
}

// ---------- 行还原与视图 ----------

function presentGrant(row, nowMs = Date.now()) {
  const revocation = row.revocation_attestation ? JSON.parse(row.revocation_attestation) : null;
  let status = 'active';
  if (revocation) {
    status = 'revoked';
  } else if (nowMs < row.valid_from) {
    status = 'pending';
  } else if (nowMs >= row.valid_until) {
    status = 'expired';
  }
  return {
    grantId: row.grant_id,
    origin: row.origin,
    relay: row.relay,
    receiver: row.receiver,
    stream: row.stream,
    keyId: row.key_id,
    validFrom: new Date(row.valid_from).toISOString(),
    validUntil: new Date(row.valid_until).toISOString(),
    items: JSON.parse(row.items_json),
    grantDigest: row.grant_digest,
    status,
    approvedAt: row.approved_at,
    approvedBy: row.approved_by,
    approval: JSON.parse(row.approval_json),
    revokedAt: revocation?.statement?.at ?? null,
    revokedBy: revocation?.statement?.operator ?? null,
    revocation: revocation ?? null
  };
}

function grantRow(db, grantId) {
  return db.one(`SELECT d.*, r.attestation_json AS revocation_attestation
    FROM delegations d LEFT JOIN delegation_revocations r ON r.grant_id = d.grant_id
    WHERE d.grant_id=?`, grantId);
}

export function getGrantRow(db, grantId) {
  const row = grantRow(db, grantId);
  demand(row, 'delegation_unknown', '代递授权未登记', 404);
  return row;
}

// ---------- 安全员审批登记 ----------

export function registerGrant(db, trust, seal, raw, meta = {}, at = new Date().toISOString()) {
  const grant = parseGrant(raw);
  verifyGrantSignature(trust, grant);
  validateGrantDimensions(trust, grant);
  const operator = label(meta.operator ?? 'safety-officer', '审批经办人');
  instant(at, '审批时间');
  const { claims } = grant;
  return db.write(() => {
    const existing = db.one('SELECT grant_digest FROM delegations WHERE grant_id=?', claims.grantId);
    if (existing) {
      demand(existing.grant_digest === grant.digest, 'grant_id_used',
        '代递授权编号已绑定另一份授权书', 409);
      const row = grantRow(db, claims.grantId);
      return { replayed: true, delegation: presentGrant(row, Date.parse(at)) };
    }
    const statement = {
      kind: 'delegation-approved',
      grantId: claims.grantId,
      grantDigest: grant.digest,
      origin: claims.origin,
      relay: claims.relay,
      receiver: claims.receiver,
      stream: claims.stream,
      keyId: claims.keyId,
      validFrom: claims.validFrom,
      validUntil: claims.validUntil,
      items: claims.items,
      operator,
      approvedAt: at
    };
    const approval = signAttestation(seal, statement);
    db.run(`INSERT INTO delegations
      (grant_id,origin,relay,receiver,stream,key_id,valid_from,valid_until,items_json,
       grant_digest,grant_document,approved_at,approved_by,approval_json)
      VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
    claims.grantId, claims.origin, claims.relay, claims.receiver, claims.stream, claims.keyId,
    grant.validFromMs, grant.validUntilMs, JSON.stringify(claims.items), grant.digest,
    JSON.stringify(raw), at, operator, JSON.stringify(approval));
    return { replayed: false, delegation: presentGrant(grantRow(db, claims.grantId), Date.parse(at)) };
  });
}

// ---------- 撤回 ----------

export function revokeGrant(db, seal, raw, at = new Date().toISOString()) {
  shape(raw, ['grantId', 'operator', 'reason']);
  const grantId = label(raw.grantId, '代递授权编号');
  const operator = label(raw.operator, '撤回经办人');
  const reason = text(raw.reason, '撤回原因', 400);
  instant(at, '撤回时间');
  return db.write(() => {
    getGrantRow(db, grantId);
    const existing = db.one('SELECT attestation_json FROM delegation_revocations WHERE grant_id=?', grantId);
    if (existing) {
      const attestation = JSON.parse(existing.attestation_json);
      const note = attestation.statement;
      if (note.operator === operator && note.reason === reason) {
        return { replayed: true, revocation: attestation, delegation: presentGrant(grantRow(db, grantId), Date.parse(at)) };
      }
      demand(false, 'delegation_already_revoked', '该代递授权已撤回，不能重复撤回', 409);
    }
    const statement = { kind: 'delegation-revoked', grantId, at, operator, reason };
    const attestation = signAttestation(seal, statement);
    db.run(`INSERT INTO delegation_revocations (grant_id,at,operator,reason,attestation_json)
      VALUES (?,?,?,?,?)`, grantId, at, operator, reason, JSON.stringify(attestation));
    return { replayed: false, revocation: attestation,
      delegation: presentGrant(grantRow(db, grantId), Date.parse(at)) };
  });
}

// ---------- 投递授权判定 ----------

// 返回 { kind:'direct' } 或 { kind:'relay', grant }。
// 没有任何维度匹配的授权时，沿用基线 station_binding 拒绝，保持旧契约。
export function authorizeDelivery(db, trust, peerStation, originAuth, envelope, atMs) {
  if (peerStation === originAuth.origin) {
    return { kind: 'direct' };
  }
  const { origin, route } = originAuth;
  const rows = db.all(`SELECT d.*, r.grant_id AS revoked_id
    FROM delegations d LEFT JOIN delegation_revocations r ON r.grant_id = d.grant_id
    WHERE d.origin=? AND d.relay=? AND d.receiver=? AND d.stream=?`,
  origin, peerStation, trust.localStation, route.stream);
  if (rows.length === 0) {
    // 没有任何针对该维度组合的代递授权：保持基线“连接方与声明同一方”的拒绝契约。
    throw new Refusal('station_binding', 403, '连接站点与来件的通信范围不符');
  }
  return evaluateGrants(rows, envelope, atMs);
}

function evaluateGrants(rows, envelope, atMs) {
  let revoked = null;
  let windowProblem = null;
  let scopeProblem = null;
  for (const row of rows) {
    const items = JSON.parse(row.items_json);
    const listed = items.some(item => item.id === envelope.claims.id && item.digest === envelope.digest);
    const inWindow = atMs >= row.valid_from && atMs < row.valid_until;
    if (row.revoked_id) {
      revoked = row;
      continue;
    }
    if (!inWindow) {
      windowProblem = row;
      continue;
    }
    if (!listed) {
      scopeProblem = row;
      continue;
    }
    return { kind: 'relay', grant: presentGrant(row, atMs) };
  }
  if (revoked) {
    throw new Refusal('delegation_revoked', 403, '代递授权已撤回，拒绝新的代递动作');
  }
  if (windowProblem) {
    const expired = atMs >= windowProblem.valid_until;
    throw new Refusal(expired ? 'delegation_expired' : 'delegation_not_active', 403,
      expired ? '代递授权已超过使用期，拒绝新的代递动作' : '代递授权尚未进入使用期');
  }
  throw new Refusal('delegation_item_not_listed', 403,
    '该签发件不在代递授权批准的具体清单内');
}

// ---------- 路径事实链 ----------

export function recordPath(db, input) {
  const { route, envelope, path, peer, pin, at, receiptIndex = null } = input;
  const grantId = path.kind === 'relay' ? path.grant.grantId : '';
  const grantDigest = path.kind === 'relay' ? path.grant.grantDigest : '';
  const existing = db.one(`SELECT idx, seen_count FROM delivery_paths
    WHERE route=? AND digest=? AND path=? AND grant_id=?`,
  route.key, envelope.digest, path.kind, grantId);
  if (existing) {
    db.run(`UPDATE delivery_paths SET seen_count=seen_count+1, last_seen=?, receipt_idx=? WHERE idx=?`,
      at, receiptIndex, existing.idx);
    return { idx: existing.idx, repeated: true, seenCount: existing.seen_count + 1 };
  }
  const last = db.one('SELECT idx, fact_hash FROM delivery_paths ORDER BY idx DESC LIMIT 1');
  const index = (last?.idx ?? 0) + 1;
  const previous = last?.fact_hash ?? ZERO;
  const fact = {
    index, previous, route: route.key, id: envelope.claims.id, digest: envelope.digest,
    path: path.kind, peer, grantId, at
  };
  const factHash = sha(canonical(fact));
  db.run(`INSERT INTO delivery_paths
    (idx,route,id,digest,path,peer,pin,grant_id,grant_digest,at,first_seen,last_seen,
     seen_count,receipt_idx,prev_hash,fact_hash)
    VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
  index, route.key, envelope.claims.id, envelope.digest, path.kind, peer, pin,
  grantId, grantDigest, at, at, at, 1, receiptIndex, previous, factHash);
  return { idx: index, repeated: false, seenCount: 1 };
}

export function pathView(path) {
  if (path.kind === 'direct') {
    return { path: 'direct', grantId: null };
  }
  return {
    path: 'relay',
    grantId: path.grant.grantId,
    grantDigest: path.grant.grantDigest,
    relay: path.grant.relay
  };
}

function presentPath(row) {
  return {
    idx: row.idx,
    route: row.route,
    id: row.id,
    digest: row.digest,
    path: row.path,
    peer: row.peer,
    pin: row.pin,
    grantId: row.grant_id || null,
    grantDigest: row.grant_digest || null,
    at: row.at,
    firstSeen: row.first_seen,
    lastSeen: row.last_seen,
    seenCount: row.seen_count,
    receiptIndex: row.receipt_idx
  };
}

export function listDeliveryPaths(db, trust, from, streamId, filters = {}) {
  const after = filters.after === undefined ? 0 : safeCursor(filters.after, '路径游标');
  const limit = filters.limit === undefined ? 25 : safeCursor(filters.limit, '页大小', 1, 100);
  const route = trust.route(label(from, '来源站'), label(streamId, '传输流')).key;
  return db.read(() => {
    const rows = db.all('SELECT * FROM delivery_paths WHERE route=? AND idx>? ORDER BY idx LIMIT ?',
      route, after, limit + 1);
    const items = rows.slice(0, limit).map(presentPath);
    return { route, items, next: rows.length > limit ? items.at(-1).idx : null };
  });
}

export function listGrants(db, trust, grantId, nowMs = Date.now()) {
  return db.read(() => {
    if (grantId !== undefined && grantId !== null) {
      const row = grantRow(db, label(grantId, '代递授权编号'));
      return { grants: [presentGrant(row, nowMs)] };
    }
    const rows = db.all(`SELECT d.*, r.attestation_json AS revocation_attestation
      FROM delegations d LEFT JOIN delegation_revocations r ON r.grant_id = d.grant_id
      ORDER BY d.approved_at, d.grant_id`);
    return { grants: rows.map(row => presentGrant(row, nowMs)) };
  });
}

function safeCursor(value, field, min = 0, max = Number.MAX_SAFE_INTEGER) {
  if (!Number.isSafeInteger(value) || value < min || value > max) {
    throw new Refusal('invalid_cursor', 400, `${field} 不在整数范围内`);
  }
  return value;
}

// ---------- 代递台账审计 ----------

export function verifyDelegationLedger(db, trust) {
  const issues = [];
  const grantRows = db.all(`SELECT d.*, r.attestation_json AS revocation_attestation,
      r.at AS revoked_at, r.operator AS revoked_by, r.reason AS revoked_reason
    FROM delegations d LEFT JOIN delegation_revocations r ON r.grant_id = d.grant_id
    ORDER BY d.grant_id`);
  for (const row of grantRows) {
    try {
      const grant = grantDocument(JSON.parse(row.grant_document));
      verifyGrantSignature(trust, grant);
      const approval = JSON.parse(row.approval_json);
      if (!verifyAttestation(approval, trust.seal)
          || approval.statement?.grantDigest !== row.grant_digest
          || approval.statement?.grantId !== row.grant_id) {
        issues.push({ code: 'delegation_approval', grantId: row.grant_id });
      }
    } catch {
      issues.push({ code: 'delegation_signature', grantId: row.grant_id });
    }
    if (row.revocation_attestation) {
      try {
        const attestation = JSON.parse(row.revocation_attestation);
        if (!verifyAttestation(attestation, trust.seal)
            || attestation.statement?.grantId !== row.grant_id) {
          issues.push({ code: 'delegation_revocation', grantId: row.grant_id });
        }
      } catch {
        issues.push({ code: 'delegation_revocation', grantId: row.grant_id });
      }
    }
  }

  const pathRows = db.all('SELECT * FROM delivery_paths ORDER BY idx');
  let predecessor = ZERO;
  for (const row of pathRows) {
    const fact = {
      index: row.idx, previous: row.prev_hash, route: row.route, id: row.id, digest: row.digest,
      path: row.path, peer: row.peer, grantId: row.grant_id, at: row.at
    };
    const expectedHash = sha(canonical(fact));
    if (row.prev_hash !== predecessor || row.fact_hash !== expectedHash) {
      issues.push({ code: 'path_chain', pathIdx: row.idx });
    }
    predecessor = row.fact_hash;
    const packet = db.one('SELECT route,id,digest FROM packets WHERE route=? AND id=?', row.route, row.id);
    if (!packet || packet.digest !== row.digest) {
      issues.push({ code: 'path_material', pathIdx: row.idx });
      continue;
    }
    const slash = row.route.indexOf('/');
    const from = row.route.slice(0, slash);
    const stream = row.route.slice(slash + 1);
    let pinStation = null;
    try {
      pinStation = trust.fromCertificate(row.pin);
    } catch {
      pinStation = null;
    }
    if (row.path === 'direct') {
      if (pinStation !== row.peer || row.peer !== from) {
        issues.push({ code: 'path_peer', pathIdx: row.idx });
      }
    } else {
      const grant = db.one('SELECT * FROM delegations WHERE grant_id=?', row.grant_id);
      const items = grant ? JSON.parse(grant.items_json) : [];
      const listed = items.some(item => item.id === row.id && item.digest === row.digest);
      if (!grant || grant.origin !== from || grant.relay !== row.peer || grant.stream !== stream
          || grant.grant_digest !== row.grant_digest || !listed || pinStation !== row.peer) {
        issues.push({ code: 'path_grant', pathIdx: row.idx });
      }
    }
  }
  return { grants: grantRows.length, paths: pathRows.length, issues };
}
