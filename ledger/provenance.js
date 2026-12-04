import { packet } from '../wire/envelope.js';
import { canonical, demand, instant, sha } from '../wire/value.js';

export function authenticateRetained(db, trust, item) {
  const saved = db.one('SELECT body FROM packets WHERE route=? AND id=?', item.route, item.id);
  demand(saved?.body, 'material_body_absent', '已留存材料缺少正文', 409);
  const raw = {
    claims: item.claims,
    signature: item.signature,
    content: Buffer.from(saved.body).toString('base64')
  };
  const verified = packet(raw);
  // 留存件的签发身份始终是 claims.from 的原站；递交路径（直连/代递）由 delivery_paths 另行证明。
  const originAuth = trust.authenticateSigned(verified);
  demand(originAuth.route.key === item.route && verified.digest === item.digest
    && verified.claims.prior === item.prior && verified.claims.id === item.id
    && verified.claims.seq === item.sequence && sha(verified.bytes) === verified.claims.payloadDigest,
  'retained_provenance', '已留存材料与原签发证据不一致', 409);
  trust.requireFresh(verified, item.firstSeen);
  return verified;
}

function verifyHeader(trust, raw) {
  const claim = raw.claim;
  const signed = canonical(claim);
  const signatureBytes = Buffer.from(raw.signature, 'base64');
  demand(sha(signed) === raw.digest && signatureBytes.length === 64,
    'freeze_material_digest', '保全证据摘要不一致', 409);
  return trust.authenticateSigned({
    claims: claim, sentAt: instant(claim.sentAt, '保全报文签发时间'), signed, signatureBytes
  }).route.key;
}

export function verifyFreeze(trust, record, route, proof) {
  const { detail } = proof.statement;
  if (!record?.frozen || canonical(record.freezeEvidence) !== canonical(detail) || detail.at !== proof.statement.occurredAt) {
    return false;
  }
  try {
    const { proposed, originals, expectedPredecessor } = detail.facts;
    if (!proposed || proposed.digest !== proof.statement.messageDigest || verifyHeader(trust, proposed) !== route) {
      return false;
    }
    if (detail.kind === 'chain_disagreement') {
      return proposed.claim.prior !== expectedPredecessor;
    }
    if (detail.kind !== 'signed_conflict' || !Array.isArray(originals) || originals.length === 0) {
      return false;
    }
    return originals.every(original => original.digest !== proposed.digest
      && (original.claim.id === proposed.claim.id || original.claim.seq === proposed.claim.seq)
      && verifyHeader(trust, original) === route);
  } catch {
    return false;
  }
}
