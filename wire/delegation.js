import { base64, canonical, demand, hashText, instant, label, safeNum, sha, shape } from './value.js';

export const GRANT_KEYS = ['version', 'grantId', 'origin', 'relay', 'receiver', 'stream',
  'keyId', 'validFrom', 'validUntil', 'items'];
export const MAX_GRANT_ITEMS = 200;

function grantItems(raw) {
  demand(Array.isArray(raw) && raw.length > 0 && raw.length <= MAX_GRANT_ITEMS,
    'bad_grant_items', '代递授权清单应为 1 到 200 件具体签发件');
  const seen = new Set();
  const items = [];
  for (const entry of raw) {
    shape(entry, ['id', 'digest']);
    const id = label(entry.id, '材料编号');
    const digest = hashText(entry.digest, '签发件摘要');
    demand(!seen.has(id), 'duplicate_grant_item', '代递授权清单中材料编号重复');
    seen.add(id);
    items.push({ id, digest });
  }
  return items;
}

// 代递授权书：由原站报文密钥对键名递增的规范声明签名，结构与报文帧一致。
export function grantDocument(decoded) {
  const { claims: raw, signature } = shape(decoded, ['claims', 'signature']);
  shape(raw, GRANT_KEYS);
  const claims = {
    version: safeNum(raw.version, '授权版本', 1, 1),
    grantId: label(raw.grantId, '代递授权编号'),
    origin: label(raw.origin, '原站'),
    relay: label(raw.relay, '代递站'),
    receiver: label(raw.receiver, '接收站'),
    stream: label(raw.stream, '原传输流'),
    keyId: label(raw.keyId, '原站签名密钥编号'),
    validFrom: raw.validFrom,
    validUntil: raw.validUntil,
    items: grantItems(raw.items)
  };
  const fromMs = instant(claims.validFrom, '授权生效时间');
  const untilMs = instant(claims.validUntil, '授权截止时间');
  demand(fromMs < untilMs, 'grant_window', '代递授权使用期起止无效');
  const signatureBytes = base64(signature, '授权签名', 64);
  demand(signatureBytes.length === 64, 'invalid_grant_signature', '授权签名字节长度不符');
  const signed = canonical(claims);
  return {
    claims, signature, signatureBytes, signed,
    digest: sha(signed),
    validFromMs: fromMs, validUntilMs: untilMs
  };
}
