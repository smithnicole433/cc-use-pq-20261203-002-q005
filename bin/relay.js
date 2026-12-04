import { readFile, stat } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { createLink } from '../delivery/link.js';
import { MAX_WIRE_BYTES } from '../wire/envelope.js';
import { demand, parseJson, safeNum, shape } from '../wire/value.js';

const instructions = {
  usage: 'node bin/relay.js 命令 代递配置 [参数]',
  commands: [
    'deliver 配置文件 签发帧文件          以代递站 TLS 身份提交原站已签发的帧',
    'receipt 配置文件 传输流 材料编号     查本连接站自己路由的回执（基线权限）',
    'grant-receipt 配置文件 授权编号 材料编号   凭有限代递授权查收清单内回执'
  ]
};

async function bounded(file, limit) {
  const status = await stat(file);
  demand(status.isFile() && status.size <= limit, 'input_bounds', '输入文件不存在或太大');
  const bytes = await readFile(file);
  demand(bytes.length <= limit, 'input_bounds', '输入文件超过大小限制');
  return bytes;
}

async function loadLink(configFile) {
  const settings = parseJson(await bounded(configFile, 32_768));
  shape(settings, ['port', 'serverPin', 'tls'], ['servername']);
  shape(settings.tls, ['key', 'cert', 'ca']);
  const port = safeNum(settings.port ?? 7443, '接收端口', 1, 65535);
  const directory = dirname(resolve(configFile));
  const file = pathname => resolve(directory, pathname);
  return createLink({
    port,
    serverPin: settings.serverPin,
    servername: settings.servername,
    key: await bounded(file(settings.tls.key), 16_384),
    cert: await bounded(file(settings.tls.cert), 65_536),
    ca: await bounded(file(settings.tls.ca), 65_536)
  });
}

async function main() {
  const [command, configFile, ...args] = process.argv.slice(2);
  if (command === undefined || command === '--help' || command === '-h') {
    console.log(JSON.stringify(instructions, null, 2));
    return;
  }
  demand(configFile, 'arguments', '需要指定代递站配置文件');
  const link = await loadLink(configFile);

  if (command === 'deliver') {
    const [frameFile] = args;
    demand(frameFile, 'arguments', '需要指定原站签发帧文件');
    const frame = parseJson(await bounded(frameFile, MAX_WIRE_BYTES + 40_000));
    const result = await link.transmit(frame);
    demand(!result.error && (result.data?.receipt || result.data?.alert),
      result.error?.code ?? 'relay_failure', result.error?.message ?? '网关未返回可验证凭据', result.status);
    console.log(JSON.stringify(result.data, null, 2));
    return;
  }

  if (command === 'receipt') {
    const [stream, id] = args;
    demand(stream && id, 'arguments', '需要指定传输流和材料编号');
    const result = await link.receipt(stream, id);
    demand(!result.error && result.data?.receipt,
      result.error?.code ?? 'receipt_missing', result.error?.message ?? '网关未返回回执', result.status);
    console.log(JSON.stringify(result.data, null, 2));
    return;
  }

  if (command === 'grant-receipt') {
    const [grantId, id] = args;
    demand(grantId && id, 'arguments', '需要指定代递授权编号和材料编号');
    const result = await link.grantReceipt(grantId, id);
    demand(!result.error && result.data?.receipt,
      result.error?.code ?? 'receipt_missing', result.error?.message ?? '网关未返回授权回执', result.status);
    console.log(JSON.stringify(result.data, null, 2));
    return;
  }

  demand(false, 'arguments', '未知命令');
}

main().catch(error => {
  console.error(JSON.stringify({
    error: { code: error.code ?? 'relay_failure', message: error.message, status: error.status }
  }));
  process.exitCode = 1;
});
