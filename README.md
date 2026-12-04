# 站间材料安全交换网关

用于两个协作站在同一受控主机上部署发送簿和接收网关。接收端监听回环地址，真实交换使用 TLS 1.3 双向认证。网关比对业务信任目录中的客户端证书指纹，并独立核对发送站的 Ed25519 报文签名、目标站、流水范围和正文摘要。发送端校验站点域名、CA 和接收端证书指纹。示例的站点身份和材料在临时目录生成，验收结束后销毁。

## 验证和运行

固定 Node.js 22.23.4，无第三方 npm 包。合成 X.509 证书由本地 OpenSSL 生成，报文与回执使用 Node 内置密码库。执行 `npm test`、`npm run build` 和 `npm run acceptance` 可验证受控的站间通信、隔离处置、按序放行与签收。`npm run acceptance` 先运行基线场景，再运行 `samples/delegation-acceptance.js` 的有限代递端到端场景（审批、双路径同流水、限权查收、复核放行、撤回与到期）；也可单独执行 `npm run acceptance:delegation`。

`npm start` 和 `node bin/gateway.js --help` 显示命令。接收端使用 `node bin/gateway.js serve` 后跟本地配置文件路径。配置包含 `trust`、`database`、`sealKey`、`tls`，可选 `port`，默认 7443。附件文件路径相对配置目录。服务端 TLS 的 `key`、`cert`、`ca` 分别指定服务私钥、服务证书和信任 CA 文件。授予能够读取本地配置与材料目录的服务账户所需的文件权限，并将私钥和数据库留在受控主机。

信任目录记录 `localStation`、`maxAgeSeconds`、`futureSeconds`、`stations`、`routes` 和 `receiptSeal`。每个远端站提供 `id`、`certificatePins`（叶证书 DER 的 SHA-256）及 `messageKeys`（每项填写 `id`、`publicKey`、`notBefore`、`notAfter`）。每条路由指定 `from`、`stream`、`mediaTypes` 和 `maxAhead`。回执印鉴填 `id` 和 `publicKey`。私钥由 `sealKey` 指向，且报文与回执使用不同密钥。接收库固定信任目录的首次绑定，变更语义配置后打开现有库会报冲突。单纯调整列表顺序不会改变绑定。

发送端使用 `node bin/sender.js` 下的 `stage`、`send`、`receipt`、`frame` 和 `grant`。`stage`、`send`、`receipt`、`frame` 均使用配置、传输流和材料编号，`stage` 再接媒体类型、处置标记和材料文件位置；`frame` 把已持久签发的完整帧（`claims`、`signature`、`content`）输出为 JSON，供协作代递站提交原件。`grant` 的参数为 `grant 配置文件 授权编号 代递站 传输流 生效时间 截止时间 材料编号...`，由原站签名一份有限代递授权书并在发送簿留痕。发送配置使用 `identity`（`source`、`destination`、`keyId`、`streams`）、`database`、`signKey`、`receiverSeal`（回执印鉴 `id` 和公钥文件 `publicKey`）、`tls`、`port` 和 `serverPin`，可选 TLS `servername`，默认 localhost。发送簿固定站点身份，先持久签发再传输。同一传输流和材料编号可原样重试，换正文或声明需使用新编号。

代递站使用独立的 `node bin/relay.js`，其配置只含 `port`、`serverPin`、`tls`（代递站自己的客户端证书），不需要原站私钥或发送簿：`deliver 配置文件 签发帧文件` 以代递站 mTLS 身份提交原站帧；`grant-receipt 配置文件 授权编号 材料编号` 凭授权查收清单内回执；`receipt 配置文件 传输流 材料编号` 走基线的连接站自有路由。

## 接收规则

- `POST /v1/frames` 通过已登记的 TLS 端点提交 JSON。正文包含 `claims`、`signature`、`content`。签名和正文均为标准 Base64。签名对键名递增的 UTF-8 JSON 声明执行 Ed25519。
- 声明字段为 `version`、`from`、`to`、`stream`、`id`、`seq`、`prior`、`sentAt`、`keyId`、`mediaType`、`handling`、`payloadDigest`。版本为 1，序号从 1 开始，前一帧字段分别填写前一份规范声明的 SHA-256 或首帧的 64 个 0。时间为 UTC、含三位毫秒，正文最多 192 KiB。支持纯文本、PDF 和 PNG，`handling` 接受 routine 或 review-required。
- 接收顺序以每个来源站和传输流的持久水位为准。有缺口的合规来件在允许的距离内暂存，先验证材料及身份，随后等缺口补齐。校验要求包括签发时密钥已生效、到达时符合接收时窗、正文与签发摘要一致。
- 连续帧遇到复核标记或路由、媒体不匹配会进入隔离。被拦材料的正文不会通过通信接口返回。媒体识别核对协议声明与基本格式标记，材料内容供后续业务核对。只标记为人工复核的来件可以放行。不可放行的材料由本地经办人拒绝，拒绝也会留下正式处置和签收序号。
- 同一材料编号或序号出现互斥的有效签发时，网关保全该流和签发证据，停止进一步接收和导出。其他站点与流独立。在来源或正文验证失败之前不产生签收凭据。
- `GET /v1/receipts/{stream}/{id}` 只按通信证书对应站点查本方来件。响应区分暂存、隔离、放行、拒绝和保全。发送簿先验证印鉴和来件绑定再更新本地状态；较旧的暂存凭据不覆盖较新的正式处置。
- `GET /v1/delegations/{grantId}/receipts/{id}` 供代递站凭已登记授权查收授权清单内具体签发件的回执，TLS 证书站点必须等于授权的 `relay`。该端点不返回材料正文；授权撤回或到期只阻止新的代递动作，不改变已批准清单的历史查收范围。

## 本地复核与交付

以受信任的本地服务账户运行 CLI。使用 `holdings` 查询隔离声明，`review` 读取包含 `id`、`digest`、`decision`、`operator`、`reason` 的处置记录，`decision` 可为 release 或 deny。复核需匹配当前隔离条目和原签发摘要。重复提交同一处置可以取回原回执。

`export` 输出已经放行、正文及印鉴都通过检查的材料。导出返回下一页所用的签收序号。材料正文以 Base64 输出，不接收对端提供的文件名或路径。`audit` 核对回执链与原签发证据，`audit-stream` 核对每条传输流的连续处置和水位。输出包括已检查的范围和问题，发现完整性问题时退出码为 2。分页核验可在受信任的本地数据库内定位异常，另行保管真实的对外签收凭据才能比对数据库尾部是否被截断。导出的每件材料附带 `deliveryPaths`，列出该签发件经哪些路径（原站直连或哪一份代递授权）到达及重试计数。

## 有限代递（协作站代递原站已签发材料）

当对接网关的 TLS 连接属于协作代递站、而材料仍是原站签名且走原传输流时，基线的“连接证书站点必须等于报文 `from`”绑定会拒绝代递。为此新增**有限代递授权**：授权是一份由原站报文密钥签名的授权书，安全员在接收网关登记批准，网关把授权、审批印鉴、撤回印鉴和每条到达路径的哈希链事实保存在接收库中（库版本 2，旧库打开时自动迁移；信任目录首次绑定不变）。

授权声明 `claims` 字段为 `version`(1)、`grantId`、`origin`（原站）、`relay`（代递站）、`receiver`（接收站，须等于 `localStation`）、`stream`（原传输流）、`keyId`（原站签名密钥）、`validFrom`、`validUntil`（UTC 三位毫秒）、`items`（`[{id,digest}]`，逐件钉住具体签发件的材料编号与规范声明摘要）。授权书与报文帧同构：`{claims, signature}`，签名覆盖键名递增的规范 JSON。

操作流程：

1. 原站在发送簿 `stage` 签发整批材料，用 `frame` 导出每份完整帧交给代递站；用 `node bin/sender.js grant 发送配置 授权编号 代递站 传输流 生效时间 截止时间 材料编号...` 生成并持久化原站签名的授权书（重复同参返回原书，同编号不同书报 `grant_id_used`）。
2. 安全员在受控主机登记批准：`node bin/gateway.js delegate 接收配置 授权书.json [审批经办人]`。网关重新核验原站签名、密钥时窗以及原站/代递站/接收站/路由维度，并用回执印鉴对 `delegation-approved` 审批声明签名留痕；重复登记同书幂等。
3. 代递站用自己的合成/真实客户端证书运行 `node bin/relay.js deliver 代递配置 签发帧.json`，仍提交到 `POST /v1/frames`。网关先独立验证原站签名与原路由，再按 TLS 指纹确定连接站：等于 `origin` 时走原站直连；否则必须命中一份当前有效、未撤回且清单包含该 `id+digest` 的授权，否则分别拒绝。代递成功的响应在原有流水结果外附带 `delivery: { path, grantId }`。
4. 代递站用 `node bin/relay.js grant-receipt 代递配置 授权编号 材料编号` 只查授权清单内回执；`gateway delegations 接收配置 [授权编号]` 查看授权及 `active/pending/expired/revoked` 状态；`gateway paths 接收配置 来源站 传输流` 分页查看路径事实链；`gateway delegation-audit 接收配置` 核验授权签名、审批/撤回印鉴与路径哈希链（问题也并入 `audit` 的 `issues`，有问题退出码 2）。
5. 撤回：写 `{grantId, operator, reason}` 文件后执行 `node bin/gateway.js revoke-delegation 接收配置 撤回.json`，网关以回执印鉴签署 `delegation-revoked`；重复同处置取回原凭据。

保证边界：

- 两条合法路径到达的是同一份原站签发件：按 `(route,id)` 与规范摘要幂等落入同一 `packets` 流水、同一水位与同一条签收链；同一正式放行回执只产生一次，重复投递返回 `replayed:true`。每条“签发件 × 路径（× 授权）”在 `delivery_paths` 中保留首见时间、授权归属和累计到达次数，并以全局哈希链串联。
- 代递权限严格限定在授权维度与清单内：清单外的同流材料在入库前被拒（`delegation_item_not_listed`）；代递站不能借成功投递查询原站其他回执或下载正文——普通回执端点仍按代递站自有路由判定（通常 `receipt_absent`），授权回执端点只开放清单编号，且没有任何 HTTP 端点返回材料正文。
- 撤回或到期后，代递站的新 `POST /v1/frames` 一律拒绝（`delegation_revoked` / `delegation_expired` / `delegation_not_active`）；原站自身直连仍按登记的站点证书、报文密钥与接收时窗办理，不受授权状态影响。
- 代递授权不改变处置规则：`review-required` 件经代递到达仍是 `held`，必须由本地经办人 `review` 放行后才推进水位和导出；协议/媒介硬拦截同样不能经授权放行。
- 已合法办成的代递记录在撤回/到期后仍可审计与导出：`export` 与 `audit` 独立复核原站 Ed25519 签名、授权书签名、审批/撤回印鉴和路径链，持续证明“材料由原站签发、由哪一个代递站凭哪一份授权递送”。
