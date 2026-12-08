# SNI TLS/HTTP-2 Connection Pool Chaos Validator

本地真实 TLS + HTTP/2 的多租户 SNI 路由、证书轮换、路由版本隔离和连接池排空验证器。

它不是内存里的字段推演：`node:tls` 与 `node:http2` 会建立真实 TLS 1.3 握手和
ALPN `h2` 会话；证书由本机 OpenSSL 3 签发为真实 X.509/SAN 证书；负载生成器会
并发拉取 NDJSON 流并逐块校验序号、nonce、租户、集群、证书指纹、TLS 连接和响应头。

## 本轮实测结果

使用以下命令完成 5 轮加强混沌：

```bash
node scripts/chaos.mjs --rounds 5 --concurrency 64 --output artifacts/chaos-report.json
```

最新产物：

- 完整报告：`artifacts/chaos-report.json`（约 11 MB，含每请求结果、握手、池生命周期和连接分布）
- 精简验收摘要：`artifacts/validation-summary.json`
- 快速轮报告：`artifacts/chaos-quick.json`

5 轮结果：

| 指标 | 结果 | 门槛 |
| --- | --- | --- |
| 并发拉流作业 | 5264 | 全部执行 |
| 输出内容校验成功 | 5264 / 5264 | 错误内容零接受 |
| 不变量违规 | 0 | 必须为 0 |
| 预热正常复用率均值 | 95.83% | `>= 80%` |
| 证书/路由切换最大收敛 | 70.63 ms | `<= 5000 ms` |
| 路由解析 P99 最大值 | 0.0618 ms | 增加预算 `<= 3 ms` |
| 峰值池连接 | 8 | 全局上限 24 |
| 峰值等待获取请求 | 64 | 等待上限 512 |
| 每轮池侧上游 TLS 握手 | 24（服务端同样观测到 24） | 有握手预算和限流器 |
| 上游连接失败 | 0 | 故障注入后由重试/重连吸收 |

每轮池生命周期审计均为 `24 opened → 24 drain → 24 closed`；GOAWAY、配置失效和
集群退出触发的排空都有独立事件记录。

`npm test` 当前包含 13 个 `node:test` 用例，全部通过。

## 混沌场景每轮同时注入

1. 三个租户 `a.example.test`、`b.example.test`、`c.example.test` 真实并发拉流。
2. A 证书轮换到包含 `a.example.test` 与 `shared.example.test` 的重叠 SAN 证书。
3. B 做部分证书更新，新证书同时覆盖 `b.example.test`、`shared.example.test`、
   `overlap.example.test`。
4. C 做同 SAN、新密钥/新指纹的证书轮换和路由版本升级。
5. 提交 revision 更高的批次后，故意发送 revision 更低的 A 旧配置和迟到路由，
   验证单调版本围栏忽略乱序/回摆更新。
6. A 的路由原子分批切换到 `cluster-a-blue`，旧 `cluster-a` 被标记 inactive、
   发送 GOAWAY 并停止监听，模拟已退出集群。
7. B 短暂返回 HTTP 503 和 RST_STREAM。
8. C 上游发送 GOAWAY，池必须停止分配新流并在在途流结束后排空旧连接。
9. 网关真实关闭监听端口、下游会话和池，再在同一端口重启；客户端会话合并重连。
10. 重启后再提交 C 的 `c-r3` 路由版本，验证重连只使用当时完整生效的配置。

## 隔离键

池连接的身份键由以下 9 个维度确定性拼接：

```text
canonical SNI
tenantId
clusterId
routeRevision
upstream host:port
clusterEpoch
certificateId
SHA-256 certificate fingerprint
ALPN
```

因此，即使两个租户共享 `127.0.0.1:443`、共享 SAN 或共享证书，只要 SNI、租户、
集群、路由版本、端点代次或证书指纹任一不同，就不会复用同一条 HTTP/2 连接。

通配路由只用于选择路由；池条目保存的是本次请求的具体规范化 SNI。
`*.example.test` 不会把 `a.example.test` 的连接借给 `b.example.test`。

## 正确性机制

- `src/config.js`：SNI 大小写/尾点/IDNA 规范化、精确路由优先、最左单标签通配、
  单调 revision、原子快照合并、证书 SAN 覆盖、集群 active/epoch 围栏。
- `src/cert-factory.js`：用 OpenSSL 生成本地 CA 和带 SAN 的叶子证书，用
  `X509Certificate.fingerprint256` 记录真实指纹。
- `src/pool.js`：
  - 获取连接前和租约前再次检查当前配置；
  - 握手完成后校验真实对端 X.509 指纹、SAN 和 ALPN；
  - 每个身份键独立连接集合，HTTP/2 流容量按 `maxStreamsPerConnection` 限制；
  - 全局连接数、每身份连接数、并发握手数、每键/全局限速重连和等待队列均有上限；
  - 配置更新或上游 GOAWAY 立即把旧连接标记为 `draining`，不再分配新流；
  - 在途流计数归零后才关闭；超过明确 drain deadline 才强制关闭并记录；
  - 握手期间配置变化的连接不会成为新身份的可复用连接。
- `src/gateway.js`：下游也是真实 HTTPS/HTTP-2 服务，`SNICallback` 按当前 SNI
  选择当前证书上下文；请求流式 pipe，保留背压；GET 仅在响应头前做有界重试；
  响应注入网关身份和连接标记；重启时先发 GOAWAY、等待短流排空，再关闭/重建监听。
- `src/upstream-fleet.js`：真实上游 HTTP/2 TLS 服务，记录服务端看到的 SNI、ALPN、
  本地证书指纹和 TLS 连接 ID；支持证书轮换、GOAWAY、503、RST、握手拒绝和停监听。
- `src/loadgen.js`：每 SNI 维护真实客户端 h2 会话；建连按 SNI 合并，连接拒绝时
  指数退避重连；每个 NDJSON 块都校验序号、nonce、租户和全套上游/网关标记。
- `src/chaos.js`：编排乱序更新和故障，审计租约事件、握手记录、客户端输出、
  集群退出后流量、切换收敛时间、复用率、P99 和资源上限。

## 排空与不截断

切换提交是同步原子点。此后新请求会解析到新快照；旧连接可能仍承载提交前已取得的
在途流，但池不会再把新流放到旧连接。旧连接的关闭条件是：

1. 收到配置失效或上游 GOAWAY；
2. 状态变为 `draining`，从可用候选中移除；
3. 已登记的活跃流全部 release；
4. 调用 `session.close()`/socket 关闭并产生 `pool.closed` 审计事件。

混沌中的流延迟为毫秒级，因此正常轮次不会触发强制 drain。强制 deadline 只是防止
故障挂死的明确边界，且会在报告事件中保留 `drain-deadline-force-close`。

## 资源限制

混沌默认池限制：

```js
{
  maxConnectionsTotal: 24,
  maxConnectionsPerIdentity: 2,
  maxStreamsPerConnection: 6,
  maxWaitingRequests: 512,
  maxHandshakes: 8,
  reconnectPerKeyBurst: 3,
  reconnectPerKeyPerSecond: 24,
  reconnectGlobalBurst: 16,
  reconnectGlobalPerSecond: 96,
  connectTimeoutMs: 3000,
  drainTimeoutMs: 8000
}
```

`test/pool-tls.test.js` 单独把流容量设为 1、等待上限设为 5，验证 8 个并发获取中
恰好 3 个收到 `POOL_WAIT_LIMIT`，其余 5 个排队并在持有者释放后全部获得租约；
连接数始终为 1，没有通过重置全部流或串行化请求满足隔离。

## 运行

要求 Node.js `>= 20.19`（开发环境为 Node `v24.16.0`）和 `openssl` 命令
（开发环境为 OpenSSL `3.5.5`）。项目零运行时第三方依赖。

```bash
npm test
npm run chaos:quick
npm run chaos
npm run report
```

直接运行：

```bash
node scripts/chaos.mjs --quick
node scripts/chaos.mjs --rounds 5 --concurrency 64 --output artifacts/chaos-report.json
node scripts/chaos.mjs --rounds 3 --time-scale 0.5 --seed 72013
```

常用参数：

- `--rounds N`：顺序重复混沌轮数。
- `--concurrency N`：负载 worker 并发数。
- `--time-scale X`：压缩混沌时间线（测试使用 `0.25`）。
- `--seed N`：随机种子；轮次种子会按轮次派生。
- `--output PATH`：完整 JSON 报告路径。
- `--quick`：1 轮、低并发、压缩时间线和较小握手预算。

报告退出码为 `0` 当且仅当硬不变量和可用性预算通过；否则 CLI 打印违规并以非零码退出。

## 测试文件

- `test/config.test.js`：SNI 规范化、路由优先级、乱序 revision、完整身份键、
  inactive/missing 配置和路由 P99。
- `test/pool-tls.test.js`：真实握手复用、跨 SNI/租户/集群/版本隔离、错误指纹拒绝、
  GOAWAY 排空替换、排队与连接上限。
- `test/chaos-e2e.test.js`：调用 `runChaos` 的小型真实端到端验收。

## 代码结构

```text
package.json
README.md
scripts/
  chaos.mjs             # 混沌 CLI
src/
  util.js                # 规范化、百分位、信号量、令牌桶、随机数
  cert-factory.js        # 真实 OpenSSL CA/SAN 证书签发
  config.js              # 版本快照、SNI 路由、完整身份
  telemetry.js           # 请求/握手/池事件和汇总
  upstream-fleet.js      # 真实 HTTP/2 TLS 上游与故障注入
  pool.js                # 身份键连接池、排队、限流、排空
  gateway.js             # SNI TLS 网关、流式转发和重启
  loadgen.js             # 真实并发拉流与内容校验
  chaos.js               # 乱序更新场景和不变量审计
test/
  config.test.js
  pool-tls.test.js
  chaos-e2e.test.js
artifacts/
  chaos-report.json       # 5 轮完整报告
  validation-summary.json
  chaos-quick.json
```

## 与生产代理的对应关系

本地实现验证的是可移植的控制面和数据面不变量：配置版本必须原子提交，池键必须覆盖
完整连接身份，旧连接只能按流边界排空，握手后的实际证书必须再次围栏，重连必须重新解析
当前快照。接入 Envoy/其他代理时，应把这些规则映射为 SNI 路由、cluster/filter chain
版本、TLS 证书轮换、连接池键、`GOAWAY`/drain 状态和有界队列/重连策略，而不能只按
`host:port` 复用连接。
