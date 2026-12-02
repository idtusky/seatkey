# Seatkey 授权契约与跨仓注意点（对接 uscreen）

- **在线激活与宽限期**：`/v1/activate`（以及校验/停用接口）返回签名后的 Ed25519 信封；在线令牌携带 7 天宽限期（`license.OnlineGracePeriod`），客户端可缓存签名响应实现离线容错。[来源: README.md, AGENTS.md]
- **信封兼容性约定**：`license.Token` 的 JSON 字段只增不删旧字段，因为签名覆盖原始 payload 字节，保持向后兼容。[来源: AGENTS.md]
- **可吊销的有限期离线激活**：离线令牌在配置窗口（`offline_token_days`，默认 365 天）或 License 到期前有效；吊销或释放席位写入 `revocations`，客户端可通过 `GET /v1/revocations` 与 `license.CheckRevocations` 拒绝早于 `revoked_at` 签发的令牌。[来源: AGENTS.md]
- **设备标识边界**：Seatkey 服务端只校验客户端传来的 `device_id` 字符串；服务端和参考 demo 不负责硬件指纹校验，**客户端（如 uscreen）必须自行在本地比对缓存令牌中的 `device_id` 与本机指纹**。[来源: uscreen/docs/seatkey-research.md]
- **[冲突记录]**：早期调研报告（`uscreen/docs/seatkey-research.md`，基于旧版 `c08ce91` v0.1.0）曾记录“离线令牌永久有效不可吊销（至 2126 年）”及“并发放号超卖”；当前 `seatkey` 仓库已迭代至 v0.2.0（`cb27d26`）并引入有限期离线令牌与撤销列表（`AGENTS.md`）。涉及离线吊销与并发限额时，**以 `seatkey` 当前源码为准**。[来源: seatkey/AGENTS.md vs uscreen/docs/seatkey-research.md]
