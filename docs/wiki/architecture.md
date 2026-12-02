# Seatkey 架构概览

- **定位**：单二进制自托管 License 服务器（Go + 纯 Go SQLite `modernc.org/sqlite`，无 cgo、无 Postgres）。[来源: AGENTS.md, README.md]
- **默认分支**：**`master`**（非 `main`），所有 CI、Worktree 与文档基准分支须写 `master`。[来源: AGENTS.md]
- **验证命令**：`make test`（`go test ./... -race -cover`）、`make lint`（`golangci-lint run ./...`，未装时降级 `go vet ./...`）、`make build`。[来源: Makefile]

## 模块边界
- `internal/store`：SQLite 持久化与 CRUD，不放业务规则；`devices` 有 `UNIQUE(license_id, device_id)`，停用为软删除（`deactivated_at`），重新激活须 upsert。[来源: AGENTS.md]
- `internal/crypto`：Ed25519 信封 `{payload, signature}` 签名与验签；**直接签原始 JSON 字节**，验签端不重新序列化，防止跨语言 canonicalization 偏差。[来源: AGENTS.md]
- `internal/license`：核心授权规则（席位上限、激活/校验/停用、离线激活与撤销核验）；新业务规则应放这里，不进 HTTP handler。[来源: AGENTS.md]
- `internal/webhook`：HMAC-SHA256 出站事件通知（fire-and-forget + 1 次重试）。[来源: AGENTS.md]
- `internal/web`：公开 `/v1/*` API 与服务端渲染 `html/template` 管理后台（两段渲染避免模板扁平命名冲突）。[来源: AGENTS.md]
- `cmd/seatkeyd` / `cmd/democli`：服务端入口与参考客户端。[来源: AGENTS.md]
