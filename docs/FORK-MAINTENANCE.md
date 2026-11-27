# Fork maintenance（本 fork 的维护规范）

本仓库是 [github.com/idtusky/seatkey](https://github.com/idtusky/seatkey)，
上游为 [github.com/Laaaaksh/seatkey](https://github.com/Laaaaksh/seatkey)（MIT，原仓库仍活跃）。

目标：**长期跟随上游、冲突最小化、自己改的东西往回提时有干净的提交**。
请把所有 fork 特有改动与说明放在本文件，而不是写进上游已有的文档（README、
CONTRIBUTING、SECURITY 等）——那样每次同步上游都会冲突。AGENTS.md 是上游文件，
同样不要往里加 fork 内容。

## 分支模型

- `master` 是发布主线，永远等于“可发布”状态：只接受 `merge --no-ff`，**永不 rebase、永不 force-push**。
- 开发一律走 `feature/<名称>` 分支：测试全绿后 `merge --no-ff` 回 master，然后删分支。
- `hardening` 这类长期分支合完即删；不要让多条主线长期并存。

## 同步上游（每次上游动过就做，越小步越好）

```bash
git fetch upstream
git checkout master
git merge upstream/master --no-ff          # 不 rebase：保留上游 commit hash，无 force-push
# 冲突时见下；解决完：
go build ./... && go vet ./... && go test ./... && gofmt -l .
git push origin master
```

原则：**上游每次更新就同步一次**，不要攒。我们的改动集中在
`internal/license`、`internal/store`、`internal/web` 三个包；上游只有改到这些文件才可能冲突。

## 冲突处理

1. 冲突双方是谁：先看 `git log --oneline HEAD..upstream/master`（上游动了什么）。
2. 上游是事实改动（bug 修、依赖升级等）→ **以上游为准**，把我们的定制重新落上
   （我们的定制都有 purpose：防超卖事务、限流、登录锁定、CSRF、吊销清单）。
3. 上游重写了我们改过的同一逻辑 → 保留上游新结构，把我们的行为补进去，不要两边混合粘贴。
4. 解决后全量测试 + 交叉编译：`GOOS=windows go build ./... && GOOS=linux go build ./...`，
   相关包跑 `go test -race ./...`。
5. 冲突中不确定的取舍，不猜：先询问或回退到上游版本再补定制，**不要编一个折中行为**。

## 发布（tag → goreleaser）

打 tag 前检查——**先等 master 上的 CI 全绿再打 tag**（fork 本机没装 golangci，
CI 的 Lint job 是唯一的 lint 检查；打 tag 后才发现 lint 挂只能取消 release、重建 tag，
白白跑一遍构建）：

- [ ] master 的 CI（Lint + Test + Docker build）已 success。
- [ ] `.goreleaser.yml` 的 `release.github.owner` 是 `idtusky`（不是 `Laaaaksh`，否则发布会推到上游）。
- [ ] `.github/workflows/release.yml` 的 Docker tags 镜像名也是 `ghcr.io/idtusky/seatkey`
      （容易漏：goreleaser 和 README 都改了，workflow 里还有一处 —— v0.2.0 就踩过）。
- [ ] CHANGELOG 有对应版本段，标题用**无 v 前缀**的 `## [0.2.0] - 日期`。
      `scripts/release_notes.sh` 按 `## [0.X.Y]` 提取（v 已被调用方剥掉）；写成
      `## [v0.2.0]` 会静默 fallback 到 [Unreleased]，发布出 “Nothing yet.” 的空 notes —— v0.2.0 踩过。
- [ ] 上游没有同名 tag（`git ls-remote --tags upstream | grep vX.Y.Z`）；撞了就换版本号，不要覆盖。
- [ ] README 的镜像/链接指向 `idtusky`（badge、Releases、Dockerfile 镜像名）。
- [ ] 版本号在 `cmd/seatkeyd` 的 `version` 变量里对齐（发布时被 ldflags 覆盖，仅兜底显示）。

发布流程：

```bash
git tag -a v0.2.0 -m "..." && git push origin v0.2.0   # tag 触发 release.yml
```

发布后检查：

- [ ] Release notes 非空：`gh release view v0.2.0 --repo idtusky/seatkey --json body`
      不应是 “Nothing yet.”。若是，修 CHANGELOG 标题后用
      `gh release edit v0.2.0 --repo idtusky/seatkey --notes-file <(scripts/release_notes.sh 生成的临时文件)`
      修补，不必重跑构建。
- [ ] Docker 镜像可匿名拉取：`docker pull ghcr.io/idtusky/seatkey:v0.2.0`。GHCR 包默认私有，
      若组织 Packages 页的 seatkey 包还没设为 Public，需手动改一次（后续发布沿用）。
- [ ] 首次在 fork 发版前，确认仓库 Settings → Actions 已启用（否则 push/tag 不触发任何 run，
      `gh api repos/idtusky/seatkey/actions/runs` 一直为 0 —— 排查过）。

## 回馈上游

自己改的东西适合上游的，走 GitHub PR（idtusky/seatkey → Laaaaksh/seatkey）：
把改动整理成**单一主题**的 PR（例如“seat-limit 并发修复”单独一个，不要夹带
fork 专属的东西），并在 PR 正文说明动机与测试。上游合了之后，我们同步时自然消掉。

## 共识：哪些是 fork 定制（以后同步时要重新落上）

- 设备激活的事务化防超卖（`store.ActivateDeviceIfSeat` + `license.Activate`）。
- 登录限流与失败锁定（`web/ratelimit.go`、`web/lockout.go`）。
- 管理台 CSRF（`web/csrf.go`，表单带 token；改密码全会话失效）。
- 签名吊销清单（`store/revocations`、`license.RevocationList`、`GET /v1/revocations`、离线文件经 flash 传递）。
- 离线有效期默认 365 天可配（`offline_token_days`）。
- 安全头（nosniff/DENY/CSP）、API 输入长度上限、优雅停机、democli 设备一致性检查。