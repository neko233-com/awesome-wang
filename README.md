# Awesome Wang

A community-maintained, Git-distributed directory of reusable [Wang](https://github.com/neko233-com/wang-mig) modules. The single machine-readable catalog is [catalog.json](catalog.json). It contains repository links, module subdirectories, exact source revisions and the declared package name/version; it is not a binary registry, package resolver, endorsement, or compatibility guarantee.

Every entry below is a first-party seed from the Wang ecosystem. Independent community contributions are welcome; the seed list is not evidence of independent adoption.

The initial directory covers audio, multimedia, image codecs, reliable datagrams and S3 request signing.

Discover the exact revision in the catalog and follow the module repository's own installation guide and Wang toolchain declaration. The directory does not execute module code. See [CONTRIBUTING.md](CONTRIBUTING.md) for adding a module. Validation starts disabled. Once activated, the trusted default-branch scanner checks at most one eligible PR per hour and publishes only an exact-head validation status. A separately authorized owner operator revalidates live no-bypass protection and performs the normal merge; no owner automation is installed yet.

## 中文

Wang 开源模块社区目录，支持 Git 仓库根模块以及同仓库的多个子模块。唯一机器可读目录是 [catalog.json](catalog.json)，记录仓库链接、模块目录、完整提交 SHA、声明的包名和版本，不提供二进制下载、依赖解析或兼容性担保。

目录初始记录均为 Wang 生态第一方模块，不代表第三方采用情况。欢迎独立开发者提交真实可公开访问的 Wang 模块。每次 PR 只新增一条目录记录；在分支保护和真实受控验收通过后，公开工作流只发布验证状态，另由已授权的维护者可信 CLI 核实后正常合并，更新、删除或非 GitHub 仓库由维护者人工审查。详见 [贡献指南](CONTRIBUTING.md)。
