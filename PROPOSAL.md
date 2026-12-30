# 项目申报书：moonsigma

## 1. 项目名称
**moonsigma** — 纯 MoonBit 实现的 Sigma 2.0 通用日志检测规则引擎与 SQL 查询编译器

## 2. 项目简介
`moonsigma` 是一个零外部依赖、支持 `js` / `wasm-gc` / `native` 的 Sigma 2.0 规则库。它直接解析标准 Sigma YAML/JSON 规则，完成语义校验，然后提供两条执行路径：（1）对任意 JSON 日志事件流做内存评估并返回命中溯源；（2）将规则安全编译为 SQLite / StandardSQL 的 `WHERE` / `SELECT` 查询。

## 3. 项目方向与通用性说明
- **项目方向**：安全与运维基础设施 / 通用日志规则检测引擎与查询编译器。
- **生态定位**：在 `mooncakes.io` 检索 `sigma` 可见 `yadidyc/hostsentinel`（聚焦主机遥测归一化与 `event_count`/`temporal` 关联规则），以及 `Frank6068/moonlogql`（Loki LogQL）和 `Hjyyutr/moonyara`（二进制 YARA）。生态尚缺一个**与特定事件模型解耦、完整支持 Sigma 2.0 修饰符链且能下推到 SQL** 的基础库。
- **通用性**：面向所有结构化 JSON / 关系型日志（Windows 进程审计、CloudTrail、Linux 审计、K8s 审计、Web 访问日志、网关防火墙），换规则文件即可复用，不绑定特定业务字段。
- **明确不做的范围**：不构建完整 SIEM 存储与前端控制台，不做网络抓包/日志采集 agent，也不接第三方商业 SIEM（如 Splunk/Elasticsearch）的网络客户端；本期专注于规则语义准确、可解释评估与 SQL 安全下推。

## 4. 预期使用场景
1. **浏览器 / WASM 离线应急排查**：安全人员把导出的 JSONL 事件和 Sigma `.yml` 规则包直接加载进前端工具（编译为 `wasm-gc` 或 `js`），本地运行 `RuleEngine::evaluate_batch` 输出带命中字段和规则级别的高危告警 JSON，无需把敏感日志上传后端。
2. **CI/CD 与微服务日志审计门禁**：在构建或预发阶段把容器/CloudTrail/K8s 审计日志喂给 `moonsigma`，通过 `validate_rule` 检查规则合法性，并对疑似提权、反向 Shell、异常大流量导出的事件产出可溯源告警（精确到 `selection.field` 与触发值），阻断高危变更。
3. **关系型日志库的 Sigma-to-SQL 下推查询**：开发者提供 `field_map` 与 `keyword_columns` 配置，调用 `compile_to_sql_select` 将同一份 Sigma 规则直接下推到 SQLite / PostgreSQL 等关系型日志表；针对 `base64offset`、`windash` 自动展开 `OR` 条件，并在 `LIKE` 转义与 NULL 安全 `NOT` 上保证与内存引擎一致。

## 5. 拟实现的核心功能与技术路径
- **纯 MoonBit YAML 1.2 子集解析与 JSON 互通**：按缩进解析块映射/序列、流式集合、块标量、单双引号转义和多文档 `---`，支持精确行列报错，无需外部 FFI。
- **Sigma 2.0 条件解析与量词求值**：递归下降解析 `not > and > or`、括号、`1 of` / `all of` / `N of` / `them` 及通配符选择集，并检测未定义/未使用选择集。
- **完整修饰符与编码流水线**：实现线性空间 O(N·M) 通配符匹配（防指数回溯）、`utf16le`/`wide`/`utf16be`/`utf16`、`base64`、Sigma 三相位移 `base64offset`（保证任意字节对齐 0/1/2 均无漏报）、`windash`、`expand`、`cased`、`all`、`exists`、数值比较 `lt`/`lte`/`gt`/`gte`。
- **IPv4/IPv6 CIDR 与有界正则引擎**：严格校验并按位掩码匹配 IPv4/IPv6（含 `::` 压缩与内嵌 IPv4）；用 Thompson NFA 实现 `|re`，在 `(a+)+b` 类恶意输入下保证多项式时间无 ReDoS 风险。
- **SQL 编译器与差分验证闭环**：支持 SQLite（`=`/`INSTR`/`GLOB` 精确区分大小写）和 StandardSQL 方言；对 `cidr`/`re` 显式报错而非静默生成错误 SQL；配套 `scripts/diff_verify_sqlite.py` 用真实 `sqlite3` 对 20 条规则 × 20 条事件做自动差分核验（0 差异）。

## 6. 原创 / 移植说明
**基于公开规范的原创 MoonBit 实现**（未移植或复制其他开源项目的代码）。语义设计参考了 Sigma 2.0 公开规范及 `pySigma` 的行为定义，全部解析器、NFA 正则、CIDR、评估器与 SQL 编译器均使用 MoonBit 独立编写。

## 7. 参考项目与许可证说明
- **Sigma Specification v2.0.0** — <https://github.com/SigmaHQ/sigma-specification> — 许可证：CC-BY-4.0 / MIT（规范文档与测试思路参考）
- **pySigma** — <https://github.com/SigmaHQ/pySigma> — 许可证：LGPL-2.1（仅对照修饰符与条件语义，未复制源码）
- **本项目许可证**：Apache-2.0

## 8. GitHub 仓库链接
- 仓库地址：<https://github.com/Andrew-hubs/moonsigma>
- 工程交付：按功能模块拆分为 **11 个实质性有效 commits**（每个 commit 均通过 `moon fmt` / `moon check` / `moon test`），包含 GitHub Actions CI、36 项单元测试与一致性测试、20 规则 × 20 事件 SQLite 差分验证脚本及可运行 CLI 示例（`moon run cmd/main`）。
