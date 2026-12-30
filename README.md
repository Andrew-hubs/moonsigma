# moonsigma

Pure MoonBit **Sigma 2.0** threat detection rule parser, streaming JSON event evaluator with match provenance, and SQL query compiler.

纯 MoonBit 实现的 **Sigma 2.0** 通用日志威胁检测规则引擎：零第三方依赖，支持 `js` / `wasm-gc` / `native` 多后端，内置 YAML 解析、20 个 Sigma 字段修饰符（含 `base64offset`、`wide`、`windash`、IPv4/IPv6 `cidr`、ReDoS 安全的 Thompson NFA 正则）、带命中溯源的 JSON 事件流评估器以及 SQLite / StandardSQL 查询编译器。

## 为什么做 moonsigma

在安全运营（SOC）、云审计和 CI/CD 门禁里，Sigma 是最通用的跨平台日志检测规则格式，但已有工具链几乎都绑定 Python（`pySigma`）或 JVM/Go 服务，很难直接嵌入浏览器端离线排查工具、WASM 边缘网关或 MoonBit 服务。

在 `mooncakes.io` 调研中：
- 已有 `yadidyc/hostsentinel`（聚焦主机遥测归一化与 Sigma 子集关联规则 `event_count`/`temporal`）与 `Frank6068/moonlogql`（Loki LogQL）、`Hjyyutr/moonyara`（二进制 YARA 规则）；
- 尚无**独立、通用、可编译到 SQL** 的 Sigma 2.0 单事件检测规则引擎库。

`moonsigma` 填补这个空白：不耦合特定主机事件模型，直接以标准 `Json` 事件和 Sigma 2.0 YAML/JSON 规则为输入，同时输出**可解释的命中溯源**和**可执行 SQL**。

## 功能概览

| 模块 | 文件 | 核心能力 |
| --- | --- | --- |
| 核心 AST & 类型 | `types.mbt` | `SigmaRule`、`Severity`、`LogSource`、`Modifier`、`ConditionExpr`、`MatchResult`（含 `to_json()`） |
| YAML 1.2 子集解析 | `yaml_parser.mbt` | 块映射/序列、流式 `[]`/`{}`、单双引号转义、块标量 `\|`/`>`、多文档 `---`、`YamlValue <-> Json` 互通 |
| 条件表达式引擎 | `condition.mbt` | 词法/递归下降解析，`not > and > or` 优先级，括号、`1 of`、`all of`、`N of`、`them` 与通配符选择集 |
| 字符串与编码修饰符 | `modifiers.mbt` | O(N·M) 线性空间通配符匹配、`utf8`/`utf16le`/`wide`/`utf16be`/`utf16`、`base64`、三相位移 `base64offset`、`windash`、`expand`、`cased`、`all`、`exists` |
| CIDR 与正则引擎 | `cidr.mbt`, `regex.mbt` | 严格 IPv4/IPv6 CIDR 掩码匹配（支持 `::` 压缩与内嵌 IPv4）；纯 MoonBit Thompson NFA 正则（杜绝回溯 ReDoS）；`lt`/`lte`/`gt`/`gte` |
| 规则加载与校验 | `rule_parser.mbt` | 单/多文档 YAML 与 JSON 规则加载，语义校验（未定义选择集、未使用选择集、非法 CIDR/正则、冲突修饰符） |
| 事件评估器 | `evaluator.mbt` | 精确键与点路径嵌套字段解析、数组展平、关键词全文检索、命中溯源 `MatchResult`、`RuleEngine` 按 `logsource` 过滤批处理 |
| SQL 编译器 | `sql_compiler.mbt` | 支持 `Sqlite` / `StandardSql` 方言、字段映射、标识符/字面量/`LIKE` 转义、NULL 安全的两值布尔 `NOT`、`base64offset`/`windash` 自动展开 |

## 安装

```bash
moon add Andrew-hubs/moonsigma
```

或在 `moon.pkg` 中引入：

```moonbit
import {
  "Andrew-hubs/moonsigma" @sigma,
}
```

## 快速上手

### 1. 解析、校验与评估 Sigma 规则

```moonbit
fn main {
  let yaml =
    #|title: Encoded PowerShell Command
    #|level: high
    #|logsource:
    #|  category: process_creation
    #|  product: windows
    #|detection:
    #|  selection_img:
    #|    Image|endswith: '\powershell.exe'
    #|  selection_payload:
    #|    CommandLine|base64offset|contains: 'powershell'
    #|  condition: selection_img and selection_payload

  try {
    let rule = @sigma.parse_rule(yaml)
    let issues = @sigma.validate_rule(rule)
    println("validation issues: \{issues.length()}")

    let encoded = @sigma.encode_base64(@sigma.utf8_bytes("xpowershell -nop"))
    let event : Json = {
      "Image": "C:\\Windows\\System32\\powershell.exe",
      "CommandLine": "powershell.exe -enc " + encoded,
    }
    let result = @sigma.evaluate_with_trace(rule, event)
    println(result.to_json().stringify())
  } catch {
    err => println("error: \{err}")
  }
}
```

### 2. 编译为 SQL 查询

```moonbit
let cfg : @sigma.SqlCompilerConfig = {
  dialect: Sqlite,
  table_name: "process_events",
  field_map: Map([
    ("Image", "process_path"),
    ("CommandLine", "cmdline"),
  ]),
  keyword_columns: ["cmdline"],
  placeholders: Map([]),
}
let sql = @sigma.compile_to_sql_select(rule, config=cfg)
```

> 注：SQLite 方言下，大小写敏感匹配（`cased` / `base64` / `base64offset`）会自动生成 `=`、`INSTR(...) > 0` 或 `GLOB`，不依赖 `PRAGMA case_sensitive_like`；所有值谓词均显式附带 `IS NOT NULL`，避免 SQL 三值逻辑导致 `NOT` 语义漂移。`cidr` 与 `re` 在 SQL 编译时会明确抛出 `CompileError`，而非生成静默错误的 SQL。

## 可复现示例与验证命令

```bash
# 类型检查与格式检查
moon fmt && moon check

# 运行全部单元测试与真实规则一致性测试（JS / Wasm-GC）
moon test --target js
moon test --target wasm-gc

# 运行内置 5 规则 × 7 事件端到端 CLI 演示
moon run cmd/main

# 运行 SQLite 差分验证（20 条规则 × 20 条事件，需 Python 3）
python scripts/diff_verify_sqlite.py
```

示例规则与事件文件位于 [`examples/`](examples/)：
- [`examples/powershell_encoded.yml`](examples/powershell_encoded.yml)
- [`examples/cloudtrail_iam.yml`](examples/cloudtrail_iam.yml)
- [`examples/sample_events.jsonl`](examples/sample_events.jsonl)

## 验证结果

- `moon check`：0 errors, 0 warnings
- `moon test --target js`：36/36 passed
- `moon test --target wasm-gc`：见 CI 与本地验证输出
- `python scripts/diff_verify_sqlite.py`：20/20 条规则（覆盖 `endswith`、`startswith`、`contains|all`、`cased`、`GLOB`、`base64`、`base64offset`、`windash`、转义通配符、`%`/`_` 字面量转义、`null`/`exists`、数值范围、NULL 安全取反、关键词、`1 of`、`2 of`）在 MoonBit 内存引擎与真实 SQLite 执行结果间 **0 差异**。

## 参考规范与开源合规

- **Sigma Specification v2.0.0**（<https://github.com/SigmaHQ/sigma-specification>，CC-BY-4.0 / MIT）：规则结构、修饰符与条件语法规范参考。
- **pySigma**（<https://github.com/SigmaHQ/pySigma>，LGPL-2.1）：语义边界与转换行为参考。

本项目未复制 `pySigma` 源码，全部模块均基于公开规范在 MoonBit 中从零独立实现，采用 **Apache-2.0** 许可证发布（见 [`LICENSE`](LICENSE)）。
