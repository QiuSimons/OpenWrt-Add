# 规则库与域名库格式

仓库在 `rules/` 下提供两份文本数据文件：

- `rules/appdpi.rulepack`：应用分类与识别规则库
- `rules/appdpi.urlpack`：域名后缀到应用/分类的映射库

两者都是可读的 UTF-8 文本，按行组织，便于版本管理、审查与差异比较。

## 规则库（appdpi-rulepack v3）

### 基本结构

第一行为版本头：

```text
#!appdpi-rulepack v3
```

随后按行使用 `[section]` 分段，每个分段第一行是列名（TSV，以制表符分隔）：

| 分段 | 说明 |
|---|---|
| `[meta]` | 规则库版本、统计与校验信息 |
| `[apps]` | 应用清单：应用号、中文名、分类、规则覆盖情况 |
| `[categories]` | 应用分类树 |
| `[rules]` | 识别规则：类型、匹配方式、模式、应用号与来源段 |
| `[detectors]` | 首字节分派等检测器元数据 |
| `[matchers]` | 匹配器元数据 |
| `[segments]` | 规则数据段元数据 |
| `[subkeys]` | 子键规则（主域名下的更细粒度匹配） |
| `[modules]` | 模块元数据 |
| `[ja3]` | JA3/JA3S 指纹映射 |
| `[hookers]` | 基于载荷首字节、偏移与长度条件的钩子规则 |
| `[rfcports]` | 常用协议端口映射 |
| `[exts]` | URL 文件扩展名到应用的映射 |
| `[protocols]` | 内置协议识别规则 |
| `[port_watchers]` | 端口监听器元数据 |

### rules 段列

```text
rule_id  type  match  pattern  app_id  app_name  segment  src_index  stride  strptr  status  note  raw_hex  app_name_zh
```

常见 `type` 包括 `domain`、`host`、`ip`、`ip6`、`payload`、`refer`、`ua`、`url`、`cn` 等。`status` 标识是否生效、待处理或未映射。

### hookers 段

`[hookers]` 使用块式语法，每条规则以 `[rule <ID>]` 开始：

```text
[rule H0001]
app 5
app_name 其它HTTPS
trigger first_byte 22
cond offset=5 width=1 value=0x2
cond offset=9 width=2 value=0x903
source 内置规则
```

支持字段包括 `app`、`app_name`、`trigger`、`cond`、`len`、`scan`、`branch` 与 `source`。条件之间为 AND；`branch` 可增加 OR 分支。

### meta 段

包含 `schema_version`、`source_version`、`inputs_sha256`、`rule_types`、`counts` 等键值。引擎读取 `source_version` 作为规则库版本，并检查 `inputs_sha256` 中是否包含 `hookers` 项。

## 域名库（appdpi-urlpack v1）

第一行为版本头：

```text
#!appdpi-urlpack v1
```

随后包含 `[meta]`、`[cats]`、`[urls]` 等分段：

```text
[meta]
version  20261129
...
[cats]
2123  新闻门户
...
[urls]
example.com  应用名  分类号
```

`[meta]` 中的 `version` 用于 OpenWrt 数据包版本计算；`[urls]` 每行是“域名后缀、名称、分类号”，提供按主域名的后缀匹配，在规则库未给出应用时补充归属。

## 数据生成与维护

- 规则库与域名库随仓库版本管理，由构建流程生成并校验。
- 生成规则库时，`openwrt/appdpi-rulepack/Makefile` 会调用 `tools/strip_orphan_apps.py` 去掉没有可用判据的应用，减少安装体积。
- 打包前由 `tools/export_apps.py` 从规则库导出 `openwrt/luci-app-appdpi/files/apps.json`，供 LuCI 面板读取。
- 不要手工修改规则库中的列数、`[hookers]` 块结构或版本头。

## 自定义应用

用户自定义应用不直接改写 `rules/appdpi.rulepack`，而是写入独立的 `/etc/appdpi/user.rulepack`。修改规则库数据包不会覆盖用户包。可通过 `appdpi custom` 命令或 LuCI 面板维护。

## 许可

- `appdpi.rulepack`：由互联网公开信息收集、提取、汇总而来，其许可协议保留原协议。
- `appdpi.urlpack`：由 [v2fly/domain-list-community](https://github.com/v2fly/domain-list-community) 的公开信息汇总而来，其协议为 MIT。
