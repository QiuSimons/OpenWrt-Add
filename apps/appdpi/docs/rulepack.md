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
| `[hookers_medium]` | 中置信钩子规则（块式语法，与 `[hookers]` 同构；默认不加载） |
| `[magic]` | 内容魔数判据（块式语法，`[rule M…]` 起块；并入 hooker 匹配链） |
| `[rfcports]` | 常用协议端口映射 |
| `[exts]` | URL 文件扩展名到应用的映射 |
| `[protocols]` | 内置协议识别规则 |
| `[identity]` | 历史保留段（原虚拟身份提取判据，引擎静默忽略） |
| `[port_watchers]` | 端口监听器元数据 |

### apps 段

`[apps]` 每行一个应用，列包括应用号、分类、名称、分组、规则数与 `coverage`。末尾的可选列 `ipcache` 控制该应用能否写入和继承 IP 关联缓存：

| 值 | 语义 |
|---|---|
| `node` | 识别出该应用后，把服务端的 `IP:端口` 记入关联表，供后续缺少域名线索的流继承归属 |
| `dns` | 该应用的 DNS 应答地址可以进入关联表，即允许从 DNS 学习 |
| `node,dns` | 节点识别与 DNS 应答两种来源都允许写入 |
| `-` | 不缓存，不参与关联表的写入与继承 |
| 缺这一列 | 旧行为，不做按应用的门控 |

`ipcache` 只影响关联缓存的写入与继承，不改变应用自身的识别判据。人工种子域名规则引用的应用会额外带上 `dns`，以免关闭 DNS 学习后失去原有的继承路径。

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

`trigger` 修饰行（可多行组合）：

- `trigger first_byte <字节[,字节…]>`：载荷首字节白名单，最多 8 个——命中的首字节进独立分派桶，最快路径；
- `trigger any`：不限首字节，进通配链（排桶后匹配）；
- `trigger dir c2s|s2c`：方向门，只在该方向的报文上参与；
- `trigger proto tcp|udp`：协议门，只在对应协议的载荷上参与。首字节分派库按协议分账，跨协议的字节序列语义完全不同，恢复判据时必须带上来源协议。

`cond` 的 `value` 必须装进 `width` 对应的位宽（width=1 → ≤0xff、width=2 → ≤0xffff），加载时越界即无效。零值条件只在有真触发（首字节/长度）时保留——单独存在时任何含 0 字节的载荷都会命中。

`[apps]` 的 `coverage` 列会标出判据来源：`rules`、`hooker`、`hooker_medium`（中置信，默认不加载）、`magic`（内容魔数）、`detector`、`exts`、`rfcports`、`ja3`、`subkeys`、`engine`。

### hookers_medium 段

`[hookers_medium]` 与 `[hookers]` 的块式语法完全同构，每条判据同样以 `[rule <ID>]` 开始（ID 用 `HM` 前缀区分来源；从 `[hookers]` / `[magic]` 移入的块保留原 ID），字段含义与 `[hookers]` 相同。区别只有两点：

- 引擎默认**不解析**该段，老引擎会把它当作不认识的段跳过；只有显式传入 `--medium-hookers`（OpenWrt 上对应 UCI `appdpi.main.medium_hookers=1`，默认 `0`，保存/重载后生效）才加载，并并入同一张 hooker 表。
- 只有中置信判据的应用在 `[apps]` 的 `coverage` 里标为 `hooker_medium`（默认关闭时不算有效判据）；开启后这类应用也可能被识别。
- 从 `[hookers]` 与 `[magic]` 中清理出的低特异度块也会整块移入本段（原 ID 不变）：例如只约束单个字节的偏移条件、仅有 `len eq` 而没有载荷条件，或若干弱条件组合仍达不到保留门槛的判据。它们默认不参与匹配，避免在未知协议上产生误归属；需要时再通过开关启用。

中置信判据是低置信候选，可能把流量归到错误应用：若配置了按应用的阻断/限速，误归属会波及正常流量，且部分原本计入 PCDN 行为检测的流量会被命名而移出该统计。因此默认关闭，需要更多应用识别时再手动打开。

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
