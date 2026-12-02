# TraceSpec：APT 日志分析与证据追溯

TraceSpec 使用 Python 标准库离线分析日志。DataCon 入口生成官方格式的预测。调查入口用于演示如何从日志发现候选、定向查询身份、核验字段关系并维护证据依赖。`active` 根据现有字段选择身份查询路径，攻击和业务解释以待核验假设呈现。

**2026-12-02 新增 LLM 入口**：`tracespec.agent` 已提供 OpenAI 兼容客户端、攻击/业务竞争解释、迭代只读补证、字段及行为模板验证、全局费用/时间预算与规则回退，并接入比赛入口。API 配置当前留空，真实模型效果尚未测得。实现边界与配置见 [LLM 使用说明](docs/LLM_AGENT.md)。

```powershell
python -B -m tracespec agent --logs data/agent_demo.jsonl --replay data/agent_replay.json --output output/agent_replay_demo.json
```

上面的重放命令不调用真实模型，用模拟响应演示“查文件历史→查启动进程活动→验证字段→追加预测”。比赛入口无有效 API 配置时保持规则基线。现有 v8 tar 尚未重新打包本次新增代码。

## 项目结构

| 目录 | 内容 |
|---|---|
| `tracespec/contest/` | DataCon 入口、官方索引适配及场景级运行诊断 |
| `tracespec/contest/detectors/` | Windows、Linux、认证和持久化等比赛检测 |
| `tracespec/telemetry/` | 共享事件模型、字段标准化和行为线索 |
| `tracespec/investigation/` | 只读查询、取证规划、调查与策略对照 |
| `tracespec/evidence/` | 字段溯源、证据依赖及撤回 |
| `tracespec/agent/` | LLM 客户端、迭代调查、场景索引、验证与预算回退 |
| `tests/contest/`、`tests/investigation/` | 对应的入口、检测和调查回归 |

## 快速运行

在本工作区，使用 Python 3.11 或更新版本：

```powershell
python -m tracespec analyze --logs data/synthetic_logs.jsonl --output output/demo.json
python -m tracespec compare --logs data/synthetic_logs.jsonl --truth data/synthetic_truth.json --output output/comparison.json
python -m unittest discover -s tests -v
```

原始 `evidence_demo.py` 与 `example_logs.jsonl` 保留。新数据不使用 `review=true` 或答案标签触发候选；`synthetic_truth.json` 只传给比较器，不传给候选发现、查询或验证模块。

## DataCon 运行入口

`tracespec.contest` 复用官方索引读取器，从 `DATA_PATH` 的各场景读取 `Label_Index.json` 和原始日志。Linux 检测关联登录会话、进程、文件写入和 Zeek TLS。Windows 检测关联 DLL、脚本、可执行文件落地后的启动与后续活动，以及计划任务和服务注册。认证检测关联同一来源的多账号认证失败与后续成功登录。

每个场景输出一份 `predict.json`，全部完成后写空的 `done.txt`。标准错误日志记录每场的索引数、成功解析数、跳过数、选中数和耗时。可独立定位的单条 JSON 解析失败会被跳过，无法读取的日志源或无效索引会记录场景失败。

### 比赛行为覆盖

| 行为 | 判定需要的关联 |
|---|---|
| 横向移动 | 两端观察到同一 RDP 或 SSH 连接，目标登录成功后出现同会话异常活动 |
| 内网探测 | 同一活跃端点进程和网络侧多目的服务探测相互印证 |
| 凭据访问 | 异常进程访问敏感凭据进程，随后同一发起进程写入对应转储记录 |
| 跨进程执行 | 源和目标进程身份匹配，目标进程另有独立异常活动 |
| 异常 DNS 与周期性外联 | 采集器内连接标识、端点进程及查询模式或外联时序一致 |
| 数据收集、暂存与外传 | 同一进程读取文件并写入归档。外传还需出站方向证据，并匹配文件哈希，或观察到同进程读取该归档且网络侧完整记录同名文件 |
| Web 服务异常执行 | 同一服务实例写入脚本、服务日志收到对应请求，随后派生异常子进程 |
| 管理员组成员变更后使用 | 特权组变更成员 SID 与后续登录及异常会话活动一致 |
| WMI 事件订阅 | 过滤器、消费者及绑定一一对应，随后观察到匹配的进程启动 |

各条关联按场景可见字段独立判断。WMI 订阅或账号组变更缺少相应审计事件时，相应结论仍为待证。

Windows 审计日志清除或已证实的审计策略削弱归入 `TA0112`。有元数据、落地和启动证据的工具伪装归入 `TA0005`。Linux 持久化可以由启动依赖注册和同名服务实际启动相互印证。战术证据保留首条高分候选，后续优先选不同动作，再用同一动作的跨采集器记录填补剩余名额。物理记录集合独立保留。

历史威胁情报也可用于补充战术候选。ArcaneDoor 规则在其公开活动期内关联端点外连、Zeek 连接、TLS 与服务器证书，并要求同一主机有唯一符合条件的交互会话，其中同时出现 `lina`、配置查询和 `crash_dump`。网络侧只使用 Talos 列为可能由攻击者控制的地址。规则为已选中的进程启动记录补充 T1556 和 T1014 的候选战术，分值低于直接观测到的行为。两次相同组件调用可各占一个候选位。该判断属于活动上下文推断，认证和转储是否实际遭修改仍需要独立取证。[Cisco Talos 调查](https://blog.talosintelligence.com/arcanedoor-new-espionage-focused-campaign-found-targeting-perimeter-network-devices/) · [MITRE 活动记录](https://attack.mitre.org/campaigns/C0046/) · [T1556](https://attack.mitre.org/techniques/T1556/) · [T1014](https://attack.mitre.org/techniques/T1014/)

```powershell
$env:DATA_PATH = (Resolve-Path -LiteralPath 'material/train').Path
$env:ANSWER_PATH = Join-Path (Get-Location).Path 'output/a_tracespec'
python -m tracespec.contest
foreach ($scenario in 'A1', 'A2', 'A3') {
    python 'material/参赛者初始Docker/scoring/score_predictions_v2.py' --gold "material/train/$scenario/Label.json" --prediction "output/a_tracespec/$scenario/predict.json"
}
```

官方评分单独读取训练标签。基础规则无需模型接口，`Dockerfile` 沿用官方基础镜像与路径契约，只将程序和官方读取器打入镜像。

```powershell
docker build -t tracespec-datacon:local .
```

### 盲测前回归

先用独立合成日志检查跨源关联，再用官方 A 榜评分器对照已有版本。合成样例覆盖不透明记录 ID、主机名和时间变化、日志与索引重排、采集源缺失、跨主机及跨启动周期的误关联。Windows 新增的 DLL 关联依赖同一主机的模块记录、同路径写入和进程出生记录。计划任务和服务注册需要观察到同一主机上的后续启动。

合并同一路径的相邻写入时，先比较进程映像、PID、会话和已知实例标识。若记录支持不同写入者，写入来源保留待证。来自同一采集器且早于活动的进程终止记录，可以否决同实例关联。独立成立的检测证据仍可单独进入预测。

```powershell
python -B -m unittest discover -s tests/contest -v
```

镜像验收时对每个场景只读挂载 `data/` 和 `Label_Index.json`，在禁用网络的条件下运行。核对 `predict.json` 的实际内容、逐场耗时和空 `done.txt`。本机评分仍在容器外读取 A 榜标签。

## 当前流程

1. `telemetry/events.py` 读取 JSONL，统一带时区时间，保留原始字段、文件、行号和原始行哈希。重复 ID 和无时区时间会报错。
2. `telemetry/signals.py` 从全部记录发现编码 PowerShell、凭据访问命令、任务创建、脚本或可执行文件写入等宽松候选，按有作用域的进程实例聚合。规则触发只说明需要调查。
3. `investigation/store.py` 在内存 SQLite 中建立索引，再切换到只读模式。工具只允许查询近期登录、进程实例、登录会话与进程活动。
4. `investigation/planning.py` 在固定查询顺序和字段自适应查询之间切换。查询限定 host、boot_id、process_key 或 session，拒绝身份歧义、显式字段冲突和已观察到的生命周期矛盾。
5. `evidence/ledger.py` 保存证据的 AND/OR 支撑组合与结论依赖。有替代组合时保留结论，全部组合失效后撤回依赖结论。
6. 输出候选行为、来源假设、验证关系、查询轨迹和身份时间线。正常业务解释仍未排除时，不输出已确认攻击。

`identity_timelines` 表示共享身份的事件及其时间顺序，不代表事件之间已经证明攻击因果关系。`logged_source` 是登录遥测记录的来源，也不代表来源主机已经确认被攻陷。

## 规范化输入

最少需要 `id`（可选）、`at`、`kind`、`host`。缺少 ID 时会生成调查用 ID 并标记 `generated_id=true`，不能将其自动视为官方记录 ID。整数 ID 会转成字符串；转换后冲突会拒绝加载。

身份调查要求可靠的 `boot_id` 作用域。没有启动周期或可验证有效期的会话，保留未决；官方日志不直接提供时，需要由适配器依据真实遥测构建作用域。不能填一个常量来假装生命周期已验证。

进程关联用 `process_key`（进程实例标识），不把裸 PID 当作唯一身份。会话用 host + boot_id + session；主机名、账号、进程键的规范化规则需根据官方字段语义制定。

支持事件种类：`login`、`process`、`process_end`、`file_write`、`network`、`task_create`。成功登录需要 `outcome="success"`。进程/文件等记录可带 `session`、`account`、`process_key`、`image`、`command`、`path`。未知原始字段保留在 `Event.raw`，不自动进入分析上下文。

```json
{"id":"F01","at":"2026-10-01T09:01:00Z","kind":"file_write","host":"APP01","boot_id":"B1","process_key":"proc-101","path":"C:/ProgramData/stage.ps1"}
```

`config/nested_adapter.example.json` 展示嵌套字段与事件类型映射：

```powershell
python -m tracespec analyze --logs path/to/logs.jsonl --adapter config/nested_adapter.example.json --output output/mapped.json
```

这份映射配置是格式示例，尚不是任何官方数据适配器。其他格式可以新增适配器并输出同一 Event 结构。

## 预算与对照

`--budget` 是每个候选的工具查询上限，默认 4；首次候选登录查询也计费。`--max-rows` 限制每次返回记录，默认 100。查询结果截断时，不将返回的第一条当作唯一匹配。依赖进程继承会话的归因需要完成活动/生命周期检查，预算不足则保留未决。

当锚点自带会话号时，两种规则策略都检查截至锚点时间的同作用域登录。进程标识有歧义时，独立的会话归因可以保留，进程活动只保留锚点，调查记录中会注明歧义。需要从进程继承会话的锚点仍要求进程实例唯一。

较晚活动在各自的事件时间核验会话。同一候选的较晚活动最多合用一次额外查询，并按各自的时间筛选查询结果。预算不足、结果截断或出现第二条成功登录时，受影响的活动留在 `unverified_activity`，原有锚点独立核验。

输出记录查询次数、实际返回行数、参数、记录 ID、截断状态和总时延。全量预处理及 SQLite 建索引单独说明，不隐藏在“零次查询”中。当前不测扫描量、模型 token、模型成本或大型数据性能。

- `nearest`：从近期成功登录选择最近的一条，输出启发式来源，不写入验证结论。
- `fixed`：先查进程实例，再查会话，再查活动。
- `active`：锚点已有会话时直接查会话，缺会话时先查进程，再查活动。

可对同一批日志和标注测试多档预算：

```powershell
python -m tracespec compare --logs data/synthetic_logs.jsonl --truth data/synthetic_truth.json --sweep-budgets 0 1 2 3 4 5 --output output/budget_sweep.json
```

比较器按标注中的锚点 ID 计分。来源召回率以全部已知来源的标注为分母，包括未发现的锚点。报告同时记录未发现数、查证后留空数，以及在预期待证时仍给出来源的次数。标注值为 `null` 时表示预期留空，来源精确率纳入这些案例上给出的来源。

这些对照只演示查询路径与错误归因机制。合成样例中的正确数、错误数和弃权数不是比赛成绩、攻击识别 F1 或真实环境精度。比较时既看查询数，也看返回量与覆盖率。

## 字段级证据链

用本页快速运行命令生成 `output/demo.json`。在 `findings[].budget.trace` 中，每次查询有案内编号 `query_id`。参数的 `argument_sources` 指明它来自锚点还是某次查询返回的字段。在 `evidence.claims[]` 中，`field_evidence` 与 `support_bundles` 逐组对应，`verification_query_ids` 列出该结论引用或核验所用的查询。

以 `F01` 为例，进程查询返回 `P01`，其中的 `session` 用作登录查询参数。登录查询返回的 `L01.source` 支撑 `WS17` 的归因。每个字段引用都有文件、行号、原始行哈希和映射前的字段路径。初始锚点的 `query_id` 为 null，适配器常量和生成字段有单独的 `origin` 值。程序在登记结论前检查所属案件、查询编号、字段和值。

## 证据删改演示

原始日志保持只读。可以在加载后遮蔽记录并重新调查：

```powershell
python -m tracespec analyze --logs data/synthetic_logs.jsonl --exclude-id P01 --output output/missing_process.json
python -m tracespec analyze --logs data/synthetic_logs.jsonl --exclude-id L02 --output output/missing_distractor.json
```

或在调查结束后使某条证据失效，观察依赖结论和时间线撤回：

```powershell
python -m tracespec analyze --logs data/synthetic_logs.jsonl --invalidate-id L01 --output output/withdrawal.json
```

删除 P01 或 L01 后 F01 应退回未决/撤回；删除 L02 后仍归因到 WS17。这是智能体证据依赖检查，不能证明历史攻击因果关系。运行时目前采用固定规则，因此还没有 LLM 遮蔽重放。

## 输出与后续工作

`submission_preview` 当前明确标记 `official_format=false`，列出需要复核的候选记录；已确认攻击记录和攻击步骤为空。候选不自动升级为攻击。

下一步可独立开展：

1. 填入本地模型 API 配置，验证真实 JSON 输出、判断质量、token 与费用；当前已完成模型客户端和比赛入口的迭代调查接入。
2. 增加独立业务授权上下文工具，并评估竞争解释是否减少误报。模型自报置信度不作已校准概率。
3. 扩展独立案件及未覆盖日志模板，复测 A 榜与 B 榜；调查入口 `analyze` 仍保持规则策略，新的 LLM 调查使用 `agent` 或比赛入口。
4. 导出全部检测器内部支撑路径，并积累跨案件轨迹后再考虑 ProbGuard 式学习监控。

详细研究方案见 `research/APT_agent_proposal.md`。
