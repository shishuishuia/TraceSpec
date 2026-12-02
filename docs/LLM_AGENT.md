# TraceSpec LLM 调查模块

当前代码已经把可配置的 OpenAI 兼容客户端、迭代解释/查询循环、字段验证器和证据账本接入 `tracespec.contest`。没有有效模型配置时自动运行规则基线。真实 API 配置按用户要求保持空白；目前验证使用重放响应与本机模拟 API，未取得真实模型效果或 B 榜成绩。

## 运行方式

无需增加依赖，使用 Python 标准库。

不配置 API，可以重放一次完整的三轮调查：

```powershell
python -B -m tracespec agent --logs data/agent_demo.jsonl --replay data/agent_replay.json --output output/agent_replay_demo.json
```

此样例演示先查文件历史、再查启动进程活动、最后引用原始字段登记结论。样例中的攻击解释是手写模拟判断，不代表对该行为的真实恶意判定。

本地模型配置模板：`config/llm.env.example`。程序读取进程环境变量，不自动加载该文件。用户准备好本地 API 后，在同一个 PowerShell 会话设置配置，例如：

```powershell
$env:OPENAI_BASE_URL = 'https://your-model-service/v1'
$env:OPENAI_MODEL = '["your-model"]'
$env:TRACESPEC_LLM_PROFILE = 'local'
$env:TRACESPEC_LLM_INPUT_PRICE = '1'
$env:TRACESPEC_LLM_OUTPUT_PRICE = '4'
# 价格仅为示例，必须填实际价格，单位是人民币/百万 token。
# 在本机设置 OPENAI_API_KEY，不要提交真实密钥到文件或仓库。
python -B -m tracespec agent --logs data/agent_demo.jsonl --output output/agent_local.json
```

本地模型可以使用自己的名称；`OPENAI_MODEL` 支持 JSON 数组、JSON 字符串或本地单个模型名。若密钥已经放在其他环境变量，用 `TRACESPEC_LLM_KEY_ENV` 指向其名称。模型调用从同一进程读取密钥，不将其写进审计或诊断。

比赛容器默认采用 `contest` 配置档，读取平台注入的模型名单并从已知价格的模型中选择成本较低的一个。默认显式设置对应模型支持的思考档位。当前不自动选价格表未列出价格的 `deepseek-v4-pro`。`TRACESPEC_LLM_MODEL` 可指定注入名单内的模型；平台部署应去掉本地 `TRACESPEC_LLM_PROFILE=local`。

默认请求字段为 `max_completion_tokens`，表示输出上限。如果本地服务只支持 `max_tokens`，设置 `TRACESPEC_LLM_TOKEN_FIELD=max_tokens` 并实测其思考 token 是否也受限。客户端要求非流式 JSON 对象，不能将忽略输出上限的服务视为预算已经严格受控。

实际比赛入口：

```powershell
$env:DATA_PATH = (Resolve-Path 'material/train').Path
$env:ANSWER_PATH = Join-Path (Get-Location).Path 'output/a_llm_local'
python -B -m tracespec.contest
```

没有 API 配置时，这个入口自动运行已有规则基线。

## 调查流程

1. 比赛规则基线扫描全量数据。启用 LLM 时，额外把受支持的规范化事件写入临时 SQLite 文件，完成后切换只读查询。原始输入不改动。
2. 首先挑选规则未选中的高优先候选，再考虑已选记录的复核。当前宽松候选主要来自进程命令、脚本/可执行文件写入与任务创建，不覆盖所有日志种类。
3. 模型每轮返回三个解释：攻击、具体业务、其他/待证，并说明预期观察到的不同证据。
4. 模型选择工具和一个已经观察到的记录 ID。主机、时间、进程实例、文件路径和会话参数由程序从该记录派生，不能任意指定其他实体或 SQL。
5. 工具返回有案内查询编号的字段。模型结束调查时引用记录 ID、字段和值，以及观察该字段的查询编号。
6. 程序核对可见记录、字段来源、数值、主机/启动周期、实例唯一性、时序和已见终止记录，验证指定行为模板；合格结论登记到已有 `EvidenceLedger`。
7. 只有模型明确评估为攻击、业务解释标为已排除、且行为模板与字段验证通过，才追加攻击记录和战术候选。模型不能删掉原有规则证据；不能挤掉已有战术前三候选。

业务解释的语义排除由模型判断，尚没有独立授权数据库验证。因此“程序验证通过”指字段与行为关联通过，不证明恶意意图。真实效果需要真实模型、正常业务对照和独立案件评估。

## 工具与验证模板

| 只读工具 | 参数来源与查询范围 |
|---|---|
| `process_instance` | 已见记录的主机和进程实例，读取锚点之前的创建记录 |
| `process_activity` | 同主机和进程实例，锚点前后各 30 分钟 |
| `file_history` | 同主机、已见精确文件路径及引用该路径的候选启动，前后各 15 分钟 |
| `host_window` | 同主机锚点前后各 60 秒，仅用于查找线索 |
| `session_activity` | 同主机、明确 boot_id 和 session，前后各 30 分钟 |

当前验证的关系模板是同实例活动与明确启动周期内的登录来源。可追加攻击预测的行为模板包括有可疑解码内容及同实例佐证的 PowerShell 执行、凭据转储命令及对应写入、精确路径脚本落地后启动及该启动实例的网络活动。

缺 boot_id 时只有 UUID 型实例可用于进程身份关联，且场景内创建记录必须唯一；其他实例需要同 boot_id。裸 PID、同账号、同主机或时间相近不构成这些身份关系。查询截断、记录缺失和冲突会阻止有关模板放行。

模板覆盖有限。跨主机完整因果链、全量威胁语义、全部业务授权检查和所有规则内部关联的完整字段导出尚未实现。基线规则记录会登记其原始来源，但这不等于已经导出了每个检测器的内部支撑路径。

## 全局预算和降级

预算跨全部场景共享，默认：

| 参数 | 默认值 |
|---|---:|
| `TRACESPEC_LLM_MAX_COST_YUAN` | 2.4 元（配置上限 3 元） |
| `TRACESPEC_LLM_MAX_CALLS` | 64 次 |
| `TRACESPEC_LLM_MAX_SECONDS` | 600 秒 |
| `TRACESPEC_LLM_CASES_PER_SCENE` | 4 个候选上限 |
| `TRACESPEC_LLM_STEPS_PER_CASE` | 3 轮 |
| `TRACESPEC_LLM_MAX_OUTPUT_TOKENS` | 1600 |
| `TRACESPEC_LLM_TIMEOUT_SECONDS` | 30 秒 |

程序按剩余场景分配调用名额，避免首场用完预算。每次发请求前，按消息字节的保守 token 估计加固定余量及输出上限预留费用；有 usage 时按实际输入/输出 token 结算。费用估计不是精确 tokenizer 保证。超时、错误或缺 usage 时保留预留额，因为不能确定服务端未收费；不自动重试。

服务端报告用量超过预留上界时停止后续调用。预算、JSON、字段或工具失败均保持原规则结果；模型不可用或预算耗尽后不再建立额外场景索引。

## 审计与撤回

本地 `agent` 命令把解释、查询参数来源、字段引用、已接受/拒绝结论及用量写入指定输出文件。该文件含日志内容，只保存在用户指定的本地位置。

比赛入口默认不写调查文件，保证 `ANSWER_PATH` 只有答案。如果本地复核需要审计，设置 `TRACESPEC_LLM_AUDIT_PATH` 到与 `DATA_PATH`、`ANSWER_PATH` 不重叠的目录。重叠路径会被禁用，场景名不用于拼接审计路径。

每条模型结论存储支撑组合及解释，可用证据账本的 `invalidate()` 做依赖撤回。当前运行处理只读日志，不会在已完成场景中动态删改证据；删证实验需重新运行或在账本上执行失效操作。运行时的风险控制是规则检查与预算控制，未实现学习型 ProbGuard。

## 验证与交付

- 2026-12-02 全项目 143 项测试通过，其中新增模型相关测试 28 项，覆盖配置、HTTP 格式、费用、超时、坏 JSON、伪造字段、未见记录、错误查询、截断、生命周期与规则回退。
- `data/agent_replay.json` 验证两次工具查询和一次提交验证。
- 本机回环模拟服务通过实际 urllib 客户端测试了三轮请求及拒绝重定向；只访问 127.0.0.1，不使用真实 API 密钥。
- 原始 A1—A3 规则回退重跑全部 100 分，与 v8 预测完全一致，总推理约 93 秒。
- 另一次启用 SQLite 智能体索引、每场两次模拟“待证”模型响应的全量运行约 242 秒；930,903 条记录全部读取，三场预测仍与 v8 一致。这个测试验证集成、正常产出与规则回退，不验证真实模型准确率或收益。核验数据在 `tmp/agent_contest_smoke/summary.json`。
- 真实模型连通、判断质量、token 与费用、B 榜泛化尚未测得。

旧的 `output/tracespec-datacon_v8.tar` 不包含本次新增模块。填好 API 并完成验证后，需要重新构建和导出新版本镜像；现有 Dockerfile 已复制整个 tracespec 包，无需在容器内安装新依赖。
