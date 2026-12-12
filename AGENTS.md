# AGENTS.md

面向 GitHub Pull Request 的 AI 代码审查服务：接收统一 Diff，由 Lead / Security / Correctness / Critic 四个 LLM 角色协作审查，输出结构化问题报告。

本仓库由 [@MAJinTao112](https://github.com/MAJinTao112) 维护。

## 常用命令

```bash
# 跑全部测试（约 3 秒，无外部依赖，用 Fake 模型客户端）
.venv/bin/python -m unittest discover -s tests -v

# 只跑某个测试文件（注意：tests/ 没有 __init__.py，不能用 tests.xxx 语法）
.venv/bin/python -m unittest discover -s tests -p "test_advanced.py" -v

# 只跑名字匹配的单个测试
.venv/bin/python -m unittest discover -s tests -k "four_real_roles" -v

# 启动服务（默认 127.0.0.1:8080）
.venv/bin/python -m evoagent

# 健康检查
curl -s http://127.0.0.1:8080/health
```

**提交前必须跑通 84 个测试。** 测试不依赖真实模型或网络，不要因为"没配 Key"而跳过。

本地跑真实审查需要 `.env` 配模型（见 `.env.example`）：

```env
EVOAGENT_LLM_PROVIDER=deepseek
EVOAGENT_DEEPSEEK_API_KEY=<你的密钥>
```

也可用 `EVOAGENT_LLM_PROVIDER=custom` 接任意 OpenAI 兼容端点（含本地 Ollama）。
注意：`EVOAGENT_LLM_PROVIDER=local`（默认值）表示**不配置模型**，不是"用本地模型"。

## 架构：三处必须成对修改

改动前先确认这三组关系，只改一半会导致行为不一致。

### 1. 两个审查引擎

`service._run_review()` 按 `review_engine` 字段分叉：

| 引擎 | 入口 | 用途 |
|---|---|---|
| `batched-v1`（默认） | `batch_review.BatchReview.run` | 大 Diff 拆批、token 计量、`PAUSED_BUDGET` |
| 旧引擎 | `harness.ReviewHarness.run` | 三节点 workflow：planning → executing → reviewing |

`EVOAGENT_REVIEW_BATCHING_ENABLED=false` 可强制走旧引擎。**改审查逻辑时确认新引擎是否需要同步改。**

### 2. 两套存储实现

`store.py`（SQLite，1353 行）与 `postgres_store.py`（1038 行）有 **63 个同名方法**，各自手写 SQL。

新增字段或改查询时**必须同步改两份**，否则切 Postgres 会出错。`create_store()` 按 `EVOAGENT_DATABASE_URL` 选择实现。

### 3. 角色权限与 Skill 权限

工具权限是**交集**关系：

```
ROLE_PERMISSIONS[role]  ∩  skill.allowed-tools  =  实际可用工具
```

改 `ROLE_PERMISSIONS`（`agentic_core.py`）时注意：Lead 故意**不能** `read_file` / `run_scanners`，它只负责分派和终审。不要让 Lead 获得 Worker 的能力。

## 代码约定

- **注释用中文**，且写"为什么"而不是"做了什么"。每个模块首行有一句职责说明，每个函数前有一行说明。
- **不引入 Web 框架**：HTTP 层是标准库 `http.server` + 手写路由（`api.py` 的 `do_GET` / `do_POST`）。
- **不引入 ORM**：SQL 直接写在 `store.py` / `postgres_store.py`，用参数化查询。
- **不引入封装库**：LLM 调用是 `urllib.request`（`llm.py`），队列是 `redis` 客户端直连（`task_queue.py`）。
- 类型注解只用于函数签名，内部不强制。测试框架是标准库 `unittest`，不是 pytest。
- 新增依赖请谨慎——`requirements.txt` 只有 6 个包，这是刻意的设计约束。

## 已知问题与陷阱

### 工具参数校验会静默失效

`runtime.ToolRegistry._validate()` 只处理 `type` / `required` / `minimum` / `maximum` / `additionalProperties`。

**如果在 `repository_tools.py` 的工具 schema 里写了 `enum`、`pattern`、`minLength`、`items`，校验会被静默忽略**——看起来有校验，实际没有。要么改用 `jsonschema`，要么只在现有支持的 keyword 范围内写 schema。

### 仓库工具没有缓存，每次全量扫描

`RepositoryToolSuite._files()` 每次调用都 `os.walk` 整个仓库，`symbol()` 还会 `ast.parse` 全部 `.py`。

在本仓库（45 文件）实测：`symbol()` ~150ms、`search_repository()` ~26ms。**在大仓库上会明显变慢**，且 Agent 单次审查会调用工具十几次。改动这里时考虑加文件索引 / AST 缓存。

### SQLite 模式下并发被全局锁串行化

`store.py` 有 36 处 `with self._lock`，每次 DB 操作都新建连接。**`EVOAGENT_ASYNC_WORKERS>1` 在 SQLite 模式下不会真正并行**。性能测试请用 PostgreSQL。

### API 层没有 HTTP 级测试

`api.py`（732 行，含全部鉴权/RBAC/Webhook 路由）**没有被任何测试直接覆盖**，测试只覆盖 service 层。

改 `api.py` 后请手动验证：登录 → 未授权返回 401 → 建任务 → 查报告。这是安全边界，不要只依赖单元测试。

### `run_repository_checks` 会在宿主机执行仓库代码

`repository_tools.py` 的 `kind="tests"` 会把**待审查仓库**复制到临时目录并执行管理员配置的测试命令。

意味着被审查的 PR 里的 `conftest.py` / `setup.py` 会被执行，且 `network_disabled: False`。**只在可信仓库上启用 `EVOAGENT_REPAIR_TEST_COMMAND`。**

### Docker 镜像以 root 运行

`Dockerfile` 没有 `USER` 指令，也没有 `HEALTHCHECK`。

## 修改审查逻辑时的检查清单

1. 是否同时考虑 `batched-v1` 与旧引擎？
2. 是否同时改了 SQLite 与 Postgres 两套 store？
3. 新字段是否加进了 `Finding` / `ReviewReport`，并在 `gates.py` 里正确处理？
4. 是否破坏了"普通任务固定 5 次 LLM 调用"的成本边界？（高风险任务才允许多轮返工）
5. 置信度是否仍由 `_calibrated_confidence()` 程序计算，而不是采信模型自报的 `confidence`？
6. 84 个测试是否仍全部通过？

## 关键文件速查

| 文件 | 职责 |
|---|---|
| `evoagent/__main__.py` | 入口，只有 8 行 |
| `evoagent/api.py` | HTTP 路由、鉴权、静态文件 |
| `evoagent/service.py` | 应用服务层，组装所有组件 |
| `evoagent/batch_review.py` | 默认引擎：拆批、token 计量、断点续跑 |
| `evoagent/harness.py` | 旧引擎：三节点 workflow |
| `evoagent/runtime.py` | 自研 AgentRuntime + ToolRegistry（约 100 行核心逻辑） |
| `evoagent/agentic_core.py` | 四角色协作、BoundedRole 循环、置信度校准 |
| `evoagent/repository_tools.py` | 12 个仓库级工具 + 路径穿越防护 |
| `evoagent/gates.py` | Finding 发布门禁（六道检查） |
| `evoagent/context_manager.py` | 上下文压缩、Diff 摘要 |
| `evoagent/store.py` / `postgres_store.py` | 两套持久化实现 |
| `skills/*/SKILL.md` | 9 个领域审查技能包 |

## 环境说明

- 目标 Python 3.11（`Dockerfile` 与 `README` 以此为准），仓库自带 `.venv` 可能更高版本。
- `.env` 与 `*.db` 已在 `.gitignore` 中，**不要提交密钥或数据库文件**。
- 无 Makefile、无 pyproject.toml、无 CI 配置；命令就是上面那几条。
