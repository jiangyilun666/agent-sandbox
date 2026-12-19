# Agent Logical Sandbox & Policy Attestation Engine（agent-sandbox）中文说明

**中文** · [English README](README.md)

- **版本：** 1.0.0（V1）
- **包名 / 命令：** `agent_sandbox` / `agent-sandbox`
- **许可：** MIT
- **Python：** 3.9+
- **运行时依赖：** 无（纯标准库）

## 一句话定位

agent-sandbox 是一个针对 **Python Agent 代码的逻辑策略执行与证据生成层**：
在运行前检查代码能否导入/访问危险内容、在内存虚拟文件系统里运行、掩码凭证、限制资源，
并输出一份 JSON 回执说明“跑了什么、依据什么策略、发生了什么”。

**它不是虚拟机、不是 gVisor、不是内核隔离边界。** 项目从设计上就不做这个承诺。

## 专业词汇注释

| 术语 | 白话解释 | 在本项目里指什么 |
| --- | --- | --- |
| AST（抽象语法树） | 代码解析后的结构树 | AST 门禁在运行前拒绝 `eval`/`exec`/`compile`、`__import__`、危险属性和导入 |
| 字节码门禁 | 检查编译后的 Python 指令 | 递归扫描 `co_code` 及嵌套代码对象，拦 `IMPORT_NAME`、危险 `LOAD_ATTR` 等 |
| 内存 VFS | 只存在于内存里的“假文件系统” | `open`、`os.stat`、`listdir`、`rename` 等被重定向到字典/`BytesIO`，不写宿主机文件 |
| 凭证掩码 | 把密钥替换成不可读的占位符 | `CredentialVault` 在源码与环境变量中识别常见 Key 形状，替换为 `[REDACTED:...]`，不落原始值 |
| 逻辑沙箱 | 靠语言层策略约束行为，而非内核强制 | 本项目的执行模型；对恶意原生代码不构成安全边界 |
| 降级运行（degraded） | 没有内核隔离能力时仍以纯逻辑模式运行 | 默认拒绝；必须显式 `allow_degraded=True` / `--allow-degraded` / `AGENT_SANDBOX_ALLOW_DEGRADED=1` |
| 回执（Attestation） | 一份可验证来源与结果的记录 | JSON 回执，含代码/策略哈希、静态检查、执行结果、审计摘要、stdout/stderr 哈希；**未签名** |
| Supply Attestation / 策略提示 | 由上游供应链审计给出的策略建议 | `load_policy_from_hint()` 消费 `agent-supply` 的 `sandbox_policy_hint` 来收窄策略 |
| 审计钩子 | 记录运行时事件的观察点 | 仅观察（imports、`os.system`、`socket` 等），**不是安全边界**，原生代码可绕过 |

## 示例说明

### 1. 运行与静态检查（非 Linux 主机需显式授权降级）

```bash
python -m agent_sandbox run examples/safe_script.py --allow-degraded
python -m agent_sandbox run examples/dangerous_read.py --allow-degraded
python -m agent_sandbox attest examples/safe_script.py --allow-degraded
python -m agent_sandbox check examples/dangerous_eval.py --json
```

`run` 返回程序退出码（超时 `124`）；`attest` 始终输出 JSON，只有判定为 `allow` 时退出 `0`；
`check` 只做静态检查。在非 Linux 主机或 `unshare(2)` 失败且未授权降级时，会抛
`SandboxDegradedError` 并拒绝执行。

### 2. 在代码里执行并查看回执

```python
from agent_sandbox import SandboxExecutor, SandboxPolicy

result = SandboxExecutor().run(
    "token = 'sk-proj-replace-me-1234567890'\nprint(token)\n",
    SandboxPolicy(allow_degraded=True),
)
# stdout 中出现 [REDACTED:openai:...]，不是原始 key
```

生成回执：

```python
from agent_sandbox import SandboxPolicy, generate_attestation

receipt = generate_attestation("agent_task.py", SandboxPolicy(allow_degraded=True))
# receipt["schema"] == "agent-sandbox.attestation/v5"（这是回执 schema 版本，不是组件版本）
```

### 3. 消费 agent-supply 的策略提示

```python
from agent_sandbox import SandboxPolicy, load_policy_from_hint

policy = load_policy_from_hint(
    hint_json,
    base_policy=SandboxPolicy(allowed_imports=["json"], allow_degraded=True),
    initial_files={"/workspace/config.json": b"{}"},
)
```

提示只能**收窄**策略：`denied_capabilities` 永远压过 `enabled: true`，提示不会增加导入权限，
未知字段、重复 JSON 键和非法路径会 fail-closed 抛 `ValueError`。

## 能力与诚实边界

**能做的：**

- AST 门禁、字节码门禁、导入白名单、内存 VFS、`os.open` 路径白名单；
- 常见 API Key 形状与环境变量凭证掩码，工作进程环境清洗；
- POSIX 资源限制 / Windows Job Object、墙钟超时与进程组清理；
- 默认 fail-closed 的降级策略与策略提示收窄；
- 结构化 JSON 回执，可直接作为 `agent-deal` 的 `SandboxAttestationPredicate` 输入。

**诚实的边界：**

- **没有 seccomp/BPF**，不做宿主机系统调用拦截；任意原生代码可直接调用 `openat`/`execve`/`fork`/`connect`。
- Linux `unshare(2)` 只是可选的纵深防御尝试，失败时拒绝执行或需显式降级；仍不是 VM。
- 不防恶意原生扩展、内存破坏漏洞、内核漏洞、已打开的宿主机 fd。
- `allow_shell`/`allow_network` 只是策略与回执元数据，不构成隔离保证。
- 审计事件仅观察，原生代码可绕过；回执是**未签名证据**，不是隔离的密码学证明。
- 凭证掩码只覆盖已知形状与环境变量名，不是通用密钥扫描器。
- 是参考实现，未声称通过任何标准认证或第三方审计。

## 与 ATS 其他组件 / OMNI 的关系

- ATS 组件：本仓库负责**逻辑沙箱 + 回执**；上游 [agent-supply](https://github.com/jiangyilun666/agent-supply)
  产出策略提示与签名证据，下游 [agent-deal](https://github.com/jiangyilun666/agent-deal) 通过
  `SandboxAttestationPredicate` 消费本仓库回执，[agent-contract](https://github.com/jiangyilun666/agent-contract)
  负责契约与握手检查。
- OMNI 是独立的本地优先桌面 Agent 项目（[omni](https://github.com/jiangyilun666/omni)），
  与本组件没有代码级依赖；本组件不声称已被 OMNI 生产集成。

## 验证与测试（本轮实测）

在本机 Windows 上运行（2026-12-19）：

```text
python -m pytest -q                      -> 368 passed
coverage                                 -> 97.09% branch coverage（门禁 95%）
python -m ruff check .                   -> All checks passed!
python -m ruff format --check .          -> 41 files already formatted
python -m mypy src                       -> Success: no issues found in 21 source files
```

CI 矩阵为 Ubuntu + Windows、Python 3.11，运行 pytest、ruff 与 mypy。

## 文档导航

- 详细技术参考（英文，主要文档）：[README.md](README.md)
- 变更记录：[CHANGELOG.md](CHANGELOG.md)
- 示例脚本：`examples/safe_script.py`、`examples/dangerous_eval.py`、`examples/dangerous_read.py`
