# sbom-poison-diff
[![ci](https://github.com/xuange-hu/sbom-poison-diff/actions/workflows/ci.yml/badge.svg)](https://github.com/xuange-hu/sbom-poison-diff/actions/workflows/ci.yml)

**对比两个版本的 SBOM，只报「投毒信号」——版本回退、维护者突变、同版本哈希变化、无归属新依赖。**

零依赖，吃 CycloneDX `components` / SPDX `packages`，不是通用 "what changed" 罗列，而是聚焦 npm 投毒这类真实攻击模式。

## 安装

```bash
pip install "git+https://github.com/xuange-hu/sbom-poison-diff.git"
sbom-poison-diff --help  # 装完直接可用；不想装就用 python -m sbom_poison_diff
```

## 3 步跑通

```bash
printf '{"components":[{"name":"pkg","version":"1.0","publisher":"old-author"}]}' > /tmp/old.json
printf '{"components":[{"name":"pkg","version":"1.0","publisher":"new-maintainer"},{"name":"evil-pkg","version":"0.1"}]}' > /tmp/new.json
python -m sbom_poison_diff --before /tmp/old.json --after /tmp/new.json
python -m sbom_poison_diff --before /tmp/old.json --after /tmp/new.json --format json
```

真实输出：

```
sbom-poison-diff: 2 signal(s), 1 added, 0 removed
  high     publisher_change           pkg: 'old-author' -> 'new-maintainer'
  low      new_unattributed_component evil-pkg: new component v0.1 has no publisher/supplier
```

## 为什么不一样

- **聚焦攻击面**：经典 event-stream / colors.js 投毒都表现为"维护者突变 + 版本回退 + 无归属新依赖"，本工具直接盯这三个信号。
- **同版本哈希变化 = critical**：版本号没变但内容变了，是最强的投毒证据之一。
- **版本比较防类型混乱**：数值 token 全转 int，避免 Python 3 混合 str/int 比较崩溃。
- **两格式同结论**：text 的 signal 数与 JSON 的 `signal_count` 恒一致。

## 验证

```bash
PYTHONPATH=src python -m pytest -q
```

## 扩展方向

- 接 syft/trivy 直接生成 SBOM 快照做自动化 diff
- 加维护者信誉信号（新账号、近期改名）与外部情报交叉
- 与 secgraph 打通：投毒信号作为高优先级证据节点

## 同一支舰队

这九个工具共用一套写法：零依赖、确定性、每条结论都带能自己复核的位置（偏移 / 行号 / 指针）。
它们各管一件事，也可以串起来用——报告都是 JSON，喂给下一步不需要适配层。

- [entropy-lens](https://github.com/xuange-hu/entropy-lens) — 字节级香农熵 + HTML 热力图
- [jwt-forensics](https://github.com/xuange-hu/jwt-forensics) — JWT 结构取证
- [constant-time-audit](https://github.com/xuange-hu/constant-time-audit) — 时序侧信道候选点
- [canary-config-diff](https://github.com/xuange-hu/canary-config-diff) — 配置漂移只报改变行为的差异
- [blast-radius](https://github.com/xuange-hu/blast-radius) — 凭据泄露的可达范围
- [attest-chain](https://github.com/xuange-hu/attest-chain) — 声明与产物一致性
- [policy-ce-engine](https://github.com/xuange-hu/policy-ce-engine) — agent 工具调用的序列策略
- [prompt-inject-lint](https://github.com/xuange-hu/prompt-inject-lint) — prompt 注入模式静态检查
- [sbom-poison-diff](https://github.com/xuange-hu/sbom-poison-diff) — SBOM 投毒信号对比（就是本仓库）

要一次性把仓库里所有配置类问题扫成一份 SARIF（含跨引擎互证），用 [seclint](https://github.com/xuange-hu/seclint)。
