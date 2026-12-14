# sbom-poison-diff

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
  high     publisher_change            pkg: 'old-author' -> 'new-maintainer'
  low      new_unattributed_component  evil-pkg: new component v0.1 has no publisher/supplier
note: signals are review candidates: legitimate version bumps and re-publishes can match
```

## 为什么不一样

- **聚焦攻击面**：经典 event-stream / colors.js 投毒都表现为"维护者突变 + 版本回退 + 无归属新依赖"，本工具直接盯这三个信号。
- **同版本哈希变化 = critical**：版本号没变但内容变了，是最强的投毒证据之一。
- **版本比较防类型混乱**：数值 token 全转 int，避免 Python 3 混合 str/int 比较崩溃。
- **两格式同结论**：text 的 signal 数与 JSON 的 `signal_count` 恒一致。

## 验证

```bash
PYTHONPATH=src python -m pytest -q -o addopts=
```

## 扩展方向

- 接 syft/trivy 直接生成 SBOM 快照做自动化 diff
- 加维护者信誉信号（新账号、近期改名）与外部情报交叉
- 与 secgraph 打通：投毒信号作为高优先级证据节点
