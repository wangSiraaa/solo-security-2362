# 夜间停机前的基线证据

本目录只存在于 `night-shift-baseline` 工作树，指向扩展前的引擎提交。

- `night_shift_seal.py` — 用自造输入串复现两条不同机制：
  - **退员**：从合并计数里精确扣减，模型承诺哈希改变；
  - **本地禁用**：仅对当前用户做后置过滤，模型承诺哈希不变。
  - 两者都能改写“下一词”，但只有前者改动训练状态本身。
- `night_shift_manifest.json` — 运行产物：三种训练状态下的计数、下一词、
  模型承诺哈希，以及一份设备密钥封存的完整状态（`sealed_state`）。
  次班不能用隔夜可能已变化的个人词表反推，只能解封这份停机前快照核对。

复现：

```bash
PYTHONPATH=. python3 evidence/night_shift_seal.py
PYTHONPATH=. python3 -m unittest discover -s tests   # 45 个旧测试
```
