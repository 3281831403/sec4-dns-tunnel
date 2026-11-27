"""端到端验证 README 中的全部硬性要求。"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from engine.dnst import (
    check_rate,
    count_unique,
    decide,
    detect_batch,
    label_entropy,
    parse_query,
    score,
    validate_policy,
)

POLICY = {
    "window_seconds": 60,
    "entropy_threshold": 3.0,
    "rate_threshold": 20,
    "unique_threshold": 10,
    "suspicious_score": 0.45,
    "tunnel_score": 0.7,
    "suppress": [],
}

failures = []


def check(name, cond, detail=""):
    status = "PASS" if cond else "FAIL"
    print(f"[{status}] {name} {detail}")
    if not cond:
        failures.append(name)


# 1. 香农熵语义
check("熵-单字符", label_entropy(["aaaa"]) == 0.0, label_entropy(["aaaa"]))
check("熵-两字符均分", abs(label_entropy(["aabb"]) - 1.0) < 1e-6)
check("熵-四字符均分", abs(label_entropy(["abcd"]) - 2.0) < 1e-6)

# 2. parse_query 全字段小写归一
p = parse_query({"name": "WWW.Example.COM.", "qtype": "a", "client": "Client-A", "ts": 12})
check("parse 归一", p["client"] == "client-a" and p["name"] == "www.example.com" and p["qtype"] == "A")

# 3. 唯一子域去重（a1 重复只算一次，b2 一次，共 2 个）
window = [
    {"name": "a1.example.com", "client": "client-a", "ts": 1},
    {"name": "a1.example.com", "client": "client-a", "ts": 2},
    {"name": "b2.example.com", "client": "client-a", "ts": 3},
]
check("唯一子域去重", count_unique(window, "client-a") == 2 and count_unique(window, "CLIENT-A") == 2)

# 4. 短标签高熵攻击：每个标签只有 4 个字符但字符互不相同，单条查询
short_high_entropy = [
    {"name": f"{tag}.evil.com", "client": "victim-1", "ts": 100.0}
    for tag in ["abcd", "efgh", "ijkl", "mnop"]
]
# 取最后一条做评分（窗口内 4 条短高熵查询）
s = score(short_high_entropy[-1], short_high_entropy, POLICY)
check("纯短标签高熵触发告警", decide(s, POLICY) in ("可疑", "隧道"), f"score={s} verdict={decide(s, POLICY)}")

# 单条短标签、熵达到策略阈值 3.0 也要告警（纯熵信号，8 字符全不同 => 熵 3.0）
single = [{"name": "a7f3k9qx.evil.com", "client": "victim-1", "ts": 100.0}]
s1 = score(single[0], single, POLICY)
check("单条短标签高熵也告警", decide(s1, POLICY) in ("可疑", "隧道"), f"score={s1}")
# 反例：4 个不同字符熵仅 2.0，未达阈值，不应仅凭"短而不同"告警
below = [{"name": "abcd.evil.com", "client": "victim-1", "ts": 100.0}]
check("熵未达阈值不误报", decide(score(below[0], below, POLICY), POLICY) == "正常")

# 5. 高频唯一子域（低熵，仅靠 unique+rate 触发隧道判定）
low_entropy_unique = [
    {"name": f"host{i:03d}.corp.com", "client": "victim-2", "ts": float(i)}
    for i in range(30)
]
res = detect_batch(low_entropy_unique, POLICY)
v2 = res["clients"]["victim-2"]
check("高频唯一子域必然告警(隧道)", v2["verdict"] == "隧道", f"verdict={v2['verdict']} score={v2['score']}")
check("唯一子域计数正确", v2["unique"] == 30, f"unique={v2['unique']}")
check("理由可解释", any("唯一子域" in r for r in v2["reasons"]), v2["reasons"])

# 6. 正常低流量不误报
benign = [
    {"name": "www.example.com", "client": "normal-1", "ts": 1},
    {"name": "mail.example.com", "client": "normal-1", "ts": 2},
]
b = detect_batch(benign, POLICY)
check("正常流量不告警", b["clients"]["normal-1"]["verdict"] == "正常", b["clients"]["normal-1"])

# 长低熵标签（旧逻辑的唯一判据）不应高分
long_low = [{"name": "a" * 32 + ".example.com", "client": "normal-2", "ts": 9.0}]
ls = score(long_low[0], long_low, POLICY)
check("长低熵标签不高分", ls < 0.45, f"score={ls}")

# 7. 客户数据彼此独立
mixed = low_entropy_unique + benign
mix_res = detect_batch(mixed, POLICY)
check(
    "批量检测客户独立",
    mix_res["clients"]["victim-2"]["verdict"] == "隧道"
    and mix_res["clients"]["normal-1"]["verdict"] == "正常",
    {k: v["verdict"] for k, v in mix_res["clients"].items()},
)
# 交错输入顺序也要独立
interleaved = []
for i in range(30):
    interleaved.append({"name": f"host{i:03d}.corp.com", "client": "c-x", "ts": float(i)})
    interleaved.append({"name": "www.example.com", "client": "c-y", "ts": float(i)})
ir = detect_batch(interleaved, POLICY)
check(
    "交错输入客户独立",
    ir["clients"]["c-x"]["verdict"] == "隧道" and ir["clients"]["c-y"]["verdict"] == "正常",
    {k: v["verdict"] for k, v in ir["clients"].items()},
)

# 8. 阈值来自策略且可配置：调松阈值后同样的攻击不再告警
loose = dict(POLICY, rate_threshold=1000, unique_threshold=1000, entropy_threshold=10.0)
lr = detect_batch(low_entropy_unique, loose)
check("策略可配置-调松不告警", lr["clients"]["victim-2"]["verdict"] == "正常", lr["clients"]["victim-2"]["verdict"])
# 调紧阈值后温和流量也会告警
strict = dict(POLICY, rate_threshold=1, unique_threshold=1)
sr = detect_batch(benign, strict)
check("策略可配置-调紧即告警", sr["clients"]["normal-1"]["verdict"] in ("可疑", "隧道"), sr["clients"]["normal-1"]["verdict"])

# 9. 误报抑制：按域名后缀 / 客户端
with_suppress = dict(POLICY, suppress=["corp.com"])
sup = detect_batch(low_entropy_unique, with_suppress)
check("域名后缀抑制", sup["clients"]["victim-2"]["verdict"] == "正常" and sup["clients"]["victim-2"]["suppressed"] == 30,
      sup["clients"]["victim-2"])
with_client_suppress = dict(POLICY, suppress=["victim-2"])
sup2 = detect_batch(low_entropy_unique, with_client_suppress)
check("客户端抑制", sup2["clients"]["victim-2"]["verdict"] == "正常")
# 单条 score 对抑制查询返回 0
check("抑制查询评分为0", score(low_entropy_unique[0], low_entropy_unique[:1], with_suppress) == 0.0)

# 10. 时间窗：窗外的旧查询不计入频率
wide_gap = [{"name": f"h{i}.corp.com", "client": "cw", "ts": float(i)} for i in range(25)]
wide_gap += [{"name": "fresh.corp.com", "client": "cw", "ts": 10000.0}]
check("时间窗边界", check_rate(wide_gap, "cw", POLICY) is False)
check("窗外不影响窗内评分", decide(score(wide_gap[-1], wide_gap, POLICY), POLICY) == "正常")

# 11. validate_policy 校验
check("缺字段被识别", "缺少 entropy_threshold 配置" in validate_policy({"window_seconds": 60}))
check("非数值被识别", any("必须是数值" in x for x in validate_policy({**POLICY, "rate_threshold": "x"})))
check("阈值倒挂被识别", any("tunnel_score" in x for x in validate_policy({**POLICY, "tunnel_score": 0.1})))
check("合法策略无问题", validate_policy(POLICY) == [])

# 12. check_rate 达到阈值即触发（>= 语义，20 条恰好触发）
twenty = [{"name": f"n{i}.x.com", "client": "cr", "ts": float(i)} for i in range(20)]
check("频率达到阈值即触发", check_rate(twenty, "cr", POLICY) is True)
nineteen = twenty[:19]
check("频率未达阈值不触发", check_rate(nineteen, "cr", POLICY) is False)

# 13. 每条判定都有理由
for client, summary in detect_batch(mixed, POLICY)["clients"].items():
    check(f"理由非空-{client}", isinstance(summary["reasons"], list) and len(summary["reasons"]) > 0, summary["reasons"])

print()
if failures:
    print(f"{len(failures)} 项失败: {failures}")
    sys.exit(1)
print("全部需求验证通过")
