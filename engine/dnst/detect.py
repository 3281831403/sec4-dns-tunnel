"""DNS 隧道检测引擎。

检测信号（均在策略给定的明确时间窗内、按客户端独立统计）：

* 标签熵：子域标签字符的香农熵（bit），识别随机/编码数据；
* 查询频率：时间窗内同一客户端的查询条数；
* 唯一子域数量：时间窗内同一客户端查询过的去重子域名数量。

三类信号归一化后加权得到综合评分，评分与各信号阈值均来自策略且可配置；
命中抑制名单的查询直接跳过，避免误报；每条判定都附带可解释的中文理由。
"""

import math

DEFAULT_POLICY = {
    "window_seconds": 60.0,
    "entropy_threshold": 3.0,
    "rate_threshold": 20.0,
    "unique_threshold": 10.0,
    "suspicious_score": 0.45,
    "tunnel_score": 0.70,
    "suppress": [],
}

# 综合评分中三类信号的权重：熵 + 频率 + 唯一子域。
_ENTROPY_WEIGHT = 0.5
_RATE_WEIGHT = 0.25
_UNIQUE_WEIGHT = 0.25

_REQUIRED_NUMERIC_KEYS = (
    "window_seconds",
    "entropy_threshold",
    "rate_threshold",
    "unique_threshold",
    "suspicious_score",
    "tunnel_score",
)


def _clamp(value, low=0.0, high=1.0):
    return max(low, min(high, float(value)))


def _number(mapping, key, default):
    try:
        return float(mapping.get(key, default))
    except (AttributeError, TypeError, ValueError):
        return float(default)


def _subdomain_labels(labels):
    """去掉末两级基准域名，保留承载隧道数据的子域标签。"""
    if len(labels) <= 2:
        return list(labels)
    return list(labels[:-2])


def _is_suppressed(query, policy):
    entries = policy.get("suppress") or []
    client = str(query.get("client", "")).strip().lower()
    name = str(query.get("name", "")).strip().lower().rstrip(".")
    for entry in entries:
        value = str(entry).strip().lower().lstrip(".")
        if not value:
            continue
        if client == value or name == value or name.endswith("." + value):
            return True
    return False


def _recent(window, client, span):
    """取时间窗内属于指定客户端的查询（以该客户端最近一次查询为锚点）。"""
    target = str(client).strip().lower()
    parsed = [parse_query(item) for item in window]
    mine = [item for item in parsed if item["client"] == target]
    if not mine:
        return []
    latest = max(item["ts"] for item in mine)
    if span <= 0:
        return list(mine)
    return [item for item in mine if item["ts"] >= latest - span]


def _signal(value, threshold):
    """把原始指标按策略阈值归一化到 [0, 1]。"""
    try:
        threshold = float(threshold)
    except (TypeError, ValueError):
        return 0.0
    if threshold <= 0:
        return 1.0 if value > 0 else 0.0
    return _clamp(float(value) / threshold)


def _explain(summary, policy):
    """根据命中的阈值生成可解释的中文理由。"""
    reasons = []
    entropy_threshold = _number(policy, "entropy_threshold", 3.0)
    rate_threshold = _number(policy, "rate_threshold", 20.0)
    unique_threshold = _number(policy, "unique_threshold", 10.0)
    if summary.get("entropy", 0.0) >= entropy_threshold:
        reasons.append(
            f"标签熵 {summary.get('entropy', 0.0):.3f} 达到阈值 "
            f"{entropy_threshold:g}"
        )
    if summary.get("recent", 0) >= rate_threshold:
        reasons.append(
            f"时间窗内查询频率 {summary.get('recent', 0)} 次达到阈值 "
            f"{rate_threshold:g}"
        )
    if summary.get("unique", 0) >= unique_threshold:
        reasons.append(
            f"时间窗内唯一子域 {summary.get('unique', 0)} 个达到阈值 "
            f"{unique_threshold:g}"
        )
    if summary.get("score", 0.0) >= _number(policy, "tunnel_score", 0.70):
        reasons.append(
            f"综合评分 {summary.get('score', 0.0):.3f} 达到隧道阈值 "
            f"{_number(policy, 'tunnel_score', 0.70):g}"
        )
    elif summary.get("score", 0.0) >= _number(policy, "suspicious_score", 0.45):
        reasons.append(
            f"综合评分 {summary.get('score', 0.0):.3f} 达到可疑阈值 "
            f"{_number(policy, 'suspicious_score', 0.45):g}"
        )
    if not reasons:
        reasons.append("标签熵、查询频率与唯一子域数量均低于策略阈值")
    return reasons


def parse_query(query) -> dict:
    """解析一条 DNS 查询，返回标签、类型、客户端与时间戳。"""
    if not isinstance(query, dict):
        raise TypeError("query must be a mapping")
    raw_name = str(query.get("name", "")).strip().lower().rstrip(".")
    if not raw_name:
        raise ValueError("query name is required")
    labels = raw_name.split(".")
    qtype = str(query.get("qtype", "A")).strip().upper()
    client = str(query.get("client", "unknown")).strip().lower()
    ts = float(query.get("ts", 0.0))
    return {
        "name": raw_name,
        "labels": labels,
        "qtype": qtype,
        "client": client,
        "ts": ts,
    }


def label_entropy(labels) -> float:
    """计算标签字符的香农熵（单位 bit）。"""
    text = "".join(str(label) for label in labels)
    if not text:
        return 0.0
    length = float(len(text))
    counts = {}
    for char in text:
        counts[char] = counts.get(char, 0) + 1
    entropy = 0.0
    for count in counts.values():
        probability = count / length
        entropy -= probability * math.log2(probability)
    return round(entropy, 6)


def count_unique(window, client) -> int:
    """统计时间窗内某个客户端的唯一子域数量（按名称去重）。"""
    target = str(client).strip().lower()
    names = set()
    for item in window:
        parsed = parse_query(item)
        if parsed["client"] == target:
            names.add(parsed["name"])
    return len(names)


def check_rate(window, client, policy) -> bool:
    """检查客户端在策略时间窗内的查询频率是否达到阈值。"""
    span = _number(policy, "window_seconds", 60.0)
    recent = _recent(window, client, span)
    limit = _number(policy, "rate_threshold", 20.0)
    return len(recent) >= limit


def score(query, window, policy) -> float:
    """给一条查询计算综合风险评分。

    综合标签熵、时间窗内查询频率与唯一子域数量三类信号，
    所有阈值均只取自策略；命中抑制名单直接返回 0 分。
    """
    parsed = parse_query(query)
    if _is_suppressed(parsed, policy):
        return 0.0

    span = _number(policy, "window_seconds", 60.0)
    mine = [
        item
        for item in (parse_query(entry) for entry in window)
        if item["client"] == parsed["client"]
    ]
    # 评分窗口以当前查询时间戳为锚点回看 span 秒，并保证当前查询在内
    # （调用方可能只传入历史窗口、不含当前查询）。
    if span <= 0:
        recent = list(mine)
    else:
        recent = [item for item in mine if item["ts"] >= parsed["ts"] - span]
    if not any(
        item["ts"] == parsed["ts"] and item["name"] == parsed["name"]
        for item in recent
    ):
        recent.append(parsed)

    entropy_threshold = _number(policy, "entropy_threshold", 3.0)
    rate_threshold = _number(policy, "rate_threshold", 20.0)
    unique_threshold = _number(policy, "unique_threshold", 10.0)

    # 当前查询的子域标签熵：短标签也能靠字符分布体现高熵。
    current_labels = _subdomain_labels(parsed["labels"])
    entropy = label_entropy(current_labels)
    unique_names = {item["name"] for item in recent}

    entropy_signal = _signal(entropy, entropy_threshold)
    rate_signal = _signal(len(recent), rate_threshold)
    unique_signal = _signal(len(unique_names), unique_threshold)

    total = (
        _ENTROPY_WEIGHT * entropy_signal
        + _RATE_WEIGHT * rate_signal
        + _UNIQUE_WEIGHT * unique_signal
    )
    return round(_clamp(total), 4)


def decide(score, policy) -> str:
    """按策略评分阈值给出判定结果。"""
    tunnel_threshold = _number(policy, "tunnel_score", 0.70)
    suspicious_threshold = _number(policy, "suspicious_score", 0.45)
    if score >= tunnel_threshold:
        return "隧道"
    if score >= suspicious_threshold:
        return "可疑"
    return "正常"


def validate_policy(policy) -> list[str]:
    """返回策略配置中的问题列表（阈值缺失、非数值、越界或顺序错误）。"""
    issues = []
    if not isinstance(policy, dict):
        return ["策略必须是映射类型"]
    for key in _REQUIRED_NUMERIC_KEYS:
        if key not in policy:
            issues.append(f"缺少 {key} 配置")
            continue
        try:
            float(policy[key])
        except (TypeError, ValueError):
            issues.append(f"{key} 必须是数值")
    if issues:
        return issues

    window_seconds = _number(policy, "window_seconds", 60.0)
    if window_seconds < 0:
        issues.append("window_seconds 不能为负数")
    for key in (
        "entropy_threshold",
        "rate_threshold",
        "unique_threshold",
    ):
        if _number(policy, key, 0.0) < 0:
            issues.append(f"{key} 不能为负数")

    suspicious = _number(policy, "suspicious_score", 0.45)
    tunnel = _number(policy, "tunnel_score", 0.70)
    if not 0.0 <= suspicious <= 1.0 or not 0.0 <= tunnel <= 1.0:
        issues.append("评分阈值必须位于 [0, 1] 区间")
    if tunnel < suspicious:
        issues.append("tunnel_score 不能低于 suspicious_score")

    suppress = policy.get("suppress", [])
    if suppress is not None and not isinstance(suppress, (list, tuple, set)):
        issues.append("suppress 必须是名单集合")
    return issues


def detect_batch(queries, policy) -> dict:
    """批量检测多条查询，并按客户端独立汇总结果。

    每个客户端维护各自独立的查询流与时间窗状态，互不影响；
    命中抑制名单的查询不参与统计；汇总中保留峰值指标与可解释理由。
    """
    issues = validate_policy(policy)
    span = max(_number(policy, "window_seconds", 60.0), 0.0)

    # 按客户端拆分独立查询流，保证批量检测彼此隔离。
    streams = {}
    order = []
    for item in queries:
        parsed = parse_query(item)
        client = parsed["client"]
        if client not in streams:
            streams[client] = []
            order.append(client)
        streams[client].append((parsed, item))

    results = {}
    for client in order:
        history = []
        suppressed = 0
        summary = {
            "queries": 0,
            "suppressed": 0,
            "entropy": 0.0,
            "recent": 0,
            "unique": 0,
            "score": 0.0,
            "verdict": "正常",
            "reasons": [],
        }

        for parsed, raw in streams[client]:
            if _is_suppressed(parsed, policy):
                suppressed += 1
                continue

            history.append(parsed)
            recent = _recent(history, client, span)
            unique_names = {item["name"] for item in recent}
            current_score = score(raw, history, policy)
            current_entropy = label_entropy(
                _subdomain_labels(parsed["labels"])
            )

            summary["queries"] += 1
            summary["entropy"] = max(summary["entropy"], current_entropy)
            summary["recent"] = max(summary["recent"], len(recent))
            summary["unique"] = max(summary["unique"], len(unique_names))
            summary["score"] = max(summary["score"], current_score)

        summary["suppressed"] = suppressed
        summary["verdict"] = decide(summary["score"], policy)
        if summary["queries"] == 0:
            summary["reasons"] = ["客户端查询均命中抑制名单，已抑制误报"]
        else:
            summary["reasons"] = _explain(summary, policy)
            if suppressed:
                summary["reasons"].append(
                    f"另有 {suppressed} 条查询命中抑制名单已跳过"
                )
        results[client] = summary

    return {"clients": results, "issues": issues, "total": len(queries)}
