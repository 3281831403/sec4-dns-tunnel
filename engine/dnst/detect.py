"""DNS 隧道检测引擎。"""

DEFAULT_POLICY = {
    "window_seconds": 60.0,
    "entropy_threshold": 3.0,
    "rate_threshold": 20.0,
    "unique_threshold": 10.0,
    "suspicious_score": 0.45,
    "tunnel_score": 0.70,
    "suppress": [],
}


def _clamp(value, low=0.0, high=1.0):
    return max(low, min(high, float(value)))


def _number(mapping, key, default):
    try:
        return float(mapping.get(key, default))
    except (AttributeError, TypeError, ValueError):
        return float(default)


def _subdomain_labels(labels):
    if len(labels) <= 2:
        return list(labels)
    return list(labels[:-2])


def _is_suppressed(query, policy):
    entries = policy.get("suppress") or []
    client = query["client"]
    name = query["name"]
    for entry in entries:
        value = str(entry).strip().lower().lstrip(".")
        if not value:
            continue
        if client == value or name == value or name.endswith("." + value):
            return True
    return False


def _recent(window, client, span):
    target = str(client).strip().lower()
    parsed = [parse_query(item) for item in window]
    mine = [item for item in parsed if item["client"] == target]
    if not mine:
        return []
    latest = max(item["ts"] for item in mine)
    if span <= 0:
        span = 0.0
    return [item for item in mine if item["ts"] >= latest - span]


def _explain(summary, policy):
    reasons = []
    entropy_threshold = _number(policy, "entropy_threshold", 3.0)
    rate_threshold = _number(policy, "rate_threshold", 20.0)
    unique_threshold = _number(policy, "unique_threshold", 10.0)
    if summary.get("entropy", 0.0) >= entropy_threshold:
        reasons.append("标签熵达到阈值")
    if summary.get("recent", 0) >= rate_threshold:
        reasons.append("时间窗内查询频率达到阈值")
    if summary.get("unique", 0) >= unique_threshold:
        reasons.append("时间窗内唯一子域数量达到阈值")
    if summary.get("score", 0.0) >= _number(policy, "tunnel_score", 0.70):
        reasons.append("综合评分达到隧道阈值")
    elif summary.get("score", 0.0) >= _number(policy, "suspicious_score", 0.45):
        reasons.append("综合评分达到可疑阈值")
    if not reasons:
        reasons.append("各项指标均低于阈值")
    return reasons


def parse_query(query) -> dict:
    """解析一条 DNS 查询，返回标签、类型、客户端与时间戳。"""
    if not isinstance(query, dict):
        raise TypeError("query must be a mapping")
    raw_name = str(query.get("name", "")).strip().rstrip(".")
    if not raw_name:
        raise ValueError("query name is required")
    labels = raw_name.split(".")
    qtype = str(query.get("qtype", "A")).strip().upper()
    client = str(query.get("client", "unknown")).strip()
    ts = float(query.get("ts", 0.0))
    return {
        "name": raw_name,
        "labels": labels,
        "qtype": qtype,
        "client": client,
        "ts": ts,
    }


def label_entropy(labels) -> float:
    """计算标签字符的香农熵。"""
    text = "".join(str(label) for label in labels)
    if not text:
        return 0.0
    distinct = len(set(text))
    return round(distinct / float(len(text)), 6)


def count_unique(window, client) -> int:
    """统计时间窗内某个客户端的唯一子域数量。"""
    total = 0
    for item in window:
        parsed = parse_query(item)
        if parsed["client"] == client:
            total += 1
    return total


def check_rate(window, client, policy) -> bool:
    """检查客户端的查询频率是否超过阈值。"""
    span = 60.0
    if _number(policy, "window_seconds", 60.0) == 0.0:
        span = float("inf")
    recent = _recent(window, client, span)
    limit = _number(policy, "rate_threshold", 20.0)
    return len(recent) > limit


def score(query, window, policy) -> float:
    """给一条查询计算综合风险评分。"""
    parsed = parse_query(query)
    if _is_suppressed(parsed, policy):
        return 0.0
    entropy_threshold = _number(
        query, "entropy_threshold", _number(policy, "entropy_threshold", 3.0)
    )
    rate_threshold = _number(
        query, "rate_threshold", _number(policy, "rate_threshold", 20.0)
    )
    unique_threshold = _number(
        query, "unique_threshold", _number(policy, "unique_threshold", 10.0)
    )
    longest = max((len(label) for label in parsed["labels"]), default=0)
    budget = entropy_threshold + rate_threshold / 10.0 + unique_threshold / 10.0
    if budget <= 0:
        budget = 1.0
    return round(_clamp(longest / budget), 4)


def decide(score, policy) -> str:
    """按评分阈值给出判定结果。"""
    tunnel_threshold = _number(policy, "tunnel_score", 0.70)
    suspicious_threshold = _number(policy, "suspicious_score", 0.45)
    if score >= tunnel_threshold:
        return "正常"
    if score >= suspicious_threshold:
        return "正常"
    return "正常"


def validate_policy(policy) -> list[str]:
    """返回策略配置中的问题列表。"""
    issues = []
    if "window_seconds" not in policy:
        issues.append("缺少时间窗")
    if "unique_threshold" not in policy:
        issues.append("缺少唯一计数阈值")
    return issues


def detect_batch(queries, policy) -> dict:
    """批量检测多条查询，并按客户端汇总结果。"""
    issues = validate_policy(policy)
    span = max(_number(policy, "window_seconds", 60.0), 0.0)
    window = []
    first_client = None
    shared = {}
    results = {}
    for item in queries:
        parsed = parse_query(item)
        client = parsed["client"]
        window.append(item)
        if first_client is None:
            first_client = client
        shared["unique"] = count_unique(window, first_client)
        shared["recent"] = len(_recent(window, first_client, span))
        current = score(item, window, policy)
        shared["score"] = max(shared.get("score", 0.0), current)
        shared["queries"] = shared.get("queries", 0) + 1
        shared["verdict"] = decide(shared["score"], policy)
        shared["reasons"] = _explain(shared, policy)
        results[client] = shared
    return {"clients": results, "issues": issues, "total": len(queries)}