"""Activity anomaly detection (DEMO-GRADE, clearly labelled as such).

Hybrid detector:
  1. Isolation Forest trained on a SYNTHETIC baseline of "normal" 10-minute windows.
  2. Transparent rules (failed logins, security violations, download bursts).

Features per 10-minute window of one user's activity:
  total events, failed auth attempts, downloads, uploads, security violations.
"""
import numpy as np
from sklearn.ensemble import IsolationForest

WINDOW_SECONDS = 600
FEATURES = ["total", "failed_auth", "downloads", "uploads", "violations"]
FAILED_EVENTS = {"login_failed", "otp_failed", "reset_failed"}
VIOLATION_EVENTS = {"unauthorized_download", "unauthorized_delete", "integrity_failure", "unauthorized_admin"}


def synthetic_normal(n=2000, seed=42):
    rng = np.random.default_rng(seed)
    failed = rng.poisson(0.2, n)
    down = rng.poisson(1.0, n)
    up = rng.poisson(0.8, n)
    viol = (rng.random(n) < 0.01).astype(int)
    other = rng.poisson(1.5, n)
    total = failed + down + up + viol + other
    return np.column_stack([total, failed, down, up, viol])


def synthetic_attacks(n=300, seed=8):
    rng = np.random.default_rng(seed)
    rows = []
    for _ in range(n):
        kind = rng.integers(0, 3)
        if kind == 0:   # brute force
            failed, down, up, viol = rng.poisson(10), rng.poisson(1), 0, rng.poisson(0.3)
        elif kind == 1:  # bulk download / exfiltration
            failed, down, up, viol = rng.poisson(0.3), rng.poisson(16), 0, rng.poisson(0.5)
        else:            # probing other users' files
            failed, down, up, viol = rng.poisson(1), rng.poisson(2), 0, rng.poisson(4) + 2
        total = failed + down + up + viol + rng.poisson(1.5)
        rows.append([total, failed, down, up, viol])
    return np.array(rows)


def train_model(seed=42):
    model = IsolationForest(n_estimators=200, contamination=0.01, random_state=seed)
    model.fit(synthetic_normal(seed=seed))
    return model


def rule_reasons(f):
    total, failed, down, up, viol = f
    reasons = []
    if failed >= 5:
        reasons.append(f"{int(failed)} failed authentication attempts in 10 min")
    if viol >= 2:
        reasons.append(f"{int(viol)} unauthorized-access / integrity violations")
    if down >= 15:
        reasons.append(f"burst of {int(down)} downloads")
    return reasons


def windows_from_logs(rows):
    """rows: iterable of dicts/Rows with ts, event. Returns {window_start: [features]}."""
    buckets = {}
    for r in rows:
        start = (r["ts"] // WINDOW_SECONDS) * WINDOW_SECONDS
        f = buckets.setdefault(start, [0, 0, 0, 0, 0])
        f[0] += 1
        if r["event"] in FAILED_EVENTS:
            f[1] += 1
        elif r["event"] == "download":
            f[2] += 1
        elif r["event"] == "upload":
            f[3] += 1
        elif r["event"] in VIOLATION_EVENTS:
            f[4] += 1
    return buckets


def analyse(rows, model):
    buckets = windows_from_logs(rows)
    out = []
    for start in sorted(buckets, reverse=True):
        f = buckets[start]
        x = np.array([f])
        score = float(model.decision_function(x)[0])
        ml_flag = bool(model.predict(x)[0] == -1)
        reasons = rule_reasons(f)
        if ml_flag and not reasons:
            reasons.append("statistically unusual activity pattern (Isolation Forest)")
        out.append({
            "start": start,
            "features": dict(zip(FEATURES, f)),
            "score": round(score, 3),
            "flagged": ml_flag or bool(reasons),
            "reasons": reasons,
        })
    return out


def evaluate(seed=42):
    """Validation on SYNTHETIC data only (fresh samples, different seeds)."""
    model = train_model(seed)
    normal = synthetic_normal(1000, seed=seed + 1)
    attack = synthetic_attacks(300, seed=seed + 2)

    def run(X, use_rules):
        flags = model.predict(X) == -1
        if use_rules:
            flags = flags | np.array([bool(rule_reasons(r)) for r in X])
        return flags

    res = {}
    for name, use_rules in (("Isolation Forest only", False), ("Hybrid (IF + rules)", True)):
        fn = run(normal, use_rules)   # false alarms on normal
        tp = run(attack, use_rules)   # detections on attacks
        tp_n, fn_n = int(tp.sum()), int((~tp).sum())
        fp_n, tn_n = int(fn.sum()), int((~fn).sum())
        precision = tp_n / (tp_n + fp_n) if (tp_n + fp_n) else 0.0
        recall = tp_n / (tp_n + fn_n)
        fpr = fp_n / (fp_n + tn_n)
        res[name] = {"precision": round(precision, 3), "recall": round(recall, 3),
                     "false_positive_rate": round(fpr, 3),
                     "tp": tp_n, "fn": fn_n, "fp": fp_n, "tn": tn_n}
    res["_meta"] = {"normal_windows": 1000, "attack_windows": 300}
    return res
