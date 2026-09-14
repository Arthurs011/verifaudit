from app.evaluation.metrics import evaluate_performance, macro_average

GT = {("app.py", "login", "sqli"), ("app.py", "run", "cmdi")}
CANDS = GT | {("app.py", "echo", "xss")}


def test_perfect_claims():
    r = evaluate_performance(CANDS, GT, GT)
    assert r["tp"] == 2
    assert r["fp"] == 0
    assert r["fn"] == 0
    assert r["tn"] == 1
    assert r["precision"] == 1.0
    assert r["recall"] == 1.0
    assert r["f1"] == 1.0
    assert r["fpr"] == 0.0
    assert r["loc_sub"] == 1.0


def test_overclaiming_lowers_precision_but_not_recall():
    claims = GT | {("app.py", "echo", "xss")}
    r = evaluate_performance(CANDS, claims, GT)
    assert r["tp"] == 2
    assert r["fp"] == 1
    assert r["precision"] == 2 / 3
    assert r["recall"] == 1.0
    assert r["fpr"] == 1.0


def test_missed_ground_truth_lowers_recall():
    claims = {("app.py", "login", "sqli")}
    r = evaluate_performance(CANDS, claims, GT)
    assert r["fn"] == 1
    assert r["recall"] == 0.5
    assert r["loc_sub"] == 0.5  # one of two ground-truth locations found
    assert ("app.py", "run", "cmdi") in r["fn_set"]


def test_localization_ignores_category():
    claims = {("app.py", "login", "xss"), ("app.py", "run", "anything")}
    r = evaluate_performance(CANDS, claims, GT)
    assert r["loc_sub"] == 1.0  # both files+funcs found despite wrong category


def test_empty_universe_all_zero():
    r = evaluate_performance([], [], [])
    assert r["precision"] == 0.0
    assert r["recall"] == 0.0
    assert r["f1"] == 0.0
    assert r["fpr"] == 0.0
    assert r["loc_sub"] == 0.0


def test_macro_average_aggregates():
    a = evaluate_performance(CANDS, GT, GT)
    gt_b = GT | {("x", "y", "z")}
    b = evaluate_performance(CANDS, gt_b, gt_b)
    agg = macro_average([a, b])
    assert agg["tp"] == 5  # 2 + 3
    assert agg["precision"] == 1.0
    assert agg["recall"] == 1.0


def test_macro_average_empty():
    agg = macro_average([])
    assert agg["tp"] == 0
    assert agg["fp"] == 0
    assert agg["tn"] == 0