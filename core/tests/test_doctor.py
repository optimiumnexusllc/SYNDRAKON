"""Préflight `syndrakon doctor` — logique pure vérifiable."""
from syndrakon.cli import _doctor_exit, _doctor_rows


def _rows(**over):
    base = dict(py=(3, 12), scope_allow=["*.acme.corp"], model_ok=True,
                engines_up=5, engines_total=5, env_text="PASS=abc123",
                has_docker=True, users_yaml=True, cfg_ok=True, brand_ok=True)
    base.update(over)
    return _doctor_rows(**base)


def _level(rows, name):
    return next(lvl for lvl, n, _ in rows if n == name)


def test_all_green_exits_zero():
    rows = _rows()
    assert not any(lvl == "fail" for lvl, _, _ in rows)
    assert _doctor_exit(rows) == 0


def test_empty_scope_is_hard_fail():
    rows = _rows(scope_allow=[])
    assert _level(rows, "Périmètre") == "fail"
    assert _doctor_exit(rows) == 1


def test_old_python_is_hard_fail():
    assert _level(_rows(py=(3, 10)), "Python") == "fail"


def test_default_secret_warns():
    assert _level(_rows(env_text="NEO4J_AUTH=neo4j/change-me"), "Secrets") == "warn"
    assert _level(_rows(env_text="NEO4J_AUTH=neo4j/Xk9z"), "Secrets") == "ok"


def test_model_down_warns_not_fails():
    rows = _rows(model_ok=False)
    assert _level(rows, "Modèle local") == "warn"
    assert _doctor_exit(rows) == 0  # warn ne bloque pas


def test_no_users_yaml_is_info():
    assert _level(_rows(users_yaml=False), "Auth/RBAC") == "info"
