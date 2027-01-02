"""ML tests: feature extraction, model quality, scoring."""
import csv
import sys
from types import SimpleNamespace

import pytest
from aegis_ml import adversarial, datasets, features, serve
from fastapi.testclient import TestClient
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import f1_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler


@pytest.fixture(autouse=True)
def _synthetic_data(tmp_path, monkeypatch):
    """Lists downloaded to ml/data must not change what the tests train on."""
    monkeypatch.setattr(datasets, "DATA", tmp_path)


def test_url_features():
    f = features.url_features("http://192.0.2.1/login")
    assert f["has_ip"] == 1 and f["is_http"] == 1 and f["has_suspicious_word"] == 1
    g = features.url_features("https://www.google.com/")
    assert g["has_ip"] == 0 and g["is_http"] == 0


def _train_phishing():
    X, y, names, _src = datasets.load_phishing()
    Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.25, random_state=0, stratify=y)
    model = Pipeline([
        ("scaler", StandardScaler()),
        ("clf", LogisticRegression(max_iter=1000)),
    ]).fit(Xtr, ytr)
    return model, names, f1_score(yte, model.predict(Xte))


def test_phishing_model_quality():
    _model, _names, f1 = _train_phishing()
    assert f1 > 0.85


def test_phishing_scoring():
    model, names, _f1 = _train_phishing()
    bundle = {"model": model, "feature_names": names}
    assert serve.score_url(bundle, "http://paypal.secure-login.verify.tk/login")["label"] == "phishing"
    assert serve.score_url(bundle, "https://www.github.com/user/repo")["label"] == "benign"


def test_nids_dataset_loads():
    X, y, names, src = datasets.load_nids()
    assert src in ("synthetic", "real(NSL-KDD)")
    assert 0 < y.mean() < 1  # both classes are present
    assert list(X.columns) == names


def test_login_features():
    f = features.login_features(
        {"failed_count": 20, "hour": 3, "num_ips": 5, "attempt_rate": 9, "distinct_users": 6})
    assert f["is_night"] == 1 and f["failed_count"] == 20
    assert features.login_features({"hour": 14})["is_night"] == 0


def _train_ueba():
    X, y, names, _src = datasets.load_login()
    Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.25, random_state=0, stratify=y)
    model = Pipeline([
        ("scaler", StandardScaler()),
        ("clf", RandomForestClassifier(n_estimators=80, random_state=0)),
    ]).fit(Xtr, ytr)
    return {"model": model, "feature_names": names}, f1_score(yte, model.predict(Xte))


def test_ueba_model_quality_and_scoring():
    bundle, f1 = _train_ueba()
    assert f1 > 0.85
    anomalous = {"failed_count": 25, "hour": 3, "num_ips": 6, "attempt_rate": 10, "distinct_users": 7}
    normal = {"failed_count": 0, "hour": 14, "num_ips": 1, "attempt_rate": 1, "distinct_users": 1}
    assert serve.score_login(bundle, anomalous)["label"] == "anomalous"
    assert serve.score_login(bundle, normal)["label"] == "normal"


def test_login_dataset_loads():
    X, y, names, src = datasets.load_login()
    assert src in ("synthetic", "real(csv)")
    assert 0 < y.mean() < 1
    assert list(X.columns) == names


# --- Milestone 5: DGA detector, explainability, adversarial ---
def test_domain_features_distinguish_dga():
    rand = features.domain_features("kq3x9zr7vw2htb8s.top")   # high entropy, long, few vowels
    dictw = features.domain_features("securecloud.com")        # pronounceable
    assert rand["entropy"] > dictw["entropy"]
    assert rand["vowel_ratio"] < dictw["vowel_ratio"]


def _train_dga():
    X, y, names, _src = datasets.load_dga()
    Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.25, random_state=0, stratify=y)
    model = Pipeline([
        ("scaler", StandardScaler()),
        ("clf", RandomForestClassifier(n_estimators=80, random_state=0)),
    ]).fit(Xtr, ytr)
    return {"model": model, "feature_names": names}, f1_score(yte, model.predict(Xte))


def test_dga_model_quality_and_scoring():
    bundle, f1 = _train_dga()
    assert f1 > 0.9
    assert serve.score_domain(bundle, "kq3x9zr7vw2htb8s.top")["label"] == "dga"
    assert serve.score_domain(bundle, "securecloud.com")["label"] == "benign"


def test_dga_dataset_loads():
    X, y, names, src = datasets.load_dga()
    assert src in ("synthetic", "real(csv)")
    assert 0 < y.mean() < 1
    assert list(X.columns) == names


def test_score_includes_explanation():
    model, names, _f1 = _train_phishing()
    bundle = {"model": model, "feature_names": names}
    out = serve.score_url(bundle, "http://paypal.secure-login.verify.tk/login")
    assert "top_features" in out and len(out["top_features"]) == 3
    assert all({"feature", "value", "weight"} <= set(tf) for tf in out["top_features"])


def test_adversarial_evasion_report_structure():
    model, names, _f1 = _train_phishing()
    bundle = {"model": model, "feature_names": names}
    report = adversarial.evasion_rate(bundle, [
        "http://paypal.secure-login.verify.tk/index",
        "http://192.0.2.55/account-confirm.php?cmd=login",
    ])
    assert set(report) == {"tested", "evaded", "evasion_rate", "robustness"}
    assert 0.0 <= report["evasion_rate"] <= 1.0
    assert round(report["evasion_rate"] + report["robustness"], 4) == 1.0


def test_ml_dga_and_evasion_rules(client):
    client.post("/api/ingest", json={"events": [
        {"agent_id": "ml-engine", "event_type": "dga_detection",
         "data": {"domain": "kq3x9zr7vw2htb8s.top", "score": 0.95}},
        {"agent_id": "ml-engine", "event_type": "ml_evasion",
         "data": {"model": "phishing", "evasion_rate": 0.5, "tested": 8, "evaded": 4}},
    ]})
    ids = {a["rule_id"] for a in client.get("/api/alerts").json()}
    assert "ml-dga" in ids and "ml-evasion" in ids


@pytest.mark.parametrize("domain", [
    "kq3x9zr7vw2htb8s.com.tr", "kq3x9zr7vw2htb8s.co.uk", "kq3x9zr7vw2htb8s.com.tr.", "kq3x9zr7vw2htb8s.bel.tr",
])
def test_names_below_a_country_code_are_judged_by_the_registered_part(domain):
    """It looked at "com" of .com.tr: the same random name had a score of 0.95 with .com and 0.03 there."""
    assert features.domain_features(domain) == features.domain_features("kq3x9zr7vw2htb8s.com")


@pytest.mark.parametrize("domain,same_as", [
    ("www.securecloud.com.tr", "www.securecloud.com"),  # one subdomain in both cases
    ("com.tr", "com.com"), ("securecloud.de", "securecloud.com"), ("a.securecloud.de", "a.securecloud.com"),
])
def test_the_ending_is_not_taken_for_a_subdomain(domain, same_as):
    assert features.domain_features(domain) == features.domain_features(same_as)


def test_dga_model_sees_names_below_a_country_code():
    bundle, _f1 = _train_dga()
    assert serve.score_domain(bundle, "kq3x9zr7vw2htb8s.com.tr")["label"] == "dga"
    assert serve.score_domain(bundle, "securecloud.com.tr")["label"] == "benign"


@pytest.fixture(scope="module")
def ml_service():
    """The scoring API itself, with models trained here."""
    import service

    phishing, names, _f1 = _train_phishing()
    X, y, nids_names, _src = datasets._synthetic_nids(400)
    nids = Pipeline([
        ("scaler", StandardScaler()), ("clf", RandomForestClassifier(n_estimators=10, random_state=0)),
    ]).fit(X, y)
    models = {"phishing": {"model": phishing, "feature_names": names},
              "nids": {"model": nids, "feature_names": nids_names}, "ueba": _train_ueba()[0], "dga": _train_dga()[0]}
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(serve, "load", models.get)
        with TestClient(service.app, raise_server_exceptions=False) as client:
            yield client


@pytest.mark.parametrize("url", ["http://[abc", "http://[1.2.3.4]/login", "[abc", "http://a]b/"])
def test_an_address_that_is_none_is_refused(ml_service, url):
    answer = ml_service.post("/score/url", json={"url": url})
    assert answer.status_code == 422, answer.text
    assert answer.json()["detail"]


@pytest.mark.parametrize("number", ["NaN", "Infinity", "-Infinity", "1e999", "1e300", "-1e39"])
@pytest.mark.parametrize("path,field", [("/score/flow", "features"), ("/score/login", "context")])
def test_numbers_the_model_cannot_take_are_refused(ml_service, path, field, number):
    """Python reads NaN and Infinity from JSON, and the answer that refuses them cannot contain them."""
    name = {"features": "count", "context": "failed_count"}[field]
    answer = ml_service.post(path, content=f'{{"{field}": {{"{name}": {number}}}}}',
                             headers={"Content-Type": "application/json"})
    assert answer.status_code == 422, answer.text
    assert name in answer.text


def test_the_service_still_scores(ml_service):
    for path, body in [
        ("/score/url", {"url": "paypal.secure-login.verify.tk/login"}), ("/score/url", {"url": "http://[::1]/"}),
        ("/score/domain", {"domain": "kq3x9zr7vw2htb8s.com.tr"}), ("/score/domain", {"domain": ""}),
        ("/score/flow", {"features": {"count": 1e12, "serror_rate": 1}}), ("/score/login", {"context": {"hour": 3}}),
    ]:
        answer = ml_service.post(path, json=body)
        assert answer.status_code == 200, (path, body, answer.text)
        assert 0 <= answer.json()["score"] <= 1


def test_one_broken_address_does_not_end_the_training(tmp_path):
    """Lists of phishing links contain some that cannot be parsed."""
    (tmp_path / "phishing.csv").write_text("url,label\nhttp://a.tk/login,1\nhttp://[abc,1\nhttps://github.com/,0\n")
    X, y, _names, src = datasets.load_phishing()
    assert (len(X), list(y), src) == (2, [1, 0], "real(csv)")


def test_phishing_csv_is_drawn_from_the_whole_list(tmp_path, monkeypatch):
    """The feed is sorted and starts with thousands of plain-http addresses: a model trained on its first lines
    called every http address phishing and no https one."""
    monkeypatch.setitem(sys.modules, "truststore", None)  # would replace ssl for the whole test run
    import fetch_datasets

    phishing = [f"http://{i:03}.example" for i in range(300)] + [f"https://z{i}.example/login" for i in range(300)]
    pages = [f"https://site{i}.example/page" for i in range(600)]
    replies = {
        fetch_datasets.PHISHING_URL: SimpleNamespace(content="\n".join(phishing).encode()),
        fetch_datasets.BENIGN_URL: SimpleNamespace(json=lambda: pages),
    }
    monkeypatch.setattr(fetch_datasets, "_get", replies.__getitem__)
    monkeypatch.setattr(fetch_datasets, "DATA", tmp_path)
    monkeypatch.setattr(fetch_datasets, "PER_CLASS", 200)
    assert fetch_datasets.build_phishing_csv()
    with open(tmp_path / "phishing.csv", encoding="utf-8") as f:
        labels = {row["url"]: row["label"] for row in csv.DictReader(f)}
    assert labels == {url: "1" if url in phishing else "0" for url in labels}
    assert sorted(labels.values()) == ["0"] * 200 + ["1"] * 200
    assert 50 < sum(url.startswith("https://z") for url in labels) < 150

    # A list that came back too short (moved, or an error page) must not replace the good file.
    monkeypatch.setattr(fetch_datasets, "PER_CLASS", 601)
    before = (tmp_path / "phishing.csv").read_bytes()
    assert not fetch_datasets.build_phishing_csv()
    assert (tmp_path / "phishing.csv").read_bytes() == before
