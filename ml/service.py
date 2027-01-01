"""Aegis ML microservice — NIDS + phishing scoring API.

Run:  uvicorn service:app --port 8001   (from the ml/ directory)
Train the models first:  python -m aegis_ml.train
"""
import json
from contextlib import asynccontextmanager
from typing import Annotated, Dict, Optional

from aegis_ml import features, serve
from fastapi import FastAPI, HTTPException, Response
from fastapi.exceptions import RequestValidationError
from pydantic import AfterValidator, BaseModel, Field

_models: Dict[str, Optional[dict]] = {"nids": None, "phishing": None, "ueba": None, "dga": None}


@asynccontextmanager
async def lifespan(app: FastAPI):
    for name in _models:
        try:
            _models[name] = serve.load(name)
        except FileNotFoundError:
            _models[name] = None
    yield


app = FastAPI(title="Aegis ML Engine", version="0.1.0", lifespan=lifespan)


@app.exception_handler(RequestValidationError)
async def invalid_request(_request, exc: RequestValidationError) -> Response:
    """FastAPI's own handler repeats the rejected input and fails with a 500 if that is NaN or Infinity."""
    errors = [{k: v for k, v in e.items() if k != "input"} for e in exc.errors()]
    body = json.dumps({"detail": errors}, default=str)
    return Response(body, status_code=422, media_type="application/json")


def _address(url: str) -> str:
    features.url_features(url)  # a ValueError, and with it a 422, for something like http://[abc
    return url


# The models calculate with 32 bits: not every number fits, and NaN and Infinity never do.
Number = Annotated[float, Field(ge=-1e30, le=1e30, allow_inf_nan=False)]


class UrlIn(BaseModel):
    url: Annotated[str, AfterValidator(_address)]


class FlowIn(BaseModel):
    features: Dict[str, Number]


class LoginIn(BaseModel):
    context: Dict[str, Number]


class DomainIn(BaseModel):
    domain: str


@app.get("/health")
def health():
    return {
        "status": "ok",
        "models": {
            n: (None if b is None else b.get("source")) for n, b in _models.items()
        },
    }


@app.get("/model-info")
def model_info():
    """Version + provenance of each loaded model (hash, train date, sample count, metrics)."""
    out: Dict[str, Optional[dict]] = {}
    for name, b in _models.items():
        out[name] = None if b is None else {
            "source": b.get("source"),
            "trained_at": b.get("trained_at"),
            "n_samples": b.get("n_samples"),
            "n_features": len(b.get("feature_names", [])),
            "sha256": b.get("sha256"),
            "metrics": b.get("metrics"),
        }
    return out


@app.post("/score/url")
def score_url(body: UrlIn):
    if _models["phishing"] is None:
        raise HTTPException(503, "phishing model not loaded — train it first")
    return serve.score_url(_models["phishing"], body.url)


@app.post("/score/flow")
def score_flow(body: FlowIn):
    if _models["nids"] is None:
        raise HTTPException(503, "nids model not loaded — train it first")
    return serve.score_flow(_models["nids"], body.features)


@app.post("/score/login")
def score_login(body: LoginIn):
    if _models["ueba"] is None:
        raise HTTPException(503, "ueba model not loaded — train it first")
    return serve.score_login(_models["ueba"], body.context)


@app.post("/score/domain")
def score_domain(body: DomainIn):
    if _models["dga"] is None:
        raise HTTPException(503, "dga model not loaded — train it first")
    return serve.score_domain(_models["dga"], body.domain)
