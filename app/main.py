# main.py — FastAPI Ensemble v2 (poids ajustés)
import json, logging, torch, joblib
import numpy as np
import torch.nn.functional as F
import databases
from contextlib import asynccontextmanager
from fastapi import FastAPI
from pydantic import BaseModel
from typing import List
from transformers import (RobertaForSequenceClassification, RobertaTokenizer,
                          RobertaConfig, BertTokenizer)
from app.preprocessing import normalize_email_advanced
from app.models import BertLSTMModel, CNNBiGRUModel

BASE   = "/opt/phishing-detector"
DB_URL = "postgresql://phishing_user:Phish@2026@localhost/phishing_db"

logging.basicConfig(level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("phishing-api")

state = {}

@asynccontextmanager
async def lifespan(app: FastAPI):
    await state["db"].connect()
    cfg = json.load(open(f"{BASE}/ensemble_config.json"))
    state["config"] = cfg
    log.info("Chargement des modeles ensemble v2...")

    # RoBERTa
    rob_tok_path = f"{BASE}/models/roberta_tokenizer"
    state["roberta_tokenizer"] = RobertaTokenizer.from_pretrained(rob_tok_path)
    rob_cfg = RobertaConfig.from_pretrained("roberta-base", num_labels=2)
    rob_model = RobertaForSequenceClassification(rob_cfg)
    rob_model.load_state_dict(torch.load(
        f"{BASE}/models/roberta_best.pt",
        map_location="cpu", weights_only=True))
    state["roberta_model"] = rob_model.eval()
    log.info("[OK] RoBERTa")

    # BERT-LSTM
    state["bert_tokenizer"] = BertTokenizer.from_pretrained(
        f"{BASE}/models/bert_tokenizer")
    bl = BertLSTMModel(
        bert_name="bert-base-uncased",
        lstm_hidden=cfg["BL_LSTM_HIDDEN"],
        lstm_layers=cfg["BL_LSTM_LAYERS"])
    bl.load_state_dict(torch.load(
        f"{BASE}/models/bert_lstm_best.pt",
        map_location="cpu", weights_only=True))
    state["bert_lstm_model"] = bl.eval()
    log.info("[OK] BERT-LSTM")

    # CNN-BiGRU
    state["cnn_vocab"] = joblib.load(f"{BASE}/artifacts/cnn_bigru_vocab.joblib")
    cnn = CNNBiGRUModel(
        vocab_size=cfg["CNN_VOCAB_SIZE"],
        embed_dim=cfg["CNN_EMBED_DIM"],
        cnn_filters=cfg["CNN_FILTERS"],
        kernel_sizes=cfg["CNN_KERNEL_SIZES"],
        gru_hidden=cfg["GRU_HIDDEN"],
        gru_layers=cfg["GRU_LAYERS"])
    cnn.load_state_dict(torch.load(
        f"{BASE}/models/cnn_bigru_best.pt",
        map_location="cpu", weights_only=True))
    state["cnn_bigru_model"] = cnn.eval()
    log.info("[OK] CNN-BiGRU")

    # Meta-learner
    state["meta_clf"] = joblib.load(f"{BASE}/models/stacking_meta_clf.joblib")
    log.info("[OK] Meta-learner — Tous les modeles charges")

    yield
    await state["db"].disconnect()

state["db"] = databases.Database(DB_URL)
app = FastAPI(title="Phishing Detection API v2", version="2.0",
              lifespan=lifespan)


def text_to_ids(text, vocab, max_len):
    tokens = str(text).lower().split()[:max_len]
    ids    = [vocab.get(t, 1) for t in tokens]
    ids   += [0] * (max_len - len(ids))
    return ids


class EmailPayload(BaseModel):
    subject     : str = ""
    sender      : str = ""
    recipient   : str = ""
    body        : str = ""
    headers     : dict = {}
    url_features: List[float] = []

class BatchPayload(BaseModel):
    emails: List[EmailPayload]


@app.get("/health")
async def health():
    return {
        "status"       : "ok",
        "models_loaded": "roberta_model" in state,
        "architecture" : "ensemble_v2",
        "device"       : "cpu"
    }


@app.post("/analyze")
async def analyze(email: EmailPayload):
    cfg       = state["config"]
    raw_text  = f"{email.subject} {email.body}"
    norm_text = normalize_email_advanced(raw_text)
    text_input = norm_text[:2000]

    # RoBERTa
    enc_rob = state["roberta_tokenizer"](
        text_input, truncation=True, padding="max_length",
        max_length=cfg["ROB_MAX_LEN"], return_tensors="pt")
    with torch.no_grad():
        p_rob = float(F.softmax(
            state["roberta_model"](**enc_rob).logits, dim=1)[0, 1])

    # BERT-LSTM
    enc_bl = state["bert_tokenizer"](
        text_input, truncation=True, padding="max_length",
        max_length=cfg["BL_MAX_LEN"], return_tensors="pt")
    with torch.no_grad():
        p_bl = float(F.softmax(
            state["bert_lstm_model"](
                enc_bl["input_ids"], enc_bl["attention_mask"]),
            dim=1)[0, 1])

    # CNN-BiGRU
    ids_t = torch.tensor(
        [text_to_ids(norm_text, state["cnn_vocab"], cfg["CNN_MAX_LEN"])],
        dtype=torch.long)
    with torch.no_grad():
        p_cnn = float(F.softmax(
            state["cnn_bigru_model"](ids_t), dim=1)[0, 1])

    # Score final pondéré — CNN-BiGRU x2 plus influent
    w_rob = cfg.get("W_ROBERTA",   0.25)
    w_bl  = cfg.get("W_BERT_LSTM", 0.25)
    w_cnn = cfg.get("W_CNN_BIGRU", 0.50)
    score_final = w_rob * p_rob + w_bl * p_bl + w_cnn * p_cnn

    # Score soft et stack conservés pour traçabilité
    score_soft  = (p_rob + p_bl + p_cnn) / 3
    score_stack = float(state["meta_clf"].predict_proba(
        np.array([[p_rob, p_bl, p_cnn]]))[0, 1])

    tP = cfg["THRESH_PHISHING"]
    tE = cfg["THRESH_ESCALATE"]
    if score_final >= tP:
        decision, label_final = "BLOCK", 1
    elif score_final >= tE:
        decision, label_final = "ESCALATE", 2
    else:
        decision, label_final = "DELIVER", 0

    log.info(f"[{decision}] score={score_final:.3f} "
             f"rob={p_rob:.3f} bl={p_bl:.3f} cnn={p_cnn:.3f} "
             f"from={email.sender}")

    try:
        await state["db"].execute("""
            INSERT INTO analyzed_emails
              (message_id, sender, recipient, subject, body_preview,
               p_roberta, p_bert_lstm, p_cnn_bigru,
               score_final, label_final, decision,
               raw_headers, architecture)
            VALUES
              (:mid, :sen, :rcpt, :subj, :prev,
               :p1, :p2, :p3,
               :score, :lf, :dec,
               :hdrs, :arch)
            ON CONFLICT (message_id) DO NOTHING
        """, {
            "mid" : email.headers.get("Message-ID",
                    f"<auto-{abs(hash(raw_text))}>"),
            "sen" : email.sender,
            "rcpt": email.recipient or email.headers.get("To", ""),
            "subj": email.subject[:255],
            "prev": email.body[:500],
            "p1"  : round(p_rob,  4),
            "p2"  : round(p_bl,   4),
            "p3"  : round(p_cnn,  4),
            "score": round(score_final, 4),
            "lf"  : label_final,
            "dec" : decision,
            "hdrs": json.dumps(email.headers),
            "arch": "ensemble_v2"
        })
    except Exception as e:
        log.error(f"DB insert error: {e}")

    return {
        "score_final" : round(score_final, 4),
        "score_soft"  : round(score_soft,  4),
        "score_stack" : round(score_stack, 4),
        "decision"    : decision,
        "label_final" : label_final,
        "p_roberta"   : round(p_rob,  4),
        "p_bert_lstm" : round(p_bl,   4),
        "p_cnn_bigru" : round(p_cnn,  4)
    }


@app.post("/batch")
async def batch_analyze(payload: BatchPayload):
    results = [await analyze(e) for e in payload.emails]
    return {"results": results, "count": len(results)}
