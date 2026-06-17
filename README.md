
PhishLens est un système de détection du phishing basé sur un ensemble de modèles
deep learning (RoBERTa, BERT-LSTM, CNN-BiGRU) déployé au niveau d'une passerelle
SMTP (Postfix + Milter) ou d'une boîte Gmail (API Gmail OAuth2).
## Composants
- **FastAPI** : API de détection (`/analyze`, `/health`, `/batch`)
- **Ensemble de modèles** : RoBERTa + BERT-LSTM + CNN-BiGRU (Soft Voting pondéré)
- **PostgreSQL** : Stockage des résultats d'analyse
- **Streamlit** : Dashboard SOC avec workflow de vérification
- **Postfix + Milter** : Interception SMTP en temps réel

## Installation

### Prérequis
- Ubuntu 22.04 LTS
- Python 3.11+
- PostgreSQL 14+
- Postfix

### Installation des dépendances
```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

### Configuration de la base de données
```bash
psql -U phishing_user -d phishing_db -f deployment/schema.sql
```

### Téléchargement des modèles
Les modèles entraînés (>900 MB) ne sont pas inclus dans ce dépôt.
Télécharger depuis Kaggle :
- `roberta_best.pt`
- `bert_lstm_best.pt`
- `cnn_bigru_best.pt`
- `cnn_bigru_vocab.joblib`
- `stacking_meta_clf.joblib`

Placer dans `/opt/phishing-detector/models/`

### Lancement
```bash
# API FastAPI
uvicorn app.main:app --host 0.0.0.0 --port 8000

# Dashboard SOC
streamlit run dashboard/app.py --server.port 8501
```

## Performances des modèles
| Modèle | F1 Score | AUC-ROC |
|--------|----------|---------|
| RoBERTa | 99.30% | 99.94% |
| BERT-LSTM | 99.20% | 99.95% |
| CNN-BiGRU | 98.53% | 99.87% |
| **Ensemble** | **99.39%** | **99.97%** |

## Datasets utilisés
- Kaggle Phishing Email Dataset (subhajournal)
- Enron Email Dataset
- CEAS_08
- Nazario Phishing
- PhiUSIIL Phishing URL Dataset
- PhishTank

## Avertissement
Ce projet est développé dans un cadre académique (PFE).
Les simulations d'attaque sont réalisées dans un environnement isolé.

## Auteur
Ben Challadia Sirine dans le cadre de projet de fin d'étude
