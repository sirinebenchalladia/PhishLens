"""
preprocessing.py — Pipeline de normalisation des emails
Copie exacte du notebook Kaggle — NE PAS MODIFIER
"""
import re, unicodedata
import numpy as np
from bs4 import BeautifulSoup
from nltk.corpus import stopwords

# ── Dictionnaires sémantiques (identiques au notebook) ──────────────
PHISHING_PATTERNS = {
    r'\b(click here|click now|click below|verify now|confirm now|'
    r'act now|limited time|expires? (today|soon)|immediate(ly)?)\b':
        'CLICK_ACTION',

    r'\b(your account (will be|has been)? (suspend|terminat|block|disabl|lock)|'
    r'unauthorized access|security (alert|breach|warning)|'
    r'suspicious (activity|login|access))\b':
        'ACCOUNT_THREAT',

    r'\b(you have (won|been selected)|congratulations|prize|reward|'
    r'wire transfer|\$\s?\d+|€\s?\d+|bank account|'
    r'send money|transfer funds)\b':
        'MONEY_TOKEN',

    r'\b(enter your (password|username|credentials|ssn|social security|'
    r'credit card|card number|pin|cvv)|update (your )?(payment|billing))\b':
        'CREDENTIAL_TOKEN',

    r'\b(paypal|amazon|microsoft|apple|google|netflix|facebook|instagram|'
    r'bank of america|wells fargo|chase bank|irs|fbi|interpol)\b':
        'BRAND_SPOOF',

    r'\b(within \d+ hours?|in the next \d+ (hours?|minutes?|days?)|'
    r'before (midnight|today|tomorrow)|last (chance|warning|notice))\b':
        'URGENCY_TOKEN',
}

STOP_EN = set(stopwords.words('english'))
STOP_FR = set(stopwords.words('french'))
EMAIL_STOPS = {'subject', 'from', 'to', 'cc', 'bcc', 'date',
               'message', 'mime', 'version', 'content', 'type',
               'charset', 'utf', 'encoding', 'boundary'}
STOPWORDS_COMBINED = STOP_EN | STOP_FR | EMAIL_STOPS

PROTECTED_SUFFIXES = {
    'ing', 'tion', 'ness', 'less', 'ful', 'ment',
    'ized', 'ise', 'ize', 'ous', 'ive', 'ary'
}

# ── Features numériques ──────────────────────────────────────────────
URL_PAT    = re.compile(r'https?://[^\s]+')
EMAIL_PAT  = re.compile(r'[\w.+-]+@[\w-]+\.[a-z]{2,}')
SHORT_URLS = ['bit.ly', 'tinyurl', 'goo.gl', 't.co', 'ow.ly', 'rebrand.ly']
URGENCY_KW = ['urgent', 'immediately', 'expire', 'suspend', 'verify',
              'confirm', 'click here', 'act now', 'limited time']
MONEY_KW   = ['prize', 'won', 'reward', 'transfer', 'bank', 'wire', 'bitcoin']
THREAT_KW  = ['unauthorized', 'suspicious', 'blocked', 'terminated', 'locked']


def normalize_email_advanced(text: str) -> str:
    """Pipeline de normalisation en 12 étapes — copie exacte du notebook."""
    if not isinstance(text, str) or len(text.strip()) < 5:
        return ''

    # Étape 1 : Strip headers RFC 5322
    text = re.sub(
        r'^(Message-ID|From|To|Subject|Mime-Version|Content-Type|'
        r'Content-Transfer-Encoding|X-From|X-To|X-cc|X-bcc|'
        r'X-Folder|X-Origin|X-FileName):[^\n]*\n',
        '', text, flags=re.MULTILINE | re.IGNORECASE
    )

    # Étape 2 : Décodage HTML
    if '<html' in text.lower() or '<body' in text.lower():
        try:
            soup = BeautifulSoup(text, 'html.parser')
            for tag in soup(['script', 'style', 'head']):
                tag.decompose()
            text = soup.get_text(separator=' ')
        except:
            pass

    # Étape 3 : Injection tokens sémantiques
    text_lower = text.lower()
    for pattern, token in PHISHING_PATTERNS.items():
        text_lower = re.sub(pattern, f' {token} ', text_lower, flags=re.IGNORECASE)
    text = text_lower

    # Étape 4 : URLs → URL_TOKEN
    text = re.sub(r'https?://[^\s<>"{}|\\^`\[\]]+', ' URL_TOKEN ', text)
    text = re.sub(r'www\.[^\s]+', ' URL_TOKEN ', text)

    # Étape 5 : Emails → EMAIL_TOKEN
    text = re.sub(r'[\w.+-]+@[\w-]+\.[a-z]{2,}', ' EMAIL_TOKEN ', text)

    # Étape 6 : Montants → AMOUNT_TOKEN
    text = re.sub(r'[\$€£¥]\s?\d[\d,. ]*', ' AMOUNT_TOKEN ', text)
    text = re.sub(r'\d[\d,. ]*\s?[\$€£¥]', ' AMOUNT_TOKEN ', text)

    # Étape 7 : Ponctuation agressive
    text = re.sub(r'[!]{2,}', ' MULTI_EXCLAIM ', text)
    text = re.sub(r'[?]{2,}', ' MULTI_QUESTION ', text)
    text = re.sub(r'[.]{3,}', ' ', text)

    # Étape 8 : Caractères non-alphanumériques
    text = re.sub(r'[^a-zA-Z0-9_\s]', ' ', text)

    # Étape 9 : Normalisation espaces
    text = re.sub(r'\s+', ' ', text).strip()

    # Étape 10-12 : Stopwords, filtrage, stemming sélectif
    tokens = text.split()
    tokens = [t for t in tokens
              if t.lower() not in STOPWORDS_COMBINED or t.isupper()]
    tokens = [t for t in tokens if len(t) >= 3 or t.isupper()]

    result = []
    for tok in tokens:
        if tok.isupper():
            result.append(tok)
        elif any(tok.endswith(s) for s in PROTECTED_SUFFIXES):
            result.append(tok)
        else:
            result.append(tok)

    return ' '.join(result)


def extract_email_features(text: str) -> dict:
    """Extrait 15 features numériques — ordre identique au notebook."""
    if not isinstance(text, str):
        text = ''

    text_lower = text.lower()
    words      = text_lower.split()
    n_words    = max(len(words), 1)
    urls       = URL_PAT.findall(text)

    return {
        'char_count'         : len(text),
        'word_count'         : n_words,
        'avg_word_length'    : np.mean([len(w) for w in words]) if words else 0,
        'exclamation_ratio'  : text.count('!') / n_words,
        'question_ratio'     : text.count('?') / n_words,
        'uppercase_ratio'    : sum(1 for c in text if c.isupper()) / max(len(text), 1),
        'url_count'          : len(urls),
        'has_http_url'       : int(any(u.startswith('http://') for u in urls)),
        'has_shortened_url'  : int(any(any(s in u for s in SHORT_URLS) for u in urls)),
        'email_address_count': len(EMAIL_PAT.findall(text)),
        'urgency_kw_count'   : sum(kw in text_lower for kw in URGENCY_KW),
        'money_kw_count'     : sum(kw in text_lower for kw in MONEY_KW),
        'threat_kw_count'    : sum(kw in text_lower for kw in THREAT_KW),
        'has_html'           : int('<html' in text_lower or '<body' in text_lower),
        'html_link_count'    : len(re.findall(r'<a\s+[^>]*href', text_lower)),
    }
