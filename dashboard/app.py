# dashboard/app.py — Phishing Shield SOC Dashboard v3.1
import plotly.express as px
import plotly.graph_objects as go
from plotly.subplots import make_subplots
import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import psycopg2, hashlib
from datetime import datetime, timedelta
from contextlib import contextmanager

st.set_page_config(
    page_title="Phishing Shield — SOC Dashboard",
    page_icon="🛡️", layout="wide",
    initial_sidebar_state="expanded"
)

DB_CONFIG = {
    "host": "localhost", "database": "phishing_db",
    "user": "phishing_user", "password": "Phish@2026", "port": 5432
}

st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;600;700&family=Inter:wght@300;400;500;600&display=swap');
html, body, [class*="css"] { font-family: 'Inter', sans-serif; }
[data-testid="stMetricValue"] {
    font-family: 'JetBrains Mono', monospace;
    font-size: 1.8rem; font-weight: 700;
}
[data-testid="stMetricLabel"] {
    font-size: 0.78rem; text-transform: uppercase;
    letter-spacing: 0.08em; opacity: 0.7;
}
.section-title {
    font-family: 'JetBrains Mono', monospace; font-size: 0.7rem;
    text-transform: uppercase; letter-spacing: 0.15em; color: #64748b;
    margin-bottom: 16px; border-bottom: 1px solid #1e293b; padding-bottom: 8px;
}
.review-box {
    background: #0f2a1a;
    border: 1px solid #22c55e44;
    border-left: 3px solid #22c55e;
    border-radius: 10px;
    padding: 14px 16px;
    margin: 8px 0;
}
.badge-verified {
    background: #22c55e; color: #fff; padding: 2px 10px;
    border-radius: 4px; font-size: .72rem; font-weight: 700;
    font-family: 'JetBrains Mono', monospace;
}
.badge-pending {
    background: #334155; color: #94a3b8; padding: 2px 10px;
    border-radius: 4px; font-size: .72rem; font-weight: 700;
    font-family: 'JetBrains Mono', monospace;
}
</style>
""", unsafe_allow_html=True)

USERS = {
    "admin"  : hashlib.sha256(b"Admin@2026").hexdigest(),
    "analyst": hashlib.sha256(b"Analyst@2026").hexdigest(),
    "viewer" : hashlib.sha256(b"Read@2026").hexdigest(),
}

def login_page():
    _, col, _ = st.columns([1, 2, 1])
    with col:
        st.markdown("""
        <div style='text-align:center; padding:40px 0 20px'>
            <div style='font-size:3rem'>🛡️</div>
            <h2 style='font-family:JetBrains Mono,monospace; margin:8px 0'>PhishLens</h2>
            <p style='color:#64748b; font-size:.9rem'>PhishLens Dashboard — Authentification requise</p>
        </div>
        """, unsafe_allow_html=True)
        user = st.text_input("Utilisateur")
        pw   = st.text_input("Mot de passe", type="password")
        if st.button("Se connecter", use_container_width=True, type="primary"):
            if user in USERS and USERS[user] == hashlib.sha256(pw.encode()).hexdigest():
                st.session_state.update(auth=True, username=user,
                    role="admin" if user == "admin" else "analyst")
                st.rerun()
            else:
                st.error("Identifiants incorrects")

@contextmanager
def get_db():
    conn = psycopg2.connect(**DB_CONFIG)
    try:
        yield conn
    finally:
        conn.close()

@st.cache_data(ttl=30)
def load_emails(days=30):
    with get_db() as conn:
        return pd.read_sql(f"""
            SELECT id, message_id, sender, recipient, subject,
                   body_preview, p_roberta, p_bert_lstm, p_cnn_bigru,
                   score_final, label_final, decision,
                   reviewed, reviewed_by, reviewed_at,
                   review_comment, false_positive,
                   architecture, received_at
            FROM analyzed_emails
            WHERE received_at >= NOW() - INTERVAL '{days} days'
            ORDER BY received_at DESC LIMIT 5000
        """, conn, parse_dates=["received_at", "reviewed_at"])

@st.cache_data(ttl=30)
def load_stats(days=30):
    with get_db() as conn:
        df = pd.read_sql(f"""
            SELECT
                COUNT(*)                                       AS total,
                SUM(CASE WHEN decision='BLOCK'    THEN 1 END) AS blocked,
                SUM(CASE WHEN decision='DELIVER'  THEN 1 END) AS delivered,
                SUM(CASE WHEN reviewed=true       THEN 1 END) AS reviewed,
                SUM(CASE WHEN false_positive=true THEN 1 END) AS false_positives
            FROM analyzed_emails
            WHERE received_at >= NOW() - INTERVAL '{days} days'
        """, conn)
    return df.iloc[0] if not df.empty else None

@st.cache_data(ttl=15)
def load_pending_alerts(minutes=60):
    with get_db() as conn:
        return pd.read_sql(f"""
            SELECT COUNT(*) AS count
            FROM analyzed_emails
            WHERE decision = 'BLOCK'
              AND (reviewed = false OR reviewed IS NULL)
              AND received_at >= NOW() - INTERVAL '{minutes} minutes'
        """, conn)

@st.cache_data(ttl=60)
def load_timeline_daily(days=30):
    with get_db() as conn:
        return pd.read_sql(f"""
            SELECT DATE_TRUNC('day', received_at) AS day,
                   COUNT(*) AS count,
                   ROUND(AVG(score_final)::numeric, 3) AS score_moyen
            FROM analyzed_emails
            WHERE received_at >= NOW() - INTERVAL '{days} days'
              AND decision = 'BLOCK'
            GROUP BY 1 ORDER BY 1
        """, conn, parse_dates=["day"])
@st.cache_data(ttl=60)
def load_timeline_hourly(days=7):
    with get_db() as conn:
        return pd.read_sql(f"""
            SELECT DATE_TRUNC('hour', received_at) AS hour,
                   COUNT(*) AS count,
                   ROUND(AVG(score_final)::numeric, 3) AS score_moyen
            FROM analyzed_emails
            WHERE received_at >= NOW() - INTERVAL '{days} days'
              AND decision = 'BLOCK'
            GROUP BY 1 ORDER BY 1
        """, conn, parse_dates=["hour"])

@st.cache_data(ttl=60)
def load_heatmap_data(days=30):
    with get_db() as conn:
        return pd.read_sql(f"""
            SELECT
                EXTRACT(DOW FROM received_at)::int AS dow,
                EXTRACT(HOUR FROM received_at)::int AS hour_of_day,
                COUNT(*) AS count
            FROM analyzed_emails
            WHERE decision = 'BLOCK'
              AND received_at >= NOW() - INTERVAL '{days} days'
            GROUP BY 1, 2
            ORDER BY 1, 2
        """, conn)

@st.cache_data(ttl=60)
def load_score_distribution(days=30):
    with get_db() as conn:
        return pd.read_sql(f"""
            SELECT score_final, decision,
                   DATE_TRUNC('day', received_at) AS day
            FROM analyzed_emails
            WHERE received_at >= NOW() - INTERVAL '{days} days'
        """, conn, parse_dates=["day"])
@st.cache_data(ttl=60)
def load_top_senders(days=30):
    with get_db() as conn:
        return pd.read_sql(f"""
            SELECT sender,
                   COUNT(*)                                    AS total_emails,
                   SUM(CASE WHEN decision='BLOCK' THEN 1 END) AS emails_bloques,
                   ROUND(AVG(score_final)::numeric, 3)        AS score_moyen,
                   MAX(received_at)                           AS dernier_email
            FROM analyzed_emails
            WHERE received_at >= NOW() - INTERVAL '{days} days'
            GROUP BY sender
            ORDER BY emails_bloques DESC NULLS LAST, total_emails DESC
            LIMIT 10
        """, conn, parse_dates=["dernier_email"])

@st.cache_data(ttl=30)
def load_blocked_emails(days=30, recipient_filter="", search="",
                        date_from=None, date_to=None):
    where = "WHERE decision = 'BLOCK'"
    where += f" AND received_at >= NOW() - INTERVAL '{days} days'"
    if recipient_filter:
        where += f" AND recipient ILIKE '%{recipient_filter}%'"
    if search:
        where += f" AND (sender ILIKE '%{search}%' OR subject ILIKE '%{search}%')"
    if date_from:
        where += f" AND received_at >= '{date_from}'"
    if date_to:
        where += f" AND received_at <= '{date_to} 23:59:59'"
    with get_db() as conn:
        return pd.read_sql(f"""
            SELECT id, sender, recipient, subject, body_preview,
                   score_final, p_roberta, p_bert_lstm, p_cnn_bigru,
                   reviewed, reviewed_by, reviewed_at,
                   review_comment, false_positive, received_at
            FROM analyzed_emails
            {where}
            ORDER BY received_at DESC LIMIT 1000
        """, conn, parse_dates=["received_at", "reviewed_at"])

def mark_reviewed(email_id, analyst, is_fp, comment=""):
    with get_db() as conn:
        cur = conn.cursor()
        cur.execute("""
            UPDATE analyzed_emails
            SET reviewed      = true,
                reviewed_by   = %s,
                reviewed_at   = NOW(),
                false_positive = %s,
                review_comment = %s
            WHERE id = %s
        """, (analyst, is_fp, comment.strip() or None, email_id))
        conn.commit()

def unmark_reviewed(email_id):
    with get_db() as conn:
        cur = conn.cursor()
        cur.execute("""
            UPDATE analyzed_emails
            SET reviewed       = false,
                reviewed_by    = NULL,
                reviewed_at    = NULL,
                false_positive = false,
                review_comment = NULL
            WHERE id = %s
        """, (email_id,))
        conn.commit()

def main_dashboard():
    with st.sidebar:
        st.markdown("""
        <div style='padding:8px 0 16px'>
            <div style='font-family:JetBrains Mono,monospace;
                        font-size:1.1rem; font-weight:700'>🛡️ PhishLens</div>
            <div style='font-size:.75rem; color:#64748b; margin-top:4px'>PhishLens Dashboard v3.1</div>
        </div>
        """, unsafe_allow_html=True)
        st.markdown(f"👤 **{st.session_state['username']}**")
        st.markdown("---")
        page = st.selectbox("Navigation", [
            "📊 Vue d'ensemble",
            "🚫 Emails bloqués",
            "🔬 Analyse des scores",
            "🔍 Détail email",
        ])
        st.markdown("---")
        days = st.selectbox("Période", [1, 7, 14, 30, 90], index=3,
                            format_func=lambda x: f"{x} jour(s)")
        st.markdown("---")
        if st.button("🔄 Actualiser", use_container_width=True):
            st.cache_data.clear(); st.rerun()
        if st.button("🚪 Déconnexion", use_container_width=True):
            st.session_state.clear(); st.rerun()
#Alerte SOC — emails BLOCK non vérifiés récents
    try:
        pending = load_pending_alerts(minutes=60)
        pending_count = int(pending.iloc[0]["count"]) if not pending.empty else 0
    except Exception:
        pending_count = 0

    if pending_count > 0:
        st.markdown(f"""
        <div style='background:#7f1d1d; border:1px solid #ef4444;
                    border-left:5px solid #ef4444; border-radius:8px;
                    padding:14px 18px; margin-bottom:16px;
                    display:flex; align-items:center; justify-content:space-between'>
            <div>
                <span style='font-size:1.3rem'>🚨</span>
                <span style='font-weight:700; color:#fecaca; font-size:1.05rem'>
                    {pending_count} email(s) phishing bloqué(s) en attente de vérification SOC
                </span>
                <div style='color:#fca5a5; font-size:.85rem; margin-top:4px'>
                    Détecté(s) au cours de la dernière heure — action requise.
                </div>
            </div>
        </div>
        """, unsafe_allow_html=True)
    try:
        stats = load_stats(days)
        df    = load_emails(days)
    except Exception as e:
        st.error(f"Erreur DB : {e}"); return

    COLORS = {"BLOCK": "#ef4444", "DELIVER": "#22c55e"}

    # ── Vue d'ensemble ────────────────────────────────────────────
    if page == "📊 Vue d'ensemble":
        st.markdown("<div class='section-title'>Vue d'ensemble</div>",
                    unsafe_allow_html=True)

        # ── Métriques globales ────────────────────────────────────────
        if stats is not None:
            total     = int(stats.total or 0)
            blocked   = int(stats.blocked or 0)
            delivered = int(stats.delivered or 0)
            reviewed  = int(stats.reviewed or 0)
            fp        = int(stats.false_positives or 0)
            block_pct = (blocked / total * 100) if total > 0 else 0
            c1,c2,c3,c4,c5 = st.columns(5)
            c1.metric("📨 Total analysés", f"{total:,}")
            c2.metric("🚫 Bloqués", f"{blocked:,}",
                      delta=f"{block_pct:.1f}% du trafic",
                      delta_color="inverse")
            c3.metric("✅ Livrés", f"{delivered:,}")
            c4.metric("👁️ Vérifiés SOC", f"{reviewed:,}")
            c5.metric("🔁 Faux positifs", f"{fp:,}")

        st.markdown("---")

        # ── Graphique 1 — Évolution emails bloqués ───────────────────
        st.markdown("### 📈 Évolution des emails bloqués")
        tl_col1, tl_col2 = st.columns([4, 1])
        with tl_col2:
            granularite = st.selectbox(
                "Granularité", ["Jour", "Heure"], index=0,
                key="granularite_sel")
        if granularite == "Heure":
            tl = load_timeline_hourly(min(days, 7))
            x_col = "hour"
        else:
            tl = load_timeline_daily(days)
            x_col = "day"
        with tl_col1:
            if not tl.empty:
                import numpy as np
                now = pd.Timestamp.now(tz="UTC").tz_localize(None)
                if pd.api.types.is_datetime64tz_dtype(tl[x_col]):
                    tl[x_col] = tl[x_col].dt.tz_localize(None)
                tl = tl[tl[x_col] <= now]
                fig_tl = make_subplots(specs=[[{"secondary_y": True}]])
                fig_tl.add_trace(go.Bar(
                    x=tl[x_col], y=tl["count"],
                    name="Emails bloqués",
                    marker_color="#ef4444", opacity=0.85,
                    hovertemplate="<b>%{x|%d/%m %H:%M}</b><br>Bloqués : <b>%{y}</b><extra></extra>"
                ), secondary_y=False)
                if "score_moyen" in tl.columns and tl["score_moyen"].notna().any():
                    fig_tl.add_trace(go.Scatter(
                        x=tl[x_col], y=tl["score_moyen"],
                        name="Score moyen",
                        line=dict(color="#f59e0b", width=2),
                        mode="lines+markers",
                        marker=dict(size=5, color="#f59e0b"),
                        hovertemplate="Score moyen : <b>%{y:.3f}</b><extra></extra>"
                    ), secondary_y=True)
                if len(tl) >= 3:
                    x_num = np.arange(len(tl))
                    z     = np.polyfit(x_num, tl["count"].fillna(0), 1)
                    trend = np.poly1d(z)(x_num)
                    fig_tl.add_trace(go.Scatter(
                        x=tl[x_col], y=trend, name="Tendance",
                        line=dict(color="#94a3b8", width=1.5, dash="dash"),
                        hoverinfo="skip", showlegend=True
                    ), secondary_y=False)
                if len(tl) >= 5:
                    seuil = tl["count"].mean() + 1.5 * tl["count"].std()
                    if seuil > tl["count"].max() * 0.5:
                        fig_tl.add_hline(
                            y=seuil, line_dash="dot",
                            line_color="#fbbf24", line_width=1.5,
                            annotation_text=f"⚠ Seuil ({seuil:.0f})",
                            annotation_font_color="#fbbf24",
                            annotation_position="top right",
                            secondary_y=False)
                fig_tl.update_layout(
                    paper_bgcolor="rgba(0,0,0,0)",
                    plot_bgcolor="rgba(0,0,0,0)",
                    hovermode="x unified",
                    legend=dict(orientation="h", yanchor="bottom",
                                y=1.02, xanchor="right", x=1,
                                font=dict(size=11)),
                    xaxis=dict(showgrid=False,
                               range=[tl[x_col].min(), now],
                               rangeslider=dict(visible=True, thickness=0.05)),
                    yaxis=dict(showgrid=True, gridcolor="#1e293b",
                               title="Emails bloqués", rangemode="tozero"),
                    yaxis2=dict(title="Score moyen", range=[0, 1],
                                showgrid=False, tickformat=".2f"),
                    height=400, margin=dict(t=40, b=60))
                st.plotly_chart(fig_tl, use_container_width=True)
            else:
                st.info("Pas encore assez de données pour afficher l'évolution.")

        st.markdown("---")

        # ── Graphiques 2 et 3 ─────────────────────────────────────────
        col1, col2 = st.columns([1, 2])
        with col1:
            st.markdown("###  Répartition BLOCK / DELIVER")
            if not df.empty:
                vc = df[df["decision"].isin(["BLOCK","DELIVER"])]["decision"]                       .value_counts().reset_index()
                vc.columns = ["decision","count"]
                total_vc  = vc["count"].sum()
                pct_block = (vc[vc["decision"]=="BLOCK"]["count"].sum()
                             / total_vc * 100) if total_vc > 0 else 0
                fig_pie = go.Figure(go.Pie(
                    labels=vc["decision"], values=vc["count"],
                    hole=0.62,
                    marker=dict(colors=["#ef4444","#22c55e"],
                                line=dict(color="#0f172a", width=2)),
                    textinfo="percent+label", textfont=dict(size=12),
                    pull=[0.06 if d=="BLOCK" else 0 for d in vc["decision"]],
                    hovertemplate="<b>%{label}</b><br>Nombre : <b>%{value}</b><br>Part : <b>%{percent}</b><extra></extra>"
                ))
                fig_pie.add_annotation(
                    text=f"<b>{pct_block:.1f}%</b><br><span style='font-size:11px'>Bloqués</span>",
                    x=0.5, y=0.5, showarrow=False,
                    font=dict(size=18, color="#ef4444"), align="center")
                fig_pie.update_layout(
                    paper_bgcolor="rgba(0,0,0,0)", showlegend=False,
                    height=280, margin=dict(t=10, b=10, l=10, r=10))
                st.plotly_chart(fig_pie, use_container_width=True)
                if pct_block >= 50:
                    st.error(f"🔴 Alerte : taux de blocage élevé ({pct_block:.1f}%)")
                elif pct_block >= 20:
                    st.warning(f"🟠 Attention : taux modéré ({pct_block:.1f}%)")
                else:
                    st.success(f"🟢 Normal : taux faible ({pct_block:.1f}%)")
        with col2:
            st.markdown("### 🎯 Top expéditeurs suspects")
            ts = load_top_senders(days)
            if not ts.empty:
                ts_top = ts.head(8).copy()
                ts_top["sender_short"] = ts_top["sender"].apply(
                    lambda x: x[:35] + "…" if len(x) > 35 else x)
                fig_top = go.Figure()
                fig_top.add_trace(go.Bar(
                    y=ts_top["sender_short"],
                    x=ts_top["emails_bloques"].fillna(0).astype(int),
                    orientation="h",
                    marker=dict(
                        color=ts_top["score_moyen"],
                        colorscale=[[0,"#22c55e"],[0.4,"#f59e0b"],[0.7,"#ef4444"],[1,"#7f1d1d"]],
                        cmin=0, cmax=1,
                        colorbar=dict(title=dict(text="Score moyen", side="right"),
                                      thickness=10, len=0.85,
                                      tickformat=".2f", tickfont=dict(size=10)),
                        line=dict(color="rgba(0,0,0,0)", width=0)),
                    text=[f"  {int(v)} bloqué(s) — score {s:.2f}"
                          for v,s in zip(ts_top["emails_bloques"].fillna(0),
                                         ts_top["score_moyen"].fillna(0))],
                    textposition="inside",
                    textfont=dict(color="white", size=11),
                    hovertemplate="<b>%{y}</b><br>Emails bloqués : <b>%{x}</b><br>Score moyen : <b>%{marker.color:.3f}</b><extra></extra>"
                ))
                fig_top.update_layout(
                    paper_bgcolor="rgba(0,0,0,0)",
                    plot_bgcolor="rgba(0,0,0,0)",
                    yaxis=dict(autorange="reversed", showgrid=False,
                               tickfont=dict(size=11)),
                    xaxis=dict(showgrid=True, gridcolor="#1e293b",
                               title="Nombre d'emails bloqués", dtick=1),
                    showlegend=False, hovermode="y",
                    height=340, margin=dict(t=10, b=30, l=10, r=100))
                st.plotly_chart(fig_top, use_container_width=True)

        st.markdown("---")

        # ── Heatmap corrigée ──────────────────────────────────────────
        st.markdown("### 🌡️ Heatmap — Activité suspecte par heure et jour")
        hm_data = load_heatmap_data(days)
        if not hm_data.empty:
            days_map   = {0:"Dimanche",1:"Lundi",2:"Mardi",3:"Mercredi",
                          4:"Jeudi",5:"Vendredi",6:"Samedi"}
            days_order = ["Lundi","Mardi","Mercredi","Jeudi",
                          "Vendredi","Samedi","Dimanche"]
            hm_data["jour"] = hm_data["dow"].map(days_map)
            pivot = hm_data.pivot_table(
                index="jour", columns="hour_of_day",
                values="count", fill_value=0)
            pivot = pivot.reindex([d for d in days_order if d in pivot.index])
            for h in range(24):
                if h not in pivot.columns:
                    pivot[h] = 0
            pivot = pivot[sorted(pivot.columns)]
            fig_hm = go.Figure(go.Heatmap(
                z=pivot.values,
                x=[f"{h:02d}h" for h in pivot.columns],
                y=pivot.index.tolist(),
                colorscale=[[0.0,"#0f172a"],[0.01,"#1e293b"],
                             [0.3,"#7f1d1d"],[0.65,"#dc2626"],[1.0,"#fca5a5"]],
                hovertemplate="Jour : <b>%{y}</b><br>Heure : <b>%{x}</b><br>Emails bloqués : <b>%{z}</b><extra></extra>",
                colorbar=dict(title=dict(text="Emails bloqués", side="right"),
                              thickness=10, tickfont=dict(size=10)),
                xgap=1, ygap=1))
            fig_hm.update_layout(
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor="rgba(0,0,0,0)",
                xaxis=dict(side="bottom", showgrid=False,
                           tickangle=0, tickfont=dict(size=10)),
                yaxis=dict(showgrid=False, tickfont=dict(size=11)),
                height=260, margin=dict(t=10, b=40, l=10, r=80))
            st.plotly_chart(fig_hm, use_container_width=True)
            st.caption(
                "⬛ Zones sombres = faible activité | 🔴 Zones rouges = "
                "forte concentration d'emails phishing. "
                "Permet d'identifier les créneaux horaires récurrents d'attaque.")
        else:
            st.info("Pas encore assez de données BLOCK pour afficher la heatmap.")

    elif page == "🚫 Emails bloqués":
        st.markdown("<div class='section-title'>Emails bloqués</div>",
                    unsafe_allow_html=True)

        # Filtres
        with st.expander("🔍 Filtres avancés", expanded=True):
            fc1,fc2,fc3,fc4,fc5 = st.columns(5)
            search_txt  = fc1.text_input("Rechercher (expéditeur / sujet)")
            rcpt_filter = fc2.text_input("Utilisateur ciblé")
            date_from   = fc3.date_input("Date début",
                          value=datetime.now() - timedelta(days=days))
            date_to     = fc4.date_input("Date fin", value=datetime.now())
            verif_filter = fc5.selectbox("Statut vérification",
                           ["Tous", "✅ Vérifiés", "🔲 Non vérifiés"])

        blocked_df = load_blocked_emails(days=days, recipient_filter=rcpt_filter,
            search=search_txt, date_from=str(date_from), date_to=str(date_to))

        # Appliquer filtre vérification
        if verif_filter == "✅ Vérifiés":
            blocked_df = blocked_df[blocked_df["reviewed"] == True]
        elif verif_filter == "🔲 Non vérifiés":
            blocked_df = blocked_df[blocked_df["reviewed"] != True]

        m1, m2, m3 = st.columns(3)
        m1.metric("Emails bloqués", len(blocked_df))
        m2.metric("✅ Vérifiés",
                  len(blocked_df[blocked_df["reviewed"] == True]))
        m3.metric("🔲 Non vérifiés",
                  len(blocked_df[blocked_df["reviewed"] != True]))

        if blocked_df.empty:
            st.success("✅ Aucun email bloqué sur cette période.")
        else:
            # Tableau
            display_cols = ["id","received_at","sender","recipient","subject",
                            "score_final","reviewed","reviewed_by","reviewed_at"]
            display_cols = [c for c in display_cols if c in blocked_df.columns]
            blocked_df_sorted = blocked_df[display_cols].sort_values(
                "received_at", ascending=False).reset_index(drop=True)
            blocked_df_sorted["received_at"] = pd.to_datetime(
                blocked_df_sorted["received_at"]).dt.strftime("%d/%m/%Y %H:%M:%S")
            st.dataframe(
                blocked_df_sorted.style.format({"score_final":"{:.4f}"}),
                use_container_width=True, hide_index=True)

            # ── Fiche détaillée + vérification ───────────────────
            st.markdown("---")
            st.markdown("### 📧 Fiche détaillée — Vérification SOC")

            sel_id = st.selectbox(
                "Sélectionner un email",
                blocked_df["id"].tolist(),
                format_func=lambda i: (
                    f"#{i} "
                    f"{'✅' if blocked_df[blocked_df['id']==i]['reviewed'].values[0] else '🔲'}"
                    f" — {blocked_df[blocked_df['id']==i]['sender'].values[0]}"
                    f" | {str(blocked_df[blocked_df['id']==i]['subject'].values[0])[:50]}"
                )
            )

            if sel_id:
                row = blocked_df[blocked_df["id"] == sel_id].iloc[0]
                is_verified = bool(row.get("reviewed"))

                # Bandeau statut
                if is_verified:
                    reviewer  = row.get("reviewed_by", "N/A")
                    rev_at    = row.get("reviewed_at")
                    rev_at_str = pd.to_datetime(rev_at).strftime("%d/%m/%Y %H:%M") \
                                 if pd.notna(rev_at) else "N/A"
                    comment   = row.get("review_comment") or "—"
                    st.markdown(f"""
                    <div class='review-box'>
                        <span class='badge-verified'>✅ VÉRIFIÉ</span>
                        &nbsp;&nbsp;
                        <b>Agent :</b> {reviewer}
                        &nbsp;|&nbsp;
                        <b>Date :</b> {rev_at_str}
                        &nbsp;|&nbsp;
                        <b>Commentaire :</b> {comment}
                        {"&nbsp;|&nbsp;<b style='color:#f59e0b'>⚠️ Faux positif signalé</b>" if row.get('false_positive') else ""}
                    </div>
                    """, unsafe_allow_html=True)
                else:
                    st.markdown("""
                    <div style='background:#1e293b; border-left:3px solid #64748b;
                                border-radius:8px; padding:12px 16px; margin:8px 0'>
                        <span class='badge-pending'>🔲 NON VÉRIFIÉ</span>
                        &nbsp;&nbsp;
                        <span style='color:#94a3b8; font-size:.9rem'>
                        Cet email n'a pas encore été examiné par l'équipe sécurité.</span>
                    </div>
                    """, unsafe_allow_html=True)

                # Détails email
                col1, col2 = st.columns([3, 1])
                with col1:
                    st.markdown(f"**🕐 Reçu le :** {row['received_at']}")
                    st.markdown(f"**📤 Expéditeur :** `{row['sender']}`")
                    st.markdown(f"**📥 Destinataire :** `{row.get('recipient','N/A')}`")
                    st.markdown(f"**📌 Sujet :** {row['subject']}")
                    st.markdown("**📄 Contenu :**")
                    st.text_area("", value=row.get("body_preview","N/A"),
                        height=150, disabled=True, label_visibility="collapsed")
                with col2:
                    st.metric("Score final", f"{float(row['score_final']):.4f}")
                    st.markdown(f"**🔵 RoBERTa :** `{float(row['p_roberta']):.4f}`")
                    st.markdown(f"**🟣 BERT-LSTM :** `{float(row['p_bert_lstm']):.4f}`")
                    st.markdown(f"**🔷 CNN-BiGRU :** `{float(row['p_cnn_bigru']):.4f}`")

                # ── URLs extraites du corps ───────────────────────────
                import re as _re
                body_text = str(row.get("body_preview", "") or "")
                urls_found = _re.findall(
                    r'https?://[\w/:%#\$&\?\(\)~\.=\+\-]+',
                    body_text)

                if urls_found:
                    st.markdown("---")
                    st.markdown("**🔗 URLs détectées dans le corps de l'email :**")

                    import requests as _requests
                    from bs4 import BeautifulSoup as _BS

                    legit_domains = [
                        "google.com","gmail.com","microsoft.com",
                        "apple.com","amazon.com","github.com",
                        "linkedin.com","youtube.com"
                    ]

                    def fetch_url_content(url):
                        """Récupère titre, métadonnées et texte visible d'une URL."""
                        try:
                            headers = {
                                "User-Agent": (
                                    "Mozilla/5.0 (compatible; "
                                    "PhishLens-SOC/1.0; +security-analysis)"
                                ),
                                "Accept": "text/html,application/xhtml+xml",
                                "Accept-Language": "fr,en;q=0.9",
                            }
                            resp = _requests.get(
                                url, headers=headers,
                                timeout=5, verify=False,
                                allow_redirects=True,
                                stream=False
                            )
                            resp.raise_for_status()

                            soup = _BS(resp.text[:50000], "html.parser")

                            # Titre
                            title = soup.title.string.strip()                                     if soup.title and soup.title.string                                     else "(pas de titre)"

                            # Métadonnées
                            description = ""
                            keywords    = ""
                            for meta in soup.find_all("meta"):
                                name = (meta.get("name") or
                                        meta.get("property") or "").lower()
                                val  = meta.get("content") or ""
                                if "description" in name:
                                    description = val[:200]
                                elif "keyword" in name:
                                    keywords = val[:200]

                            # Texte visible principal
                            for tag in soup(["script","style","nav",
                                             "footer","header","aside"]):
                                tag.decompose()
                            text_visible = " ".join(
                                soup.get_text(separator=" ").split()
                            )[:800]

                            # Redirections finales
                            final_url = resp.url

                            return {
                                "status"      : resp.status_code,
                                "title"       : title,
                                "description" : description,
                                "keywords"    : keywords,
                                "text"        : text_visible,
                                "final_url"   : final_url,
                                "error"       : None
                            }
                        except _requests.exceptions.Timeout:
                            return {"error": "Timeout (5s) — URL inaccessible ou lente"}
                        except _requests.exceptions.SSLError:
                            return {"error": "Erreur SSL — certificat invalide"}
                        except _requests.exceptions.ConnectionError:
                            return {"error": (
                                "Connexion refusée — URL inaccessible. "
                                "Ce comportement est normal pour les URLs de phishing "
                                "éphémères (domaine expiré ou hors ligne après détection)."
                            )}
                        except Exception as ex:
                            return {"error": f"Erreur : {str(ex)[:100]}"}

                    for url in urls_found:
                        domain = _re.sub(r'https?://([^/]+).*', r'\1', url)
                        is_suspect = not any(
                            ld in domain for ld in legit_domains)
                        badge_color = "#ef4444" if is_suspect else "#22c55e"
                        badge_label = "⚠️ Suspect" if is_suspect else "✅ Connu"

                        # Affichage URL + badge
                        st.markdown(
                            f"<div style='background:#0f172a; "
                            f"border:1px solid {badge_color}55; "
                            f"border-left:3px solid {badge_color}; "
                            f"border-radius:6px; padding:8px 12px; "
                            f"margin:4px 0; font-family:monospace; "
                            f"font-size:.85rem; word-break:break-all'>"
                            f"<span style='color:{badge_color}; "
                            f"font-weight:700'>{badge_label}</span>"
                            f"&nbsp;&nbsp;"
                            f"<span style='color:#e2e8f0'>{url}</span>"
                            f"<br><span style='color:#64748b; "
                            f"font-size:.78rem'>Domaine : {domain}</span>"
                            f"</div>",
                            unsafe_allow_html=True
                        )

                        # Bouton d'analyse à la demande
                        btn_key = f"fetch_{int(row['id'])}_{abs(hash(url))}"
                        if st.button(
                            f"🔍 Analyser le contenu de cette URL",
                            key=btn_key
                        ):
                            with st.spinner("Récupération du contenu en cours..."):
                                result = fetch_url_content(url)

                            if result.get("error"):
                                st.error(
                                    f"❌ Impossible de récupérer le contenu : "
                                    f"{result['error']}")
                            else:
                                # Affichage résultats
                                st.markdown(
                                    f"<div style='background:#0f2a1a; "
                                    f"border:1px solid #22c55e33; "
                                    f"border-radius:8px; padding:14px 16px; "
                                    f"margin:8px 0'>"
                                    f"<div style='font-size:.75rem; color:#64748b; "
                                    f"text-transform:uppercase; letter-spacing:.1em; "
                                    f"margin-bottom:8px'>Analyse de la page</div>"

                                    f"<div style='margin-bottom:8px'>"
                                    f"<span style='color:#94a3b8; font-size:.8rem'>"
                                    f"Titre :</span><br>"
                                    f"<span style='color:#fca5a5; font-weight:700; "
                                    f"font-size:1rem'>"
                                    f"{result['title']}</span></div>"

                                    + (
                                    f"<div style='margin-bottom:8px'>"
                                    f"<span style='color:#94a3b8; font-size:.8rem'>"
                                    f"URL finale (après redirections) :</span><br>"
                                    f"<span style='font-family:monospace; "
                                    f"font-size:.82rem; color:#fbbf24'>"
                                    f"{result['final_url']}</span></div>"
                                    if result['final_url'] != url else ""
                                    )

                                    + (
                                    f"<div style='margin-bottom:8px'>"
                                    f"<span style='color:#94a3b8; font-size:.8rem'>"
                                    f"Description :</span><br>"
                                    f"<span style='color:#e2e8f0; font-size:.88rem'>"
                                    f"{result['description']}</span></div>"
                                    if result['description'] else ""
                                    )

                                    + (
                                    f"<div style='margin-bottom:8px'>"
                                    f"<span style='color:#94a3b8; font-size:.8rem'>"
                                    f"Mots-clés :</span><br>"
                                    f"<span style='color:#e2e8f0; font-size:.88rem'>"
                                    f"{result['keywords']}</span></div>"
                                    if result['keywords'] else ""
                                    )

                                    + f"<div style='margin-top:4px'>"
                                    f"<span style='color:#94a3b8; font-size:.8rem'>"
                                    f"Code HTTP :</span> "
                                    f"<span style='color:#22c55e; font-weight:700'>"
                                    f"{result['status']}</span></div>"
                                    f"</div>",
                                    unsafe_allow_html=True
                                )

                                # Texte visible
                                if result.get("text"):
                                    st.markdown(
                                        "**📄 Texte visible de la page :**")
                                    st.text_area(
                                        "",
                                        value=result["text"],
                                        height=200,
                                        disabled=True,
                                        key=f"text_{int(row['id'])}_{abs(hash(url))}",
                                        label_visibility="collapsed"
                                    )

                                # Alerte si redirection suspecte
                                final = result.get("final_url","")
                                if final and final != url:
                                    final_domain = _re.sub(
                                        r'https?://([^/]+).*',r'\1',final)
                                    if final_domain != domain:
                                        st.warning(
                                            f"⚠️ Redirection détectée vers un "
                                            f"domaine différent : "
                                            f"**{final_domain}** "
                                            f"(original : {domain})"
                                        )

                # ── Action de vérification ────────────────────────
                if st.session_state.get("role") in ("admin","analyst"):
                    st.markdown("---")
                    if not is_verified:
                        st.markdown("### ✍️ Marquer comme vérifié")
                        with st.form(key=f"verify_form_{sel_id}"):
                            comment_input = st.text_area(
                                "💬 Commentaire de l'agent",
                                placeholder="Ex: Email phishing confirmé — expéditeur usurpe PayPal. "
                                            "Aucune action utilisateur détectée.",
                                height=100
                            )
                            is_fp = st.checkbox(
                                "⚠️ Marquer comme faux positif "
                                "(email légitime bloqué par erreur)")
                            col_a, col_b = st.columns([2,1])
                            with col_a:
                                submitted = st.form_submit_button(
                                    "✅ Confirmer la vérification",
                                    type="primary",
                                    use_container_width=True)
                            with col_b:
                                st.form_submit_button(
                                    "Annuler",
                                    use_container_width=True)
                            if submitted:
                                mark_reviewed(
                                    sel_id,
                                    st.session_state["username"],
                                    is_fp,
                                    comment_input
                                )
                                st.cache_data.clear()
                                st.success(
                                    f"✅ Email #{sel_id} marqué comme vérifié "
                                    f"par **{st.session_state['username']}**.")
                                st.rerun()
                    else:
                        # Déjà vérifié — option annulation (admin seulement)
                        if st.session_state.get("role") == "admin":
                            st.markdown("### 🔄 Annuler la vérification")
                            st.caption("Action réservée aux administrateurs.")
                            if st.button("🔄 Réinitialiser le statut de vérification",
                                         type="secondary"):
                                unmark_reviewed(sel_id)
                                st.cache_data.clear()
                                st.warning(f"Vérification de l'email #{sel_id} annulée.")
                                st.rerun()

            # Export CSV
            st.markdown("---")
            csv = blocked_df.to_csv(index=False)
            st.download_button(
                "📥 Exporter les emails bloqués (CSV)", csv,
                f"emails_bloques_{datetime.now().strftime('%Y%m%d_%H%M')}.csv",
                "text/csv", use_container_width=True)

    # ── Analyse des scores ────────────────────────────────────────
    elif page == "🔬 Analyse des scores":
        st.markdown("<div class='section-title'>Tableau de bord SOC — Indicateurs opérationnels</div>",
                    unsafe_allow_html=True)

        import re, hashlib, json

        # Charger uniquement les emails BLOCK
        try:
            with get_db() as conn:
                df_soc = pd.read_sql(f"""
                    SELECT id, received_at, sender, recipient, subject,
                           body_preview, score_final, decision,
                           raw_headers, reviewed, false_positive
                    FROM analyzed_emails
                    WHERE received_at >= NOW() - INTERVAL '{days} days'
                    ORDER BY received_at DESC
                    LIMIT 2000
                """, conn, parse_dates=["received_at"])
            df_block = df_soc[df_soc["decision"] == "BLOCK"].copy()
        except Exception as e:
            st.error(f"Erreur chargement données SOC : {e}")
            df_soc   = pd.DataFrame()
            df_block = pd.DataFrame()

        if df_soc.empty:
            st.info("Aucune donnée disponible pour la période sélectionnée.")
        else:
            # ── 1. TOP THREAT SOURCES ─────────────────────────────────
            st.markdown("### 🎯 Top Threat Sources")
            st.caption(
                "Analyse des sources d'attaque identifiées parmi les emails BLOCK. "
                "Le domaine expéditeur est extrait de l'adresse email.")

            if not df_block.empty:
                ts_col1, ts_col2 = st.columns([1, 1])

                # Extraction domaines expéditeurs
                def extract_domain(sender):
                    match = re.search(r'@([\w.\-]+)', str(sender))
                    return match.group(1).lower() if match else "inconnu"

                df_block["domain"] = df_block["sender"].apply(extract_domain)
                domain_counts = df_block["domain"].value_counts().head(10).reset_index()
                domain_counts.columns = ["domain", "count"]
                domain_counts["score_moyen"] = domain_counts["domain"].apply(
                    lambda d: df_block[df_block["domain"]==d]["score_final"].mean()
                )

                with ts_col1:
                    fig_dom = go.Figure(go.Bar(
                        y=domain_counts["domain"],
                        x=domain_counts["count"],
                        orientation="h",
                        marker=dict(
                            color=domain_counts["score_moyen"],
                            colorscale=[[0,"#22c55e"],[0.5,"#f59e0b"],[1,"#7f1d1d"]],
                            cmin=0, cmax=1,
                            colorbar=dict(
                                title=dict(text="Score moyen", side="right"),
                                thickness=10, tickformat=".2f"
                            )
                        ),
                        text=[f"{int(c)} emails" for c in domain_counts["count"]],
                        textposition="inside",
                        textfont=dict(color="white", size=10),
                        hovertemplate=(
                            "<b>%{y}</b><br>"
                            "Emails bloqués : <b>%{x}</b><br>"
                            "Score moyen : <b>%{marker.color:.3f}</b>"
                            "<extra></extra>"
                        )
                    ))
                    fig_dom.update_layout(
                        title=dict(text="🌐 Domaines expéditeurs malveillants",
                                   font=dict(size=12), x=0.5, xanchor="center"),
                        paper_bgcolor="rgba(0,0,0,0)",
                        plot_bgcolor="rgba(0,0,0,0)",
                        yaxis=dict(autorange="reversed", showgrid=False,
                                   tickfont=dict(size=10)),
                        xaxis=dict(showgrid=True, gridcolor="#1e293b",
                                   title="Emails bloqués", dtick=1),
                        showlegend=False, height=320,
                        margin=dict(t=40, b=20, l=10, r=80)
                    )
                    st.plotly_chart(fig_dom, use_container_width=True)

                with ts_col2:
                    # Extraction infos depuis raw_headers
                    def extract_header_info(raw):
                        try:
                            if raw is None:
                                return "inconnu"
                            h = raw if isinstance(raw, dict) else json.loads(raw)
                            for key in ["X-Originating-IP","X-Forwarded-For",
                                        "Received","X-Sender-IP"]:
                                if key in h:
                                    ip_match = re.search(
                                        r'\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b',
                                        str(h[key]))
                                    if ip_match:
                                        return ip_match.group(1)
                        except Exception:
                            pass
                        return None

                    df_block["ip_source"] = df_block["raw_headers"].apply(
                        extract_header_info)
                    ips_found = df_block["ip_source"].dropna()

                    if len(ips_found) > 0:
                        ip_counts = ips_found.value_counts().head(8).reset_index()
                        ip_counts.columns = ["ip", "count"]
                        fig_ip = go.Figure(go.Bar(
                            y=ip_counts["ip"],
                            x=ip_counts["count"],
                            orientation="h",
                            marker_color="#ef4444",
                            opacity=0.8,
                            text=[f"{c}" for c in ip_counts["count"]],
                            textposition="inside",
                            textfont=dict(color="white", size=10),
                            hovertemplate=(
                                "IP : <b>%{y}</b><br>"
                                "Occurrences : <b>%{x}</b><extra></extra>"
                            )
                        ))
                        fig_ip.update_layout(
                            title=dict(text="🖥️ IPs sources détectées",
                                       font=dict(size=12), x=0.5, xanchor="center"),
                            paper_bgcolor="rgba(0,0,0,0)",
                            plot_bgcolor="rgba(0,0,0,0)",
                            yaxis=dict(autorange="reversed", showgrid=False,
                                       tickfont=dict(size=10)),
                            xaxis=dict(showgrid=True, gridcolor="#1e293b",
                                       title="Occurrences", dtick=1),
                            showlegend=False, height=320,
                            margin=dict(t=40, b=20, l=10, r=20)
                        )
                        st.plotly_chart(fig_ip, use_container_width=True)
                    else:
                        # Répartition expéditeurs uniques vs récurrents
                        total_senders  = df_block["sender"].nunique()
                        recurrent      = df_block["sender"].value_counts()
                        recurrent_n    = int((recurrent > 1).sum())
                        one_shot_n     = int((recurrent == 1).sum())
                        fig_sv = go.Figure(go.Pie(
                            labels=["Expéditeurs récurrents", "Expéditeurs uniques"],
                            values=[recurrent_n, one_shot_n],
                            hole=0.55,
                            marker=dict(colors=["#ef4444","#f59e0b"],
                                        line=dict(color="#0f172a", width=2)),
                            textinfo="percent+label",
                            hovertemplate=(
                                "<b>%{label}</b><br>"
                                "Nombre : <b>%{value}</b><extra></extra>"
                            )
                        ))
                        fig_sv.add_annotation(
                            text=f"<b>{total_senders}</b><br>sources",
                            x=0.5, y=0.5, showarrow=False,
                            font=dict(size=16, color="#ef4444")
                        )
                        fig_sv.update_layout(
                            title=dict(text="📊 Profil des expéditeurs malveillants",
                                       font=dict(size=12), x=0.5, xanchor="center"),
                            paper_bgcolor="rgba(0,0,0,0)",
                            showlegend=False, height=320,
                            margin=dict(t=40, b=20, l=10, r=20)
                        )
                        st.plotly_chart(fig_sv, use_container_width=True)
            else:
                st.info("Aucun email BLOCK détecté sur cette période.")

            st.markdown("---")

            # ── 2. RISK-BASED TIMELINE ────────────────────────────────
            st.markdown("### 📅 Risk-Based Timeline")
            st.caption(
                "Chronologie des événements de détection. "
                "La taille des points représente le score de dangerosité. "
                "Les pics verticaux indiquent des campagnes d'attaque groupées.")

            if not df_soc.empty:
                df_tl = df_soc.copy()
                df_tl["received_at_clean"] = pd.to_datetime(
                    df_tl["received_at"]).dt.tz_localize(None)

                # Score couleur selon décision
                df_tl["color"] = df_tl["decision"].map(
                    {"BLOCK":"#ef4444","DELIVER":"#22c55e"})
                df_tl["size"]  = (df_tl["score_final"] * 15 + 4).clip(4, 20)
                df_tl["subject_short"] = df_tl["subject"].apply(
                    lambda x: str(x)[:50] + "…" if len(str(x)) > 50 else str(x))

                fig_tl = go.Figure()

                for dec, col in [("BLOCK","#ef4444"),("DELIVER","#22c55e")]:
                    sub = df_tl[df_tl["decision"] == dec]
                    if sub.empty:
                        continue
                    fig_tl.add_trace(go.Scatter(
                        x=sub["received_at_clean"],
                        y=sub["score_final"],
                        mode="markers",
                        name=dec,
                        marker=dict(
                            color=col,
                            size=sub["size"],
                            opacity=0.8,
                            line=dict(color="#0f172a", width=0.5)
                        ),
                        hovertemplate=(
                            "<b>%{customdata[0]}</b><br>"
                            "Date : <b>%{x|%d/%m/%Y %H:%M}</b><br>"
                            "Score : <b>%{y:.3f}</b><br>"
                            "Expéditeur : <b>%{customdata[1]}</b><br>"
                            "Décision : <b>" + dec + "</b><extra></extra>"
                        ),
                        customdata=list(zip(
                            sub["subject_short"],
                            sub["sender"].str[:40]
                        ))
                    ))

                # Seuil BLOCK
                fig_tl.add_hline(
                    y=0.65, line_dash="dash",
                    line_color="#ef4444", line_width=1,
                    annotation_text="Seuil BLOCK",
                    annotation_font=dict(size=9, color="#ef4444"),
                    annotation_position="right"
                )

                # Détecter les pics (> moyenne + 1 écart-type sur fenêtre 1h)
                try:
                    df_tl_h = df_tl.set_index("received_at_clean").resample("1h").size()
                    mean_h  = df_tl_h.mean()
                    std_h   = df_tl_h.std()
                    pics    = df_tl_h[df_tl_h > mean_h + std_h]
                    for ts_pic, count_pic in pics.items():
                        fig_tl.add_vline(
                            x=ts_pic.timestamp() * 1000,
                            line_dash="dot", line_color="#fbbf24",
                            line_width=1, opacity=0.6,
                            annotation_text=f"⚠ Pic ({count_pic})",
                            annotation_font=dict(size=8, color="#fbbf24"),
                            annotation_position="top right"
                        )
                except Exception:
                    pass

                fig_tl.update_layout(
                    paper_bgcolor="rgba(0,0,0,0)",
                    plot_bgcolor="rgba(0,0,0,0)",
                    xaxis=dict(
                        showgrid=False, title="Horodatage",
                        rangeslider=dict(visible=True, thickness=0.05)
                    ),
                    yaxis=dict(
                        title="Score de phishing", range=[0, 1],
                        showgrid=True, gridcolor="#1e293b",
                        tickvals=[0, 0.25, 0.45, 0.65, 0.75, 1.0]
                    ),
                    legend=dict(orientation="h", yanchor="bottom",
                                y=1.02, xanchor="right", x=1),
                    hovermode="closest",
                    height=380,
                    margin=dict(t=20, b=60, l=40, r=40)
                )
                st.plotly_chart(fig_tl, use_container_width=True)

            st.markdown("---")

            # ── 3. IOC EXTRACTION ─────────────────────────────────────
            st.markdown("### 🔍 IOC Extraction — Indicateurs de compromission")
            st.caption(
                "Extraction automatique des URLs et domaines malveillants "
                "détectés dans le contenu des emails bloqués.")

            if not df_block.empty and "body_preview" in df_block.columns:
                # Extraction URLs
                def extract_urls(text):
                    if not text:
                        return []
                    return re.findall(
                        r'https?://[\w/:%#\$&\?\(\)~\.=\+\-]+',
                        str(text))

                df_block["urls"] = df_block["body_preview"].apply(extract_urls)
                all_urls = [u for urls in df_block["urls"] for u in urls]

                # Décodage MIME des sujets (RFC 2047)
                from email.header import decode_header as mime_decode_header
                def decode_mime_subject(subject):
                    try:
                        parts = mime_decode_header(str(subject))
                        decoded = ""
                        for part, enc in parts:
                            if isinstance(part, bytes):
                                decoded += part.decode(enc or "utf-8", errors="ignore")
                            else:
                                decoded += str(part)
                        return decoded.strip()
                    except Exception:
                        return str(subject)

                df_block["subject"] = df_block["subject"].apply(decode_mime_subject)

                # Hash SHA256 des sujets (fingerprint emails)
                df_block["subject_hash"] = df_block["subject"].apply(
                    lambda x: hashlib.sha256(str(x).encode()).hexdigest()[:16])

                # Similarité (sujets dupliqués = campagne)
                subject_counts = df_block["subject"].value_counts()
                duplicates     = subject_counts[subject_counts > 1]

                ioc_col1, ioc_col2 = st.columns([1, 1])

                with ioc_col1:
                    st.markdown("#### 🌐 URLs malveillantes détectées")
                    if all_urls:
                        url_counts = pd.Series(all_urls).value_counts().reset_index()
                        url_counts.columns = ["url", "count"]
                        url_counts["domain_ioc"] = url_counts["url"].apply(
                            lambda u: re.sub(r'https?://([^/]+).*', r'\1', u))

                        # Afficher tableau des URLs
                        st.dataframe(
                            url_counts[["url","count","domain_ioc"]].rename(columns={
                                "url":"URL","count":"Occurrences","domain_ioc":"Domaine"
                            }),
                            use_container_width=True, hide_index=True
                        )

                        # Graphique domaines IOC
                        dom_ioc = url_counts.groupby("domain_ioc")["count"].sum()                                             .sort_values(ascending=False).head(8).reset_index()
                        fig_ioc = go.Figure(go.Bar(
                            x=dom_ioc["domain_ioc"],
                            y=dom_ioc["count"],
                            marker_color="#ef4444", opacity=0.85,
                            hovertemplate=(
                                "Domaine : <b>%{x}</b><br>"
                                "Occurrences : <b>%{y}</b><extra></extra>"
                            )
                        ))
                        fig_ioc.update_layout(
                            title=dict(text="Domaines malveillants extraits",
                                       font=dict(size=12), x=0.5, xanchor="center"),
                            paper_bgcolor="rgba(0,0,0,0)",
                            plot_bgcolor="rgba(0,0,0,0)",
                            xaxis=dict(showgrid=False, tickangle=20),
                            yaxis=dict(showgrid=True, gridcolor="#1e293b",
                                       title="Occurrences", dtick=1),
                            showlegend=False, height=250,
                            margin=dict(t=40, b=60, l=20, r=20)
                        )
                        st.plotly_chart(fig_ioc, use_container_width=True)
                    else:
                        st.info("Aucune URL détectée dans les emails bloqués sur cette période.")

                    # ── Affichage détaillé des URLs par email ─────────
                    st.markdown("---")
                    st.markdown("#### 📧 URLs par email — Contexte complet")
                    st.caption(
                        "Pour chaque email bloqué contenant une URL, "
                        "affichage du contenu brut extrait du corps de l'email.")

                    emails_with_urls = df_block[
                        df_block["urls"].apply(len) > 0
                    ].sort_values("score_final", ascending=False)

                    if emails_with_urls.empty:
                        st.info("Aucun email bloqué ne contient d'URL sur cette période.")
                    else:
                        for _, row in emails_with_urls.iterrows():
                            score = float(row["score_final"])
                            color = "#ef4444" if score >= 0.65 else "#f59e0b"
                            subject_display = str(row["subject"])[:80]
                            sender_display  = str(row["sender"])[:60]
                            urls_in_email   = row["urls"]

                            with st.expander(
                                f"📧 #{int(row['id'])} — {subject_display} "
                                f"| Score : {score:.4f} | {sender_display}",
                                expanded=False
                            ):
                                # Bandeau score
                                st.markdown(
                                    f"<div style='background:#1e293b; "
                                    f"border-left:4px solid {color}; "
                                    f"border-radius:6px; padding:8px 12px; "
                                    f"margin-bottom:10px'>"
                                    f"<span style='color:{color}; font-weight:700'>"
                                    f"Score : {score:.4f}</span>"
                                    f" &nbsp;|&nbsp; "
                                    f"<span style='color:#94a3b8'>"
                                    f"Expéditeur : {sender_display}</span>"
                                    f" &nbsp;|&nbsp; "
                                    f"<span style='color:#64748b; font-size:.85rem'>"
                                    f"{str(row['received_at'])[:19]}</span>"
                                    f"</div>",
                                    unsafe_allow_html=True
                                )

                                # URLs extraites
                                st.markdown("**🔗 URLs détectées :**")
                                for url in urls_in_email:
                                    # Colorier selon domaine suspect
                                    domain = re.sub(
                                        r'https?://([^/]+).*', r'\1', url)
                                    is_suspicious = not any(
                                        legit in domain for legit in [
                                            "google.com","gmail.com","microsoft.com",
                                            "apple.com","amazon.com","github.com"
                                        ]
                                    )
                                    badge_color = "#ef4444" if is_suspicious else "#22c55e"
                                    badge_label = "⚠️ Suspect" if is_suspicious else "✅ Connu"
                                    st.markdown(
                                        f"<div style='background:#0f172a; "
                                        f"border:1px solid {badge_color}44; "
                                        f"border-radius:4px; padding:6px 10px; "
                                        f"margin:4px 0; font-family:monospace; "
                                        f"font-size:.85rem'>"
                                        f"<span style='color:{badge_color}'>"
                                        f"{badge_label}</span> &nbsp;"
                                        f"<span style='color:#e2e8f0'>{url}</span>"
                                        f"</div>",
                                        unsafe_allow_html=True
                                    )

                                # Corps brut de l'email
                                st.markdown("**📄 Corps de l'email (extrait) :**")
                                body_clean = str(row.get("body_preview","")).strip()
                                # Nettoyage minimal des artefacts MIME
                                body_clean = re.sub(
                                    r'--[\w]+\r?\n', '', body_clean)
                                body_clean = re.sub(
                                    r'Content-[\w-]+:.*\r?\n', '', body_clean)
                                body_clean = body_clean.replace("\r\n","\n")                                                       .replace("\r","\n").strip()
                                st.text_area(
                                    "",
                                    value=body_clean if body_clean else "(corps vide)",
                                    height=150,
                                    disabled=True,
                                    key=f"body_{int(row['id'])}",
                                    label_visibility="collapsed"
                                )

                with ioc_col2:
                    st.markdown("#### 🔑 Fingerprints & campagnes détectées")

                    # Tableau hash sujets
                    hash_df = df_block[[
                        "id","received_at","subject",
                        "subject_hash","score_final","sender"
                    ]].sort_values("received_at", ascending=False).head(10)
                    hash_df = hash_df.copy()
                    hash_df["received_at"] = pd.to_datetime(
                        hash_df["received_at"]).dt.strftime("%d/%m/%Y %H:%M:%S")
                    st.dataframe(
                        hash_df.rename(columns={
                            "id":"ID","received_at":"Horodatage",
                            "subject":"Sujet","subject_hash":"Fingerprint (SHA256)",
                            "score_final":"Score","sender":"Expéditeur"
                        }).style.format({"Score":"{:.4f}"}),
                        use_container_width=True, hide_index=True
                    )

                    # Campagnes (sujets répétés)
                    if not duplicates.empty:
                        st.markdown("#### 🚨 Campagnes détectées (sujets répétés)")
                        st.caption(
                            "Des emails avec le même sujet ont été détectés "
                            "— indice d'une campagne de phishing coordonnée.")
                        for subj, count in duplicates.items():
                            st.error(
                                f"**{count} emails** avec le sujet : "
                                f"_{str(subj)[:80]}_")
                    else:
                        st.success("✅ Aucune campagne répétée détectée sur cette période.")

                # Export IOC
                st.markdown("---")
                if all_urls or not df_block.empty:
                    ioc_export = pd.DataFrame({
                        "type":  ["url"]*len(all_urls) +
                                 ["domain"]*len(all_urls) +
                                 ["email_hash"]*len(df_block),
                        "value": all_urls +
                                 [re.sub(r'https?://([^/]+).*',r'\1',u)
                                  for u in all_urls] +
                                 df_block["subject_hash"].tolist(),
                        "source": ["body_preview"]*len(all_urls)*2 +
                                  ["subject"]*len(df_block)
                    })
                    csv_ioc = ioc_export.to_csv(index=False)
                    st.download_button(
                        "📥 Exporter les IOC (CSV)",
                        csv_ioc,
                        f"ioc_export_{datetime.now().strftime('%Y%m%d_%H%M')}.csv",
                        "text/csv",
                        use_container_width=True
                    )
            else:
                st.info("Données insuffisantes pour l'extraction IOC.")

    elif page == "🔍 Détail email":
        st.markdown("<div class='section-title'>Analyse détaillée d'un email</div>",
                    unsafe_allow_html=True)
        if df.empty:
            st.info("Aucun email disponible."); return
        dec_sel = st.selectbox("Filtrer par décision",
                               ["Tous","BLOCK","DELIVER"], index=0)
        df_sel  = df if dec_sel=="Tous" else df[df["decision"]==dec_sel]
        options = df_sel.apply(lambda r:
            f"#{r['id']} [{r['decision']}] "
            f"{'✅' if r.get('reviewed') else '🔲'} "
            f"{r['sender']} — {str(r['subject'])[:50]}", axis=1).tolist()
        if not options:
            st.info("Aucun email pour ce filtre."); return
        idx = st.selectbox("Sélectionner un email", range(len(options)),
                           format_func=lambda i: options[i])
        row = df_sel.iloc[idx]
        st.markdown("---")
        col1,col2 = st.columns([2,1])
        with col1:
            dec   = row["decision"]
            emoji = "\U0001F534" if dec=="BLOCK" else "\U0001F7E2"
            st.markdown(f"## {emoji} {dec}")
            st.markdown(f"**\U0001F550 Reçu le :** {row['received_at']}")
            st.markdown(f"**\U0001F4E4 Expéditeur :** `{row['sender']}`")
            st.markdown(f"**\U0001F4E5 Destinataire :** `{row.get('recipient','N/A')}`")
            st.markdown(f"**\U0001F4CC Sujet :** {row['subject']}")
            st.markdown("**\U0001F4C4 Contenu (aperçu) :**")
            st.text_area("", value=row.get("body_preview","N/A"),
                height=120, disabled=True, label_visibility="collapsed")
            if row.get("false_positive"):
                st.warning("⚠️ Signalé comme faux positif")
            if row.get("reviewed") and row.get("reviewed_by"):
                rev_at = row.get("reviewed_at")
                rev_at_str = pd.to_datetime(rev_at).strftime("%d/%m/%Y %H:%M") \
                             if pd.notna(rev_at) else "N/A"
                comment = row.get("review_comment") or "—"
                st.markdown(f"""
                <div class='review-box'>
                    <span class='badge-verified'>✅ VÉRIFIÉ</span>
                    &nbsp;&nbsp;
                    <b>Agent :</b> {row['reviewed_by']}
                    &nbsp;|&nbsp;
                    <b>Date :</b> {rev_at_str}
                    &nbsp;|&nbsp;
                    <b>Commentaire :</b> {comment}
                </div>
                """, unsafe_allow_html=True)
        with col2:
            st.metric("Score final", f"{float(row['score_final']):.4f}")
            st.markdown("---")
            st.markdown("**Scores par modèle :**")
            for name, col_name in [
                ("🔵 RoBERTa","p_roberta"),
                ("🟣 BERT-LSTM","p_bert_lstm"),
                ("🔷 CNN-BiGRU","p_cnn_bigru"),
            ]:
                if col_name in row.index:
                    sc = float(row[col_name])
                    color = "#ef4444" if sc>0.65 else \
                            "#f59e0b" if sc>0.45 else "#22c55e"
                    st.markdown(
                        f"**{name}** : "
                        f"<span style='color:{color};"
                        f"font-family:JetBrains Mono'>{sc:.4f}</span>",
                        unsafe_allow_html=True)
                    st.progress(sc)
        st.markdown("---")
        if all(c in row.index
               for c in ["p_roberta","p_bert_lstm","p_cnn_bigru"]):
            vals = [float(row["p_roberta"]),
                    float(row["p_bert_lstm"]),
                    float(row["p_cnn_bigru"])]
            fig = go.Figure(go.Scatterpolar(
                r=vals+[vals[0]],
                theta=["RoBERTa","BERT-LSTM","CNN-BiGRU","RoBERTa"],
                fill="toself",
                fillcolor="rgba(239,68,68,0.2)" if dec=="BLOCK"
                          else "rgba(34,197,94,0.2)",
                line=dict(color="#ef4444" if dec=="BLOCK"
                          else "#22c55e", width=2)
            ))
            fig.update_layout(
                polar=dict(radialaxis=dict(visible=True, range=[0,1])),
                title="Radar des scores — Contribution de chaque modèle",
                paper_bgcolor="rgba(0,0,0,0)", height=380)
            st.plotly_chart(fig, use_container_width=True)

if "auth" not in st.session_state:
    st.session_state["auth"] = False

if not st.session_state["auth"]:
    login_page()
else:
    main_dashboard()
