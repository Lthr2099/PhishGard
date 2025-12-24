import streamlit as st
import re

# Importation des fonctions du modèle ML dans 'model.py'
from model import predict_risk, explain_prediction


# Initialisation de l'état de la session

if "analysis_done" not in st.session_state:
    st.session_state.analysis_done = False

if "found" not in st.session_state:
    st.session_state.found = []

if "score" not in st.session_state:
    st.session_state.score = 0

if "ml_score" not in st.session_state:
    st.session_state.ml_score = None

if "links" not in st.session_state:
    st.session_state.links = []

if "ml_explanations" not in st.session_state:
    st.session_state.ml_explanations = []
    
if "link_analysis" not in st.session_state:
    st.session_state.link_analysis = []



# Interface utilisateur

st.title("🔐 PhishGard")
st.write("Évite les arnaques en analysant tes SMS et tes emails.")

# Consigne pour l'utilisateur
st.markdown(
    "<p style='color: gray; font-size: 12px; font-style: italic;'>"
    "Cliquez sur Analyser le message pour afficher l’explication."
    "</p>",
    unsafe_allow_html=True
)

# Zone de saisie du SMS/Email
user_text = st.text_area(
    "Collez le SMS ou le mail ici :",
    height=200
)


# Définir les mots de pishing courants

SUSPICIOUS_WORDS = [
    "urgent", "cliquez", "bloqué", "paiement",
    "compte", "vérification", "immédiatement"
]

# Fonctions d’analyse du SMS/Email
def analyze_text(text):
    text = text.lower()
    detected = []

    for word in SUSPICIOUS_WORDS:
        if re.search(word, text):
            detected.append(word)

    return detected

def risk_score(nb_words):
    return min(100, nb_words * 20)


# Variables de stockage des résultats


found = []
score = 0
analysis_done = False


# Analyse simple de la sécurité d’un lien (Analyse heuristique)
def analyze_link(url):
    reasons = []
    risk = 0

    if "bit.ly" in url or "tinyurl" in url:
        reasons.append("URL raccourcie")
        risk += 25

    if url.startswith("http://"):
        reasons.append("Connexion non sécurisée (HTTP)")
        risk += 15

    if re.search(r"https?://\d+\.\d+\.\d+\.\d+", url):
        reasons.append("Adresse IP utilisée au lieu d’un domaine")
        risk += 30

    if any(word in url.lower() for word in ["login", "verify", "secure", "account"]):
        reasons.append("Mots sensibles dans l’URL")
        risk += 15

    if len(url) > 75:
        reasons.append("URL anormalement longue")
        risk += 10

    return min(risk, 100), reasons


# Lancement de l’analyse (L'utilisateur clique sur le bouton)

if st.button("Analyser le message"):
    st.session_state.analysis_done = True

    if user_text.strip() == "":
        st.warning("⚠️ Veuillez entrer un message.")
        st.session_state.found = []
        st.session_state.score = 0
        st.session_state.ml_score = None
        st.session_state.links = []
        st.session_state.ml_explanations = []
    else:
        # Analyse heuristique
        st.session_state.found = analyze_text(user_text)
        st.session_state.score = risk_score(len(st.session_state.found))


        # — — — — — — — — — — — — — — — — — — — — — — — — —
        # Partie Machine Learning (exemple fictif)
        # — — — — — — — — — — — —

        ml_score, user_vec, vectorizer, model = predict_risk(user_text)
        st.session_state.ml_score = ml_score

        explanations = explain_prediction(user_vec, vectorizer, model)
        st.session_state.ml_explanations = explanations

        # — — — — — — — — — — — — — — — — — — — — — — — — —
        # Partie détection des liens
        # — — — — — — — — — 

        #Expression régulière simple pour détecter les URLs
        URL_REGEX = r"(https?://\S+|www\.\S+)"
        st.session_state.links = re.findall(URL_REGEX, user_text)

        # Analyse des liens détectés
        link_analysis = []

        for link in st.session_state.links:
            link_risk, reasons = analyze_link(link)
            link_analysis.append({
                "url": link,
                "risk": link_risk,
                "reasons": reasons
            })

        # Sauvegarde de l’analyse des liens
        st.session_state.link_analysis = link_analysis

        # Impact sur le score global (le plus risqué domine)
        if link_analysis:
            max_link_risk = max(item["risk"] for item in link_analysis)
            st.session_state.ml_score = min(
                100,
                st.session_state.ml_score + int(max_link_risk * 0.4)
            )



# — — — — — — — — — — — — — — — — — — — — — — — — —
# Affichage conditionné des résultats
 # — — — — — — — — — —

#1. Score de risque
if st.session_state.analysis_done:
    st.metric("Score de risque", f"{st.session_state.score}%")
    
#2. Affichage des mots suspects si détectés.
if st.session_state.analysis_done:
    if st.session_state.found:
        st.error(
            f"⚠️ Mots suspects détectés : {', '.join(st.session_state.found)}"
        )
    else:
        st.success("✅ Aucun mot suspect détecté")

#3. Explication du risque
if st.session_state.analysis_done:
    with st.expander("🧠 Explication du risque"):
        if st.session_state.found:
            for word in st.session_state.found:
                st.write(f"- Le mot **{word}** est souvent utilisé dans les arnaques.")
        else:
            st.write("Le message analysé ne contient pas de termes typiques de phishing.")


# — — — — — — — — — — — — — — — — — — — — — 
# Partie Machine Learning (exemple fictif)
# — — — — — — — —

# Affichage du score seulement après l'analyse
if st.session_state.analysis_done and st.session_state.ml_score is not None:
    st.metric("Risque de d'arnaque:", f"{st.session_state.ml_score}%")


# — — — — — — — — — — — — — — — — — — — — — 
# Décision basée sur des seuils clairs
# — — — — — — — — — — — — —

SAFE_THRESHOLD = 30
PHISHING_THRESHOLD = 70

if st.session_state.analysis_done and st.session_state.ml_score is not None:
    if st.session_state.ml_score < SAFE_THRESHOLD:
        st.success("✅ Message considéré comme sûr.")
    elif st.session_state.ml_score < PHISHING_THRESHOLD:
        st.warning("⚠️ Message suspect. Soyez vigilant.")
    else:
        st.error("🚨 Message très probablement frauduleux.")

with st.expander("ℹ️ Comment la décision est prise ?"):
    st.write("""
    Le score est transformé en décision à l’aide de seuils :

    • < 30 % → message considéré comme sûr  
    • 30–70 % → message suspect  
    • ≥ 70 % → message probablement frauduleux  

    Ces seuils sont volontairement prudents afin de limiter les risques.
    """)


# Explication du score ML
with st.expander("ℹ️ Comment PhishGard calcule un score d'arnaque ?"):
    st.write("""
    Ce score est basé sur une analyse de votre message.

    PhishGard identifie les URLs, les mots et formulations typiques des arnaques,
    puis compare le message à de milliers d'exemples de messages frauduleux
    ou légitimes pour estimer le niveau de risque.
    """)

# Interprétation des résultats
with st.expander("ℹ️ Comment interpréter les résultats ?"):
    st.write("""
    🔍 Deux types d’analyse sont utilisés :

    • Analyse rapide : basée sur la détection de mots-clés souvent utilisés dans les arnaques. 
      Elle permet d’identifier des signaux évidents.

    • Analyse avancée : basée sur une analyse automatique du langage du message.
      Elle évalue le contenu global, le ton et les formulations, même en l’absence de mots suspects.

    Ces deux analyses sont complémentaires. 
    Un message peut contenir peu de mots suspects tout en présentant un risque élevé selon son contenu global.
    """)

# Affichage des mots influents dans l'analyse avancée
if st.session_state.analysis_done:
    with st.expander("🔍 Mots ayant influencé l’analyse avancée"):
        if st.session_state.ml_explanations:
            for word, influence in st.session_state.ml_explanations:
                st.write(f"- **{word}** → impact {influence:.2f}")
        else:
            st.write("Aucun mot significatif détecté par le modèle.")

# — — — — — — — — — — — — — — — — — — — — —


# — — — — — — — — — — — — — — — — — — — — — 
# Partie détection des liens
# — — — — — — — — —  —

# Affichage des liens détectés
if st.session_state.analysis_done and st.session_state.link_analysis:
    st.warning("🔗 Analyse des liens détectés :")

    for item in st.session_state.link_analysis:
        st.write(f"🔗 {item['url']}")

        if item["risk"] >= 50:
            st.error(f"Risque élevé ({item['risk']}%)")
        elif item["risk"] >= 20:
            st.warning(f"Risque modéré ({item['risk']}%)")
        else:
            st.success(f"Risque faible ({item['risk']}%)")

        for reason in item["reasons"]:
            st.write(f"- {reason}")


# — — — — — — — — — — — — — — — — — — — — — 
