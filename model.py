import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
import streamlit as st

# Chargement du modèle ML pour éviter à Streamlit de tout répéter à chaque fois et de sauvegarder les résultats en cache.
# (Charge le dataset, entraine le modèle (TF-IDF + Log-Reg.), cache le modèle avec st.cache_resource et le retourne) 
@st.cache_resource
def load_ml_model():
    data = pd.read_csv("data.csv")
    X = data["text"]
    y = data["label"]

    vectorizer = TfidfVectorizer()
    model = LogisticRegression()

    X_vectorized = vectorizer.fit_transform(X)
    model.fit(X_vectorized, y)

    return vectorizer, model

# Fonction pour prédire le risque (Prends le texte en entrée et retourne le score de risque, les objets (Vecteur TF-IDF, Vectorizer, Modèle) nécessaires pour l'explication)
def predict_risk(text):
    vectorizer, model = load_ml_model()

    user_vec = vectorizer.transform([text])
    probability = model.predict_proba(user_vec)[0][1]

    return int(probability * 100), user_vec, vectorizer, model

# Fonction pour expliquer la prédiction (Calcul + Retour des mots les plus influents provoquant le risque)
def explain_prediction(user_vec, vectorizer, model, top_n=5):
    feature_names = vectorizer.get_feature_names_out()
    coefficients = model.coef_[0]
    values = user_vec.toarray()[0]

    influences = []

    for i in range(len(values)):
        if values[i] > 0:
            influence = values[i] * coefficients[i]
            influences.append((feature_names[i], influence))

    influences.sort(key=lambda x: x[1], reverse=True)
    return influences[:top_n]
