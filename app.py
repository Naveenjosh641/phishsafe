import os
import joblib
import json
import re # Added regex for better whitelist matching
from flask import Flask, render_template, request, redirect
from werkzeug.utils import secure_filename
from feature_extraction import extract_url_features, extract_file_features

app = Flask(__name__)
app.config['UPLOAD_FOLDER'] = 'uploads'
os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)

# LOAD MODELS
print("Loading models...")
url_model = joblib.load('models/url_model.pkl')
file_model = joblib.load('models/file_model.pkl')

with open('models/file_features.json', 'r') as f:
    file_features_list = json.load(f)
print("Models loaded!")

# --- WHITELIST FUNCTION ---
def is_whitelisted(url):
    # List of domains we trusted 100%
    whitelist = [
        "google.com", "youtube.com", "facebook.com", "amazon.com", "wikipedia.org", 
        "instagram.com", "twitter.com", "linkedin.com", "microsoft.com", "apple.com"
    ]
    
    # Check if the URL contains any of these domains
    for domain in whitelist:
        if domain in url.lower():
            return True
    return False

@app.route('/')
def home():
    return render_template('index.html')

@app.route('/scan_url', methods=['POST'])
def scan_url():
    url = request.form['url']
    
    # 1. CHECK WHITELIST FIRST
    if is_whitelisted(url):
        return render_template('result.html', target=url, result="SAFE", confidence="100% (Trusted Domain)", color="green", scan_type="URL")

    # 2. IF NOT WHITELISTED, ASK AI
    features = extract_url_features(url)
    pred = url_model.predict(features)[0]
    prob = url_model.predict_proba(features)[0][1] * 100
    
    result = "MALICIOUS" if pred == 1 else "SAFE"
    color = "red" if pred == 1 else "green"
    return render_template('result.html', target=url, result=result, confidence=f"{prob:.1f}%", color=color, scan_type="URL")

@app.route('/scan_file', methods=['POST'])
def scan_file():
    if 'file' not in request.files: return redirect('/')
    file = request.files['file']
    if file.filename == '': return redirect('/')

    filepath = os.path.join(app.config['UPLOAD_FOLDER'], secure_filename(file.filename))
    file.save(filepath)

    features = extract_file_features(filepath, file_features_list)
    
    if features is None:
        return "Error reading file. Is it a valid Windows .exe?"

    pred = file_model.predict(features)[0]
    prob = file_model.predict_proba(features)[0][1] * 100
    os.remove(filepath) 

    result = "MALICIOUS" if pred == 1 else "SAFE"
    color = "red" if pred == 1 else "green"
    return render_template('result.html', target=file.filename, result=result, confidence=f"{prob:.1f}%", color=color, scan_type="FILE")

if __name__ == '__main__':
    app.run(debug=True)