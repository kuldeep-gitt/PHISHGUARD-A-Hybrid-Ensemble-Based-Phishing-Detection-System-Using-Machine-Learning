# 🛡️ PHISHGUARD
### A Hybrid Ensemble-Based Phishing Detection System Using Machine Learning

**PHISHGUARD** is an AI-powered cybersecurity project designed to detect phishing URLs using machine learning, URL feature extraction, and intelligent classification techniques.

The project aims to improve phishing detection by combining machine learning approaches with practical security applications, helping users identify potentially malicious URLs before interacting with them.

---

## 🚀 Project Overview

Phishing attacks remain one of the most common cybersecurity threats. Traditional detection mechanisms can struggle with newly created and evolving phishing websites.

PHISHGUARD explores a machine learning-based approach to phishing detection by analyzing URL characteristics and identifying suspicious patterns.

The system integrates:
- Machine Learning-based phishing classification.
- URL feature extraction and analysis.
- Flask-based web application.
- Browser extension integration.
- Email phishing analysis.
- Risk classification and prediction confidence.

## 🎯 Key Features

| Feature | Description |
|---|---|
| URL Detection | Analyzes URLs to identify potential phishing threats. |
| Machine Learning | Uses classification models for phishing detection. |
| Feature Extraction | Extracts URL-based characteristics for analysis. |
| Risk Assessment | Provides phishing predictions and risk levels. |
| Web Application | Flask-based interface for URL analysis. |
| Browser Extension | Provides browser-level phishing detection functionality. |
| Email Analysis | Includes email phishing analysis capabilities. |
| Fallback Detection | Supports rule-based detection when trained models are unavailable. |

## 🧠 Machine Learning Approach

The research explores a hybrid ensemble learning approach for phishing detection.

The experimental research evaluates multiple machine learning algorithms, including:

- Logistic Regression
- Random Forest
- Gradient Boosting
- Support Vector Machine
- XGBoost

The objective is to improve classification performance through model evaluation and ensemble learning techniques.

### Research Performance

The experimental evaluation achieved promising results, with model accuracy reaching approximately **97–98%**, depending on the model and experimental configuration.

The dataset used in the research contains more than 11,000 URL samples.

*Note: Reported performance represents experimental results and should not be interpreted as a guarantee of real-world detection accuracy.*

## 🏗️ Project Architecture

```text
PHISHGUARD/
│
├── browser-extension/       # Browser extension
│
├── data/                    # Dataset and data resources
│
├── models/                  # Trained ML models
│
├── templates/               # Flask application templates
│
├── app.py                   # Main Flask application
│
├── feature_extraction.py    # URL feature extraction
│
├── email_analyzer.py        # Email phishing analysis
│
├── real_data_collector.py   # Dataset collection
│
├── train_model.py           # Model training
│
├── requirements.txt         # Python dependencies
│
└── README.md
```

## ⚙️ Installation and Setup

### 1. Clone the Repository

```bash
git clone https://github.com/kuldeep-gitt/PHISHGUARD-A-Hybrid-Ensemble-Based-Phishing-Detection-System-Using-Machine-Learning.git

cd PHISHGUARD-A-Hybrid-Ensemble-Based-Phishing-Detection-System-Using-Machine-Learning
```

### 2. Create a Virtual Environment

```bash
python -m venv venv
```

Activate it:

**Windows:**
```bash
venv\Scripts\activate
```

**Linux / macOS:**
```bash
source venv/bin/activate
```

### 3. Install Dependencies

```bash
pip install -r requirements.txt
```

### 4. Run the Application

```bash
python app.py
```

Open your browser and visit:

```text
http://127.0.0.1:5000
```

*Note: The application requires compatible trained model artifacts for machine learning-based predictions. If they are unavailable, the application can use its rule-based fallback mechanism.*

## 📊 Research Contribution

PHISHGUARD is also a research-driven cybersecurity project.

Research Paper:

**Title:** A Phishing Attack Detection Framework Using Ensemble Machine Learning.

The research investigates how ensemble machine learning techniques can improve phishing URL classification and contribute to more intelligent cybersecurity detection systems.

The project connects academic research with practical implementation through a web application and browser extension.

## 🔬 Future Development Roadmap

Planned improvements include:

- [ ] Real-time phishing URL detection.
- [ ] Integration with threat intelligence feeds.
- [ ] Advanced email phishing detection.
- [ ] Improved machine learning model performance.
- [ ] Reduction of false-positive predictions.
- [ ] API-based phishing detection service.
- [ ] Enhanced browser extension capabilities.
- [ ] Continuous model evaluation and dataset updates.
- [ ] AI-assisted phishing analysis.

## 🌍 Project Impact

PHISHGUARD aims to contribute to the cybersecurity ecosystem by making machine learning-based phishing detection more accessible.

Potential beneficiaries include:

- Cybersecurity students and researchers.
- Security analysts and SOC teams.
- Developers building security applications.
- Organizations interested in phishing detection.
- Open-source cybersecurity communities.

The project is publicly available to encourage learning, experimentation, research, and further development.

## 👨‍💻 Author

**Kuldeep Yadav**

Cybersecurity Researcher | Security Analyst | Machine Learning Enthusiast

- GitHub: https://github.com/kuldeep-gitt
- TryHackMe: https://tryhackme.com/p/kuldeepgitt
- LinkedIn: https://www.linkedin.com/in/kuldeep-yadav-791558295/

## 📜 License

This project is intended for educational, research, and cybersecurity development purposes.

Refer to the repository's license information for usage and distribution permissions.

---

**PHISHGUARD – Building Smarter Defenses Against Phishing Attacks.**
