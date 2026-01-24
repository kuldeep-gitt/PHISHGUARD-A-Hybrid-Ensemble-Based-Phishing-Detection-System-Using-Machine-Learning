from flask import Flask, render_template, request, jsonify

# Robust CORS handling
try:
    from flask_cors import CORS, cross_origin
    cors_available = True
    print("✅ flask_cors is available")
except ImportError:
    cors_available = False
    print("⚠️ flask_cors not available - using manual CORS headers")
    
    # Fallback CORS implementation
    def CORS(app, **kwargs):
        @app.after_request
        def after_request(response):
            response.headers.add('Access-Control-Allow-Origin', '*')
            response.headers.add('Access-Control-Allow-Headers', 'Content-Type,Authorization,X-Requested-With')
            response.headers.add('Access-Control-Allow-Methods', 'GET,PUT,POST,DELETE,OPTIONS')
            response.headers.add('Access-Control-Allow-Credentials', 'true')
            return response
        return app
    
    def cross_origin(*args, **kwargs):
        def decorator(f):
            return f
        return decorator

import joblib
import numpy as np
import pandas as pd
from feature_extraction import URLFeatureExtractor
import os
import logging
from datetime import datetime
import traceback

# Configure logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

app = Flask(__name__)

# Apply CORS to the app (don't reassign app = CORS(app))
if cors_available:
    CORS(app, origins="*", methods=["GET", "POST", "OPTIONS"], allow_headers=["Content-Type", "Authorization"])
else:
    CORS(app)  # This uses our fallback

class AdvancedPhishingDetector:
    def __init__(self):
        self.real_model = None
        self.basic_model = None
        self.real_feature_names = None
        self.basic_feature_names = None
        self.extractor = URLFeatureExtractor()
        self.load_models()
    
    def load_models(self):
        """Load both real and basic trained models with fallback support"""
        models_loaded = 0
        
        # Try to load real model first (preferred)
        try:
            model_paths = [
                'models/real_phishing_model.pkl',
                'real_phishing_model.pkl',
                'models/phishing_model.pkl',
                'phishing_model.pkl'
            ]
            
            for model_path in model_paths:
                if os.path.exists(model_path):
                    self.real_model = joblib.load(model_path)
                    logger.info(f"✅ Real model loaded from: {model_path}")
                    
                    # Try to load feature names
                    feature_paths = [
                        model_path.replace('_model.pkl', '_feature_names.pkl'),
                        'models/real_feature_names.pkl',
                        'real_feature_names.pkl'
                    ]
                    
                    for fp in feature_paths:
                        if os.path.exists(fp):
                            self.real_feature_names = joblib.load(fp)
                            logger.info(f"✅ Feature names loaded: {len(self.real_feature_names)} features")
                            break
                    
                    models_loaded += 1
                    break
                    
        except Exception as e:
            logger.error(f"❌ Real model loading failed: {e}")
        
        # If no real model, try basic model
        if not self.real_model:
            try:
                basic_model_paths = ['phishing_model.pkl', 'models/phishing_model.pkl']
                for model_path in basic_model_paths:
                    if os.path.exists(model_path):
                        self.basic_model = joblib.load(model_path)
                        logger.info("✅ Basic model loaded!")
                        
                        # Try to load basic feature names
                        feature_paths = ['feature_names.pkl', 'models/feature_names.pkl']
                        for fp in feature_paths:
                            if os.path.exists(fp):
                                self.basic_feature_names = joblib.load(fp)
                                logger.info(f"✅ Basic feature names loaded: {len(self.basic_feature_names)} features")
                                break
                        
                        models_loaded += 1
                        break
            except Exception as e:
                logger.error(f"❌ Basic model loading failed: {e}")
        
        if models_loaded == 0:
            logger.warning("⚠️ No ML models loaded. Using rule-based detection.")
        else:
            logger.info(f"✅ {models_loaded} model(s) loaded successfully!")
    
    def get_active_model_info(self):
        """Get information about the currently active model"""
        if self.real_model is not None and self.real_feature_names is not None:
            return {
                'type': 'Real Data Model',
                'feature_count': len(self.real_feature_names),
                'status': 'Active'
            }
        elif self.basic_model is not None and self.basic_feature_names is not None:
            return {
                'type': 'Basic Model',
                'feature_count': len(self.basic_feature_names),
                'status': 'Active'
            }
        else:
            return {
                'type': 'Rule-Based Detection',
                'feature_count': 22,  # From feature extractor
                'status': 'Fallback Mode'
            }
    
    def rule_based_detection(self, features):
        """Rule-based phishing detection when ML models aren't available"""
        score = 0
        total_weight = 0
        
        # Define feature weights (how suspicious each feature is)
        feature_weights = {
            'url_length': 0.1,
            'num_dots': 0.15,
            'ip_in_url': 0.8,
            'suspicious_tld': 0.7,
            'shortening_service': 0.6,
            'has_https': -0.3,  # Negative weight for good features
            'has_port': 0.4,
            'num_subdomains': 0.2,
            'suspicious_keywords': 0.5,
            'has_at_symbol': 0.9,
            'has_double_slash': 0.3
        }
        
        for feature, weight in feature_weights.items():
            if feature in features:
                score += features[feature] * weight
                total_weight += abs(weight)
        
        # Normalize score to 0-1 range
        if total_weight > 0:
            normalized_score = max(0, min(1, score / total_weight))
        else:
            normalized_score = 0.5
        
        return normalized_score
    
    def predict_url(self, url):
        """Predict if URL is phishing using available models or rule-based detection"""
        try:
            # Extract features (this always works)
            features = self.extractor.extract_all_features(url)
            
            # Try ML models first
            if self.real_model is not None and self.real_feature_names is not None:
                try:
                    feature_array = np.array([features.get(feature, 0) for feature in self.real_feature_names]).reshape(1, -1)
                    prediction = self.real_model.predict(feature_array)[0]
                    probability = self.real_model.predict_proba(feature_array)[0]
                    
                    return {
                        'prediction': 'Phishing' if prediction == 1 else 'Legitimate',
                        'confidence': float(max(probability)),
                        'probability_phishing': float(probability[1]),
                        'probability_legitimate': float(probability[0]),
                        'risk_level': 'High' if probability[1] > 0.8 else 'Medium' if probability[1] > 0.6 else 'Low',
                        'model_type': 'Real Data Model',
                        'features_analyzed': len(features),
                        'url_analyzed': url,
                        'timestamp': datetime.now().isoformat()
                    }
                except Exception as e:
                    logger.warning(f"Real model prediction failed, falling back: {e}")
            
            # Try basic model
            if self.basic_model is not None and self.basic_feature_names is not None:
                try:
                    feature_array = np.array([features.get(feature, 0) for feature in self.basic_feature_names]).reshape(1, -1)
                    prediction = self.basic_model.predict(feature_array)[0]
                    probability = self.basic_model.predict_proba(feature_array)[0]
                    
                    return {
                        'prediction': 'Phishing' if prediction == 1 else 'Legitimate',
                        'confidence': float(max(probability)),
                        'probability_phishing': float(probability[1]),
                        'probability_legitimate': float(probability[0]),
                        'risk_level': 'High' if probability[1] > 0.8 else 'Medium' if probability[1] > 0.6 else 'Low',
                        'model_type': 'Basic Model',
                        'features_analyzed': len(features),
                        'url_analyzed': url,
                        'timestamp': datetime.now().isoformat()
                    }
                except Exception as e:
                    logger.warning(f"Basic model prediction failed, falling back: {e}")
            
            # Fallback to rule-based detection
            phishing_score = self.rule_based_detection(features)
            confidence = abs(phishing_score - 0.5) * 2  # Convert to confidence
            
            return {
                'prediction': 'Phishing' if phishing_score > 0.5 else 'Legitimate',
                'confidence': confidence,
                'probability_phishing': phishing_score,
                'probability_legitimate': 1 - phishing_score,
                'risk_level': 'High' if phishing_score > 0.7 else 'Medium' if phishing_score > 0.5 else 'Low',
                'model_type': 'Rule-Based Detection',
                'features_analyzed': len(features),
                'url_analyzed': url,
                'timestamp': datetime.now().isoformat(),
                'note': 'Using rule-based detection (no ML model available)'
            }
            
        except Exception as e:
            logger.error(f"Prediction error: {str(e)}")
            return {'error': f'Prediction failed: {str(e)}'}

# Initialize detector
detector = AdvancedPhishingDetector()

@app.route('/')
def index():
    """Main page"""
    try:
        model_info = detector.get_active_model_info()
        logger.info(f"Serving index page. Model status: {model_info['type']}")
        return render_template('index.html', model_info=model_info)
    except Exception as e:
        logger.error(f"Error serving index page: {e}")
        return f"""
        <h1>Phishing URL Detector</h1>
        <p>System is running! Error: {e}</p>
        <p><a href="/simple">Use Simple Interface</a></p>
        """

@app.route('/simple')
def simple_test():
    """Simple test page without templates"""
    model_info = detector.get_active_model_info()
    return f"""
    <!DOCTYPE html>
    <html>
    <head>
        <title>Phishing Detector - Simple Test</title>
        <style>
            body {{ font-family: Arial, sans-serif; padding: 20px; background: #f5f5f5; }}
            .container {{ max-width: 800px; margin: 0 auto; background: white; padding: 20px; border-radius: 10px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }}
            input {{ width: 70%; padding: 12px; margin: 10px 0; border: 2px solid #ddd; border-radius: 5px; font-size: 16px; }}
            button {{ padding: 12px 24px; background: #3498db; color: white; border: none; border-radius: 5px; cursor: pointer; font-size: 16px; }}
            button:hover {{ background: #2980b9; }}
            .result {{ margin: 20px 0; padding: 15px; border-radius: 5px; }}
            .phishing {{ background: #ffeaea; border-left: 5px solid #e74c3c; }}
            .legitimate {{ background: #eaffea; border-left: 5px solid #2ecc71; }}
            .info {{ background: #e8f4fd; border-left: 5px solid #3498db; padding: 10px; margin: 10px 0; }}
        </style>
    </head>
    <body>
        <div class="container">
            <h1>🔍 Phishing URL Detector</h1>
            
            <div class="info">
                <strong>System Status:</strong> {model_info['type']} ({model_info['status']})<br>
                <strong>Features:</strong> {model_info['feature_count']}
            </div>
            
            <div>
                <h3>Enter URL to Check:</h3>
                <input type="text" id="urlInput" placeholder="https://example.com" value="https://www.google.com">
                <button onclick="checkUrl()">Check URL</button>
            </div>
            
            <div>
                <h4>Try these examples:</h4>
                <button onclick="testUrl('https://www.google.com')">✅ Google</button>
                <button onclick="testUrl('https://github.com')">✅ GitHub</button>
                <button onclick="testUrl('http://paypal-verify-security.com')">❌ Suspicious</button>
                <button onclick="testUrl('http://amazon-payment-update.com')">❌ Phishing</button>
            </div>
            
            <div id="result"></div>
            
            <script>
                async function checkUrl() {{
                    const url = document.getElementById('urlInput').value.trim();
                    if (!url) {{
                        alert('Please enter a URL');
                        return;
                    }}
                    
                    showLoading();
                    
                    try {{
                        const response = await fetch('/predict', {{
                            method: 'POST',
                            headers: {{ 'Content-Type': 'application/json' }},
                            body: JSON.stringify({{ url: url }})
                        }});
                        
                        const result = await response.json();
                        displayResult(result);
                    }} catch (error) {{
                        document.getElementById('result').innerHTML = `<div style="color: red;">Error: ${{error.message}}</div>`;
                    }}
                }}
                
                function testUrl(url) {{
                    document.getElementById('urlInput').value = url;
                    checkUrl();
                }}
                
                function displayResult(result) {{
                    const resultDiv = document.getElementById('result');
                    
                    if (result.error) {{
                        resultDiv.innerHTML = `<div style="color: red; padding: 15px; background: #ffeaea; border-radius: 5px;">
                            <strong>Error:</strong> ${{result.error}}
                        </div>`;
                        return;
                    }}
                    
                    const isPhishing = result.prediction === 'Phishing';
                    const confidence = Math.round(result.confidence * 100);
                    const phishingProb = Math.round(result.probability_phishing * 100);
                    const legitProb = Math.round(result.probability_legitimate * 100);
                    
                    resultDiv.innerHTML = `
                        <div class="result ${{isPhishing ? 'phishing' : 'legitimate'}}">
                            <h2>${{isPhishing ? '❌ PHISHING DETECTED' : '✅ LEGITIMATE URL'}}</h2>
                            <p><strong>URL:</strong> ${{result.url_analyzed}}</p>
                            <p><strong>Confidence:</strong> ${{confidence}}%</p>
                            <p><strong>Phishing Probability:</strong> ${{phishingProb}}%</p>
                            <p><strong>Legitimate Probability:</strong> ${{legitProb}}%</p>
                            <p><strong>Risk Level:</strong> ${{result.risk_level}}</p>
                            <p><strong>Detection Method:</strong> ${{result.model_type}}</p>
                            <p><strong>Features Analyzed:</strong> ${{result.features_analyzed}}</p>
                            ${{result.note ? `<p><em>${{result.note}}</em></p>` : ''}}
                        </div>
                    `;
                }}
                
                function showLoading() {{
                    document.getElementById('result').innerHTML = `
                        <div style="text-align: center; padding: 20px;">
                            <div style="border: 4px solid #f3f3f3; border-top: 4px solid #3498db; border-radius: 50%; width: 40px; height: 40px; animation: spin 1s linear infinite; margin: 0 auto;"></div>
                            <p>Analyzing URL...</p>
                        </div>
                        <style>
                            @keyframes spin {{
                                0% {{ transform: rotate(0deg); }}
                                100% {{ transform: rotate(360deg); }}
                            }}
                        </style>
                    `;
                }}
                
                // Allow Enter key to submit
                document.getElementById('urlInput').addEventListener('keypress', function(e) {{
                    if (e.key === 'Enter') {{
                        checkUrl();
                    }}
                }});
            </script>
        </div>
    </body>
    </html>
    """

@app.route('/predict', methods=['POST', 'OPTIONS'])
@cross_origin()
def predict():
    """Single URL prediction endpoint"""
    try:
        # Handle OPTIONS request for CORS preflight
        if request.method == 'OPTIONS':
            return jsonify({'status': 'ok'})
        
        data = request.get_json()
        if not data:
            return jsonify({'error': 'No JSON data provided'})
            
        url = data.get('url', '').strip()
        
        if not url:
            return jsonify({'error': 'Please provide a URL'})
        
        # Add protocol if missing
        if not url.startswith(('http://', 'https://')):
            url = 'https://' + url
        
        result = detector.predict_url(url)
        return jsonify(result)
        
    except Exception as e:
        logger.error(f"Prediction endpoint error: {str(e)}")
        return jsonify({'error': f'Prediction failed: {str(e)}'})

@app.route('/health')
@cross_origin()
def health_check():
    """Health check endpoint"""
    model_info = detector.get_active_model_info()
    return jsonify({
        'status': 'healthy',
        'timestamp': datetime.now().isoformat(),
        'model_loaded': detector.real_model is not None or detector.basic_model is not None,
        'active_model': model_info,
        'cors_enabled': True,
        'cors_library': 'flask_cors' if cors_available else 'manual'
    })

@app.route('/test-cors')
@cross_origin()
def test_cors():
    """Test CORS endpoint"""
    return jsonify({
        'message': 'CORS test successful!',
        'timestamp': datetime.now().isoformat(),
        'cors': 'enabled',
        'library': 'flask_cors' if cors_available else 'manual'
    })

if __name__ == '__main__':
    print("🚀 Starting Advanced Phishing Detection Server...")
    print("=" * 50)
    
    model_info = detector.get_active_model_info()
    print(f"📊 Model Status: {model_info['type']}")
    print(f"🔧 Features: {model_info['feature_count']}")
    print(f"🌐 Server running on: http://127.0.0.1:5001")
    print(f"🔗 CORS: ENABLED")
    print(f"📚 CORS Library: {'flask_cors' if cors_available else 'manual fallback'}")
    print("=" * 50)
    print("💡 Test URLs:")
    print("   Main page: http://127.0.0.1:5001")
    print("   Simple test: http://127.0.0.1:5001/simple")
    print("   Health check: http://127.0.0.1:5001/health")
    print("   CORS test: http://127.0.0.1:5001/test-cors")
    print("=" * 50)
    
    app.run(debug=True, host='127.0.0.1', port=5001)