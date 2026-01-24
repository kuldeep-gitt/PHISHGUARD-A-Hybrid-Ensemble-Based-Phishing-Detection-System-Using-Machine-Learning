import re
import email
import os
from email import policy
from email.parser import BytesParser
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
import joblib

class EmailAnalyzer:
    def __init__(self):
        self.suspicious_keywords = [
            'verify', 'account', 'security', 'login', 'password', 'urgent',
            'immediately', 'suspended', 'limited', 'confirm', 'banking',
            'paypal', 'ebay', 'amazon', 'microsoft', 'apple', 'update',
            'verification', 'authenticate', 'credentials', 'billing',
            'invoice', 'payment', 'unauthorized', 'activity', 'alert',
            'secure', 'click', 'here', 'action required', 'notice'
        ]
        
        self.suspicious_domains = [
            'paypal-secure.com', 'amazon-security.com', 'apple-verify.com',
            'microsoft-update.com', 'ebay-confirm.com', 'bankofamerica-secure.com',
            'login-live.com', 'account-verification.com', 'security-update.com'
        ]
    
    def extract_email_features(self, email_content):
        """Extract features from email content"""
        features = {}
        
        try:
            # Parse email
            if isinstance(email_content, bytes):
                msg = BytesParser(policy=policy.default).parsebytes(email_content)
            else:
                msg = BytesParser(policy=policy.default).parsebytes(email_content.encode())
            
            # Basic email features
            subject = msg.get('subject', '')
            features['subject_length'] = len(subject)
            features['has_urgent_subject'] = 1 if any(word in subject.lower() for word in ['urgent', 'immediate', 'important', 'action required']) else 0
            features['suspicious_sender'] = self.analyze_sender(msg.get('from', ''))
            features['has_reply_to'] = 1 if msg.get('reply-to') else 0
            
            # Body content analysis
            body = self.extract_email_body(msg)
            features['body_length'] = len(body)
            features['suspicious_keyword_count'] = self.count_suspicious_keywords(body)
            features['has_links'] = 1 if re.search(r'http[s]?://', body) else 0
            features['has_attachments'] = 1 if any(part.get_filename() for part in msg.walk()) else 0
            
            # Link analysis
            links = self.extract_links(body)
            features['link_count'] = len(links)
            features['suspicious_links'] = self.analyze_links(links)
            
            # HTML content analysis
            features['has_html'] = 1 if any(part.get_content_type() == 'text/html' for part in msg.walk()) else 0
            
            # Additional features
            features['suspicious_keyword_density'] = (
                features['suspicious_keyword_count'] / features['body_length'] 
                if features['body_length'] > 0 else 0
            )
            features['subject_suspicious_words'] = self.count_suspicious_keywords(subject)
            
            # Header analysis
            features['missing_mime_version'] = 0 if msg.get('mime-version') else 1
            features['has_x_headers'] = 1 if any(header.startswith('x-') for header in msg.keys()) else 0
            
        except Exception as e:
            print(f"Error parsing email: {e}")
            # Return default features
            features = {key: 0 for key in self.get_feature_names()}
        
        return features
    
    def extract_email_body(self, msg):
        """Extract text body from email - improved version"""
        body = ""
        
        def get_text_from_part(part):
            try:
                payload = part.get_payload(decode=True)
                if payload:
                    return payload.decode('utf-8', errors='ignore')
            except Exception as e:
                print(f"Error decoding part: {e}")
            return ""
        
        if msg.is_multipart():
            # Prefer plain text over HTML
            plain_text_found = False
            for part in msg.walk():
                content_type = part.get_content_type()
                content_disposition = str(part.get("Content-Disposition", ""))
                
                if "attachment" not in content_disposition.lower():
                    if content_type == "text/plain" and not plain_text_found:
                        text_content = get_text_from_part(part)
                        if text_content and text_content.strip():
                            body = text_content
                            plain_text_found = True
                            break
                    
                    elif content_type == "text/html" and not body:
                        html_content = get_text_from_part(part)
                        if html_content and html_content.strip():
                            # Better HTML stripping
                            html_content = re.sub(r'<script.*?</script>', '', html_content, flags=re.DOTALL | re.IGNORECASE)
                            html_content = re.sub(r'<style.*?</style>', '', html_content, flags=re.DOTALL | re.IGNORECASE)
                            html_content = re.sub(r'<!--.*?-->', '', html_content, flags=re.DOTALL)
                            html_content = re.sub(r'<[^>]+>', ' ', html_content)
                            html_content = re.sub(r'\s+', ' ', html_content).strip()
                            body = html_content
        else:
            body = get_text_from_part(msg)
        
        return body if body else ""
    
    def extract_links(self, text):
        """Extract all URLs from text"""
        url_pattern = r'http[s]?://(?:[a-zA-Z]|[0-9]|[$-_@.&+]|[!*\\(\\),]|(?:%[0-9a-fA-F][0-9a-fA-F]))+'
        return re.findall(url_pattern, text)
    
    def analyze_sender(self, sender):
        """Analyze sender for suspicious patterns"""
        if not sender:
            return 1  # Missing sender is suspicious
        
        sender_lower = sender.lower()
        
        # Check for spoofed domains
        for domain in self.suspicious_domains:
            if domain in sender_lower:
                return 1
        
        # Check for mismatched display name and email
        if '<' in sender and '>' in sender:
            try:
                display_name = sender.split('<')[0].strip()
                email_addr = sender.split('<')[1].split('>')[0].strip()
                if display_name and email_addr and not self.sender_matches_domain(display_name, email_addr):
                    return 1
            except Exception:
                pass
        
        # Check for free email providers in business contexts
        free_domains = ['gmail.com', 'yahoo.com', 'hotmail.com', 'outlook.com']
        if any(domain in sender_lower for domain in free_domains) and any(brand in sender_lower for brand in ['paypal', 'bank', 'amazon', 'microsoft']):
            return 1
        
        return 0
    
    def sender_matches_domain(self, display_name, email_addr):
        """Check if display name matches email domain"""
        common_domains = ['paypal', 'amazon', 'ebay', 'microsoft', 'apple', 'google', 'bank', 'netflix', 'facebook']
        domain = email_addr.split('@')[1] if '@' in email_addr else ''
        
        for common_domain in common_domains:
            if common_domain in display_name.lower() and common_domain not in domain.lower():
                return False
        
        return True
    
    def count_suspicious_keywords(self, text):
        """Count suspicious keywords in text"""
        if not text:
            return 0
            
        text_lower = text.lower()
        return sum(1 for keyword in self.suspicious_keywords if keyword in text_lower)
    
    def analyze_links(self, links):
        """Analyze links for suspicious patterns - improved"""
        if not links:
            return 0
            
        suspicious_count = 0
        
        for link in links:
            try:
                # Check for IP addresses in URL
                if re.search(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', link):
                    suspicious_count += 1
                
                # Check for URL shortening services
                shorteners = ['bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'ow.ly', 'is.gd', 'buff.ly', 'shorturl.at']
                if any(service in link.lower() for service in shorteners):
                    suspicious_count += 1
                
                # Check for @ symbol in URL (userinfo)
                if '@' in link:
                    suspicious_count += 1
                
                # Check for hex-encoded characters
                if re.search(r'%[0-9a-fA-F]{2}', link):
                    suspicious_count += 1
                    
                # Check for port numbers in URL
                if re.search(r':\d{2,5}/', link):
                    suspicious_count += 1
                    
            except Exception:
                continue
        
        return suspicious_count
    
    def get_feature_names(self):
        """Return all feature names"""
        return [
            'subject_length', 'has_urgent_subject', 'suspicious_sender', 
            'has_reply_to', 'body_length', 'suspicious_keyword_count',
            'has_links', 'has_attachments', 'link_count', 'suspicious_links', 
            'has_html', 'suspicious_keyword_density', 'subject_suspicious_words',
            'missing_mime_version', 'has_x_headers'
        ]
    
    def get_normalized_features(self, email_content):
        """Extract and normalize features for better ML performance"""
        raw_features = self.extract_email_features(email_content)
        
        # Apply normalization to certain features
        if raw_features['body_length'] > 10000:  # Cap very long emails
            raw_features['body_length'] = 10000
            
        if raw_features['link_count'] > 10:  # Cap high link counts
            raw_features['link_count'] = 10
            
        return raw_features


def rule_based_analysis(features):
    """Rule-based analysis as fallback when ML model is not available"""
    score = 0
    max_score = 13  # Maximum possible score
    
    # Scoring rules
    if features.get('suspicious_sender', 0) == 1:
        score += 2
    if features.get('has_urgent_subject', 0) == 1:
        score += 1
    if features.get('suspicious_keyword_count', 0) > 5:
        score += 2
    elif features.get('suspicious_keyword_count', 0) > 2:
        score += 1
    if features.get('suspicious_links', 0) > 0:
        score += 2
    if features.get('has_attachments', 0) == 1:
        score += 1
    if features.get('subject_suspicious_words', 0) > 0:
        score += 1
    if features.get('missing_mime_version', 0) == 1:
        score += 1
    if features.get('suspicious_keyword_density', 0) > 0.1:  # More than 10% suspicious keywords
        score += 2
    
    normalized_score = score / max_score
    is_phishing = normalized_score > 0.5
    
    return {
        'prediction': 'Phishing' if is_phishing else 'Legitimate',
        'confidence': abs(normalized_score - 0.5) * 2,  # Convert to confidence
        'features': features,
        'analysis_method': 'rule_based'
    }


def analyze_email(email_content, model_path='email_phishing_model.pkl'):
    """
    Analyze email for phishing attempts
    
    Args:
        email_content: Raw email content as bytes or string
        model_path: Path to the trained ML model
    
    Returns:
        Dictionary with analysis results
    """
    analyzer = EmailAnalyzer()
    features = analyzer.get_normalized_features(email_content)
    
    # Try to use ML model if available
    if os.path.exists(model_path):
        try:
            email_model = joblib.load(model_path)
            
            # Prepare features for prediction
            feature_names = analyzer.get_feature_names()
            feature_vector = [features.get(name, 0) for name in feature_names]
            
            prediction = email_model.predict([feature_vector])[0]
            probability = email_model.predict_proba([feature_vector])[0]
            
            return {
                'prediction': 'Phishing' if prediction == 1 else 'Legitimate',
                'confidence': float(max(probability)),
                'features': features,
                'analysis_method': 'machine_learning'
            }
        except Exception as e:
            print(f"Model loading/processing failed: {e}, using rule-based fallback")
    
    # Fallback to rule-based analysis
    return rule_based_analysis(features)


def analyze_email_detailed(email_content, model_path='email_phishing_model.pkl'):
    """
    Perform detailed email analysis with explanations
    
    Args:
        email_content: Raw email content as bytes or string
        model_path: Path to the trained ML model
    
    Returns:
        Dictionary with detailed analysis results
    """
    result = analyze_email(email_content, model_path)
    
    # Add detailed explanations
    features = result['features']
    explanations = []
    
    if features.get('suspicious_sender') == 1:
        explanations.append("Suspicious sender address detected")
    
    if features.get('has_urgent_subject') == 1:
        explanations.append("Urgent language in subject line")
    
    if features.get('suspicious_keyword_count', 0) > 3:
        explanations.append(f"High number of suspicious keywords ({features['suspicious_keyword_count']})")
    
    if features.get('suspicious_links', 0) > 0:
        explanations.append(f"Suspicious links detected ({features['suspicious_links']})")
    
    if features.get('has_attachments') == 1:
        explanations.append("Email contains attachments")
    
    if features.get('subject_suspicious_words', 0) > 0:
        explanations.append("Suspicious words found in subject")
    
    result['explanations'] = explanations
    result['risk_score'] = int(result['confidence'] * 100)
    
    return result


# Example usage and testing
if __name__ == "__main__":
    # Example email content for testing
    sample_email = """From: "Amazon Security" <security@amazon-verify.com>
Subject: Urgent: Your Amazon Account Has Been Suspended
Date: Wed, 1 Jan 2023 12:00:00 +0000

Dear Customer,

Your Amazon account has been suspended due to suspicious activity. 
Please verify your account immediately by clicking the link below:

http://bit.ly/amazon-verify-123

Failure to do so will result in permanent account suspension.

Thank you,
Amazon Security Team
"""
    
    print("Testing Email Analyzer...")
    result = analyze_email_detailed(sample_email)
    
    print(f"Prediction: {result['prediction']}")
    print(f"Confidence: {result['confidence']:.2f}")
    print(f"Risk Score: {result['risk_score']}%")
    print(f"Analysis Method: {result['analysis_method']}")
    print("\nExplanations:")
    for explanation in result.get('explanations', []):
        print(f"  - {explanation}")
    
    print("\nKey Features:")
    features = result['features']
    for key, value in features.items():
        if value > 0 or key in ['body_length', 'subject_length']:
            print(f"  {key}: {value}")