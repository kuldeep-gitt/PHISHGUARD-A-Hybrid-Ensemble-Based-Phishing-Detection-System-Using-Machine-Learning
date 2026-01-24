import re
import requests
import urllib.parse
import tldextract
import whois
from datetime import datetime
import socket
import ssl

class URLFeatureExtractor:
    def __init__(self):
        self.self_signed_ips = [
            '0.0.0.0', '127.0.0.1', 'localhost', '192.168.', '10.', '172.16.'
        ]
        
        self.suspicious_keywords = [
            'login', 'signin', 'verify', 'account', 'update', 'secure',
            'banking', 'confirm', 'password', 'credential', 'wallet'
        ]
        
        self.shortening_services = [
            'bit.ly', 'goo.gl', 'tinyurl.com', 't.co', 'is.gd', 'buff.ly',
            'ow.ly', 'bc.vc', 'adf.ly', 'bit.do', 'shorte.st'
        ]

    def extract_all_features(self, url):
        features = {}
        
        # Basic URL features
        features['url_length'] = self.get_url_length(url)
        features['num_dots'] = self.count_dots(url)
        features['num_hyphens'] = self.count_hyphens(url)
        features['num_underscores'] = self.count_underscores(url)
        features['num_slashes'] = self.count_slashes(url)
        features['num_question_marks'] = self.count_question_marks(url)
        features['num_equals'] = self.count_equals(url)
        features['num_ampersands'] = self.count_ampersands(url)
        features['num_digits'] = self.count_digits(url)
        
        # Host-based features
        features['ip_in_url'] = self.has_ip_address(url)
        features['suspicious_tld'] = self.has_suspicious_tld(url)
        features['shortening_service'] = self.is_shortening_service(url)
        features['has_https'] = self.has_https(url)
        features['has_port'] = self.has_port(url)
        
        # Domain-based features
        features['domain_length'] = self.get_domain_length(url)
        features['num_subdomains'] = self.count_subdomains(url)
        features['suspicious_keywords'] = self.has_suspicious_keywords(url)
        features['has_at_symbol'] = self.has_at_symbol(url)
        features['has_double_slash'] = self.has_double_slash(url)
        
        # Path-based features
        features['path_length'] = self.get_path_length(url)
        features['query_length'] = self.get_query_length(url)
        features['has_embed_domain'] = self.has_embed_domain(url)
        
        return features

    def get_url_length(self, url):
        return len(url)

    def count_dots(self, url):
        return url.count('.')

    def count_hyphens(self, url):
        return url.count('-')

    def count_underscores(self, url):
        return url.count('_')

    def count_slashes(self, url):
        return url.count('/')

    def count_question_marks(self, url):
        return url.count('?')

    def count_equals(self, url):
        return url.count('=')

    def count_ampersands(self, url):
        return url.count('&')

    def count_digits(self, url):
        return sum(c.isdigit() for c in url)

    def has_ip_address(self, url):
        ip_pattern = r'\b(?:\d{1,3}\.){3}\d{1,3}\b'
        return 1 if re.search(ip_pattern, url) else 0

    def has_suspicious_tld(self, url):
        suspicious_tlds = ['.tk', '.ml', '.ga', '.cf', '.xyz']
        return 1 if any(tld in url.lower() for tld in suspicious_tlds) else 0

    def is_shortening_service(self, url):
        return 1 if any(service in url.lower() for service in self.shortening_services) else 0

    def has_https(self, url):
        return 1 if url.startswith('https://') else 0

    def has_port(self, url):
        return 1 if re.search(r':\d+', url) else 0

    def get_domain_length(self, url):
        try:
            extracted = tldextract.extract(url)
            domain = extracted.domain + '.' + extracted.suffix
            return len(domain)
        except:
            return 0

    def count_subdomains(self, url):
        try:
            extracted = tldextract.extract(url)
            subdomains = extracted.subdomain.split('.')
            return len([sd for sd in subdomains if sd])
        except:
            return 0

    def has_suspicious_keywords(self, url):
        url_lower = url.lower()
        return 1 if any(keyword in url_lower for keyword in self.suspicious_keywords) else 0

    def has_at_symbol(self, url):
        return 1 if '@' in url else 0

    def has_double_slash(self, url):
        return 1 if '//' in url[7:] else 0  # Check after protocol

    def get_path_length(self, url):
        try:
            parsed = urllib.parse.urlparse(url)
            return len(parsed.path)
        except:
            return 0

    def get_query_length(self, url):
        try:
            parsed = urllib.parse.urlparse(url)
            return len(parsed.query)
        except:
            return 0

    def has_embed_domain(self, url):
        try:
            extracted = tldextract.extract(url)
            domain = extracted.domain.lower()
            return 1 if domain in ['com', 'org', 'net', 'edu', 'gov'] else 0
        except:
            return 0