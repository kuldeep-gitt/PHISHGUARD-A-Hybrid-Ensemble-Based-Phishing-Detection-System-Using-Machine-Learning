import pandas as pd
import requests
import os
import zipfile
import io
from urllib.parse import urlparse
import time
from bs4 import BeautifulSoup
import random

class RealDataCollector:
    def __init__(self):
        self.phishing_urls = []
        self.legitimate_urls = []
        
        # Multiple dataset sources for redundancy
        self.datasets = {
            'phishstorm': 'https://raw.githubusercontent.com/alexandreborges/malware-datasets/master/urls/phishing/PhishStorm.csv',
            'phishtank': 'https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/phishtank.csv',
            'openphish': 'https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/openphish.csv',
            'phishtank_live': 'http://data.phishtank.com/data/online-valid.csv'
        }
    
    def ensure_data_directory(self):
        """Create data directory if it doesn't exist"""
        if not os.path.exists('data'):
            os.makedirs('data')
            print("✓ Created 'data' directory")
    
    def download_phishing_datasets(self):
        """Download real phishing datasets from multiple reliable sources"""
        print("Downloading phishing datasets from multiple sources...")
        
        # Method 1: Try live PhishTank first (most current)
        try:
            print("Downloading live PhishTank data...")
            response = requests.get(self.datasets['phishtank_live'], timeout=30)
            if response.status_code == 200:
                phishtank_df = pd.read_csv(io.StringIO(response.text))
                self.phishing_urls.extend(phishtank_df['url'].astype(str).tolist())
                print(f"✓ Live PhishTank: {len(phishtank_df)} URLs")
                
                # Save raw data
                with open('data/phishtank_live.csv', 'w', encoding='utf-8') as f:
                    f.write(response.text)
        except Exception as e:
            print(f"✗ Live PhishTank failed: {e}")
        
        # Method 2: Use GitHub repositories as backup
        all_phishing_data = []
        
        for name, url in [('phishstorm', self.datasets['phishstorm']), 
                         ('phishtank', self.datasets['phishtank']),
                         ('openphish', self.datasets['openphish'])]:
            try:
                print(f"Downloading {name}...")
                response = requests.get(url, timeout=30)
                if response.status_code == 200:
                    # Save raw data
                    with open(f'data/{name}.csv', 'w', encoding='utf-8') as f:
                        f.write(response.text)
                    
                    # Process data
                    df = self.process_dataset(response.text, name)
                    all_phishing_data.append(df)
                    print(f"✓ {name}: {len(df)} URLs")
                    
                time.sleep(1)  # Be respectful to servers
            except Exception as e:
                print(f"✗ Error downloading {name}: {e}")
        
        # Combine all phishing data
        if all_phishing_data:
            combined_phishing = pd.concat(all_phishing_data, ignore_index=True)
            self.phishing_urls.extend(combined_phishing['url'].tolist())
        
        # Method 3: Add manual sources if needed
        if len(self.phishing_urls) < 1000:
            print("Adding manual phishing sources...")
            self.add_manual_phishing_sources()
        
        # Remove duplicates
        self.phishing_urls = list(set(self.phishing_urls))
        print(f"Total unique phishing URLs collected: {len(self.phishing_urls)}")
        
        return self.phishing_urls
    
    def process_dataset(self, data, source):
        """Process different dataset formats"""
        if source == 'phishstorm':
            df = pd.read_csv(io.StringIO(data))
            df['label'] = 1  # Phishing
            df['url'] = df['url'].astype(str)
        else:
            # For PhishTank and OpenPhish
            df = pd.DataFrame([line.strip() for line in data.split('\n') if line.strip()], columns=['url'])
            df['label'] = 1  # Phishing
        
        return df[['url', 'label']]
    
    def download_legitimate_datasets(self):
        """Download legitimate URLs from multiple trusted sources"""
        print("Downloading legitimate datasets...")
        
        # Method 1: Alexa Top Sites
        try:
            print("Downloading Alexa Top 1M...")
            alexa_url = "https://s3.amazonaws.com/alexa-static/top-1m.csv.zip"
            response = requests.get(alexa_url, timeout=30)
            if response.status_code == 200:
                with zipfile.ZipFile(io.BytesIO(response.content)) as z:
                    with z.open('top-1m.csv') as f:
                        alexa_df = pd.read_csv(f, header=None, names=['rank', 'domain'])
                        # Fix: Ensure domain is string and handle encoding
                        alexa_df['domain'] = alexa_df['domain'].astype(str)
                        alexa_df['url'] = 'https://' + alexa_df['domain']
                        self.legitimate_urls.extend(alexa_df['url'].head(15000).tolist())
                        print(f"✓ Alexa Top: {len(alexa_df.head(15000))} URLs")
        except Exception as e:
            print(f"✗ Alexa failed: {e}")
        
        # Method 2: Use GitHub legitimate datasets
        try:
            print("Downloading legitimate URLs from GitHub...")
            legit_url = "https://raw.githubusercontent.com/alexandreborges/malware-datasets/master/urls/legitimate/top-1m.csv"
            response = requests.get(legit_url, timeout=30)
            if response.status_code == 200:
                df = pd.read_csv(io.StringIO(response.text), header=None, names=['rank', 'domain'])
                df['url'] = 'https://' + df['domain'].astype(str)
                # Add only new URLs
                new_urls = [url for url in df['url'].head(10000).tolist() 
                          if url not in self.legitimate_urls]
                self.legitimate_urls.extend(new_urls)
                print(f"✓ GitHub legitimate: {len(new_urls)} URLs")
        except Exception as e:
            print(f"✗ GitHub legitimate failed: {e}")
        
        # Method 3: Tranco list as backup
        try:
            print("Downloading Tranco list...")
            tranco_url = "https://tranco-list.eu/top-1m.csv.zip"
            response = requests.get(tranco_url, timeout=30)
            if response.status_code == 200:
                with zipfile.ZipFile(io.BytesIO(response.content)) as z:
                    with z.open('top-1m.csv') as f:
                        tranco_df = pd.read_csv(f, header=None, names=['rank', 'domain'])
                        tranco_df['url'] = 'https://' + tranco_df['domain'].astype(str)
                        # Add only new URLs
                        new_urls = [url for url in tranco_df['url'].head(8000).tolist() 
                                  if url not in self.legitimate_urls]
                        self.legitimate_urls.extend(new_urls)
                        print(f"✓ Tranco: {len(new_urls)} URLs")
        except Exception as e:
            print(f"✗ Tranco failed: {e}")
        
        # Method 4: Add manual legitimate sources
        self.add_manual_legitimate_sources()
        
        # Remove duplicates
        self.legitimate_urls = list(set(self.legitimate_urls))
        print(f"Total unique legitimate URLs collected: {len(self.legitimate_urls)}")
        
        return self.legitimate_urls
    
    def create_sample_phishing_data(self):
        """Create comprehensive sample phishing data if downloads fail"""
        print("Creating comprehensive sample phishing data...")
        
        sample_phishing = [
            # PayPal phishing
            "http://paypal-secure-verify.com", "http://paypal-com-security-update.com",
            "http://secure-paypal-accounts.com", "http://paypal-account-confirmation.com",
            "http://paypal-security-alert.com", "http://paypal-billing-update.com",
            
            # Amazon phishing
            "http://amazon-payment-update.com", "http://amazon-account-verification.net",
            "http://amazon-payments-update.com", "http://amazon-security-alert.com",
            "http://amazon-prime-renewal.com", "http://amazon-order-confirmation.com",
            
            # Apple phishing
            "http://apple-id-verify.net", "http://apple-com-icloud-verify.com",
            "http://apple-icloud-verification.com", "http://apple-security-update.com",
            "http://apple-billing-info.com", "http://apple-id-recovery.com",
            
            # Microsoft phishing
            "http://microsoft-account-security.com", "http://microsoft-office-verify.com",
            "http://microsoft-online-service.com", "http://microsoft-security-alert.com",
            "http://office365-verify.com", "http://microsoft-billing-update.com",
            
            # Banking phishing
            "http://bankofamerica-secure-login.com", "http://wellsfargo-online-banking.com",
            "http://chase-account-alert.com", "http://bankofamerica-secureonline.com",
            "http://wellsfargo-securebanking.com", "http://chase-onlinebanking.com",
            
            # Social media phishing
            "http://facebook-security-check.com", "http://instagram-verification.net",
            "http://facebook-security-update.com", "http://instagram-account-confirm.com",
            "http://twitter-account-confirmation.com", "http://linkedin-profile-verification.com",
            
            # Other services
            "http://netflix-billing-update.com", "http://netflix-payment-info.com",
            "http://ebay-payment-confirmation.com", "http://whatsapp-verify-account.com",
            "http://google-drive-security-alert.com", "http://dropbox-file-sharing-alert.com"
        ]
        
        self.phishing_urls.extend(sample_phishing)
        print(f"✓ Created {len(sample_phishing)} sample phishing URLs")
    
    def add_manual_phishing_sources(self):
        """Add manually curated phishing URLs"""
        manual_phishing = [
            "http://secure-paypal-accounts.com", "http://amazon-payments-update.com",
            "http://apple-icloud-verification.com", "http://microsoft-office-verify.com",
            "http://netflix-payment-info.com", "http://bankofamerica-secureonline.com",
            "http://wellsfargo-securebanking.com", "http://chase-onlinebanking.com",
            "http://facebook-security-update.com", "http://instagram-account-confirm.com",
            "http://google-security-alert.com", "http://dropbox-verification.com",
            "http://linkedin-security-check.com", "http://twitter-verify-account.com",
            "http://ebay-security-update.com", "http://paypal-limited-account.com"
        ]
        self.phishing_urls.extend(manual_phishing)
    
    def add_manual_legitimate_sources(self):
        """Add manually curated legitimate URLs"""
        common_legitimate = [
            "https://www.google.com", "https://www.youtube.com", "https://www.facebook.com",
            "https://www.amazon.com", "https://www.wikipedia.org", "https://www.twitter.com",
            "https://www.instagram.com", "https://www.linkedin.com", "https://www.reddit.com",
            "https://www.microsoft.com", "https://www.apple.com", "https://www.netflix.com",
            "https://www.github.com", "https://stackoverflow.com", "https://www.ebay.com",
            "https://www.paypal.com", "https://www.booking.com", "https://www.quora.com",
            "https://www.imdb.com", "https://www.cnn.com", "https://www.bbc.com",
            "https://www.nytimes.com", "https://www.walmart.com", "https://www.target.com",
            "https://www.bestbuy.com", "https://www.spotify.com", "https://www.twitch.tv",
            "https://www.adobe.com", "https://www.cloudflare.com", "https://www.wordpress.org",
            "https://www.bing.com", "https://www.yahoo.com", "https://www.duckduckgo.com",
            "https://www.msn.com", "https://www.office.com", "https://www.dropbox.com",
            "https://www.drive.google.com", "https://www.mozilla.org", "https://www.apache.org"
        ]
        self.legitimate_urls.extend(common_legitimate)
    
    def create_final_dataset(self, min_samples_per_class=5000):
        """Create the final balanced dataset"""
        print("Creating final dataset...")
        
        self.ensure_data_directory()
        
        # Download data
        phishing_urls = self.download_phishing_datasets()
        legitimate_urls = self.download_legitimate_datasets()
        
        # If we don't have enough phishing data, create samples
        if len(phishing_urls) < min_samples_per_class:
            print(f"Not enough phishing URLs ({len(phishing_urls)}), creating samples...")
            self.create_sample_phishing_data()
            phishing_urls = self.phishing_urls
        
        # Balance the dataset
        min_samples = min(len(phishing_urls), len(legitimate_urls), min_samples_per_class)
        
        print(f"Balancing dataset to {min_samples} samples per class...")
        
        balanced_phishing = phishing_urls[:min_samples]
        balanced_legitimate = legitimate_urls[:min_samples]
        
        # Create DataFrame
        phishing_df = pd.DataFrame({'url': balanced_phishing, 'label': 1})
        legitimate_df = pd.DataFrame({'url': balanced_legitimate, 'label': 0})
        
        final_df = pd.concat([phishing_df, legitimate_df], ignore_index=True)
        
        # Shuffle the dataset
        final_df = final_df.sample(frac=1, random_state=42).reset_index(drop=True)
        
        # Save to file with UTF-8 encoding
        final_df.to_csv('data/real_phishing_dataset.csv', index=False, encoding='utf-8')
        
        # Also save raw URLs for inspection with UTF-8 encoding
        with open('data/phishing_urls.txt', 'w', encoding='utf-8') as f:
            for url in balanced_phishing:
                f.write(f"{url}\n")
        
        with open('data/legitimate_urls.txt', 'w', encoding='utf-8') as f:
            for url in balanced_legitimate:
                f.write(f"{url}\n")
        
        print(f"✓ Final dataset created: {len(final_df)} URLs")
        print(f"  - Phishing: {len(phishing_df)}")
        print(f"  - Legitimate: {len(legitimate_df)}")
        print(f"  - Saved to: data/real_phishing_dataset.csv")
        
        return final_df
    
    def get_dataset_stats(self):
        """Get statistics about the collected dataset"""
        try:
            df = pd.read_csv('data/real_phishing_dataset.csv', encoding='utf-8')
            phishing_count = len(df[df['label'] == 1])
            legitimate_count = len(df[df['label'] == 0])
            
            print("\n=== Dataset Statistics ===")
            print(f"Total URLs: {len(df)}")
            print(f"Phishing URLs: {phishing_count}")
            print(f"Legitimate URLs: {legitimate_count}")
            print(f"Phishing ratio: {phishing_count/len(df)*100:.2f}%")
            print(f"Legitimate ratio: {legitimate_count/len(df)*100:.2f}%")
            
            return {
                'total': len(df),
                'phishing': phishing_count,
                'legitimate': legitimate_count
            }
        except FileNotFoundError:
            print("Dataset file not found. Please run create_final_dataset() first.")
            return None

# Usage
if __name__ == "__main__":
    collector = RealDataCollector()
    dataset = collector.create_final_dataset()
    stats = collector.get_dataset_stats()
    
    print("\nDataset preview:")
    print(dataset.head(10))