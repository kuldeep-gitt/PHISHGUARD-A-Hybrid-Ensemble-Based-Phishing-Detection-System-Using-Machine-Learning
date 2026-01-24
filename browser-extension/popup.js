// Enhanced Phishing Detector - Better Detection Rules
document.addEventListener('DOMContentLoaded', function() {
    console.log('Phishing Detector popup loaded');
    
    // Initialize current URL display
    chrome.tabs.query({active: true, currentWindow: true}, function(tabs) {
        if (tabs && tabs[0]) {
            const currentUrl = tabs[0].url;
            const urlDisplay = document.getElementById('currentUrl');
            if (urlDisplay) {
                urlDisplay.textContent = currentUrl.length > 50 ? 
                    currentUrl.substring(0, 50) + '...' : currentUrl;
            }
            
            // Auto-check current page
            checkUrl(currentUrl);
        }
    });

    // Check current page button
    document.getElementById('checkPage').addEventListener('click', function() {
        chrome.tabs.query({active: true, currentWindow: true}, function(tabs) {
            if (tabs && tabs[0]) {
                checkUrl(tabs[0].url);
            }
        });
    });

    // Check custom URL button
    document.getElementById('checkCustom').addEventListener('click', function() {
        const customUrl = document.getElementById('customUrl').value.trim();
        if (customUrl) {
            // Add http:// if missing
            const fullUrl = customUrl.startsWith('http') ? customUrl : 'https://' + customUrl;
            checkUrl(fullUrl);
        } else {
            alert('Please enter a URL to check');
        }
    });

    // Example URL buttons
    document.querySelectorAll('.example-btn').forEach(button => {
        button.addEventListener('click', function() {
            const testUrl = this.getAttribute('data-url');
            document.getElementById('customUrl').value = testUrl;
            checkUrl(testUrl);
        });
    });

    // View details button
    document.getElementById('viewDetails').addEventListener('click', function() {
        showDetailedReport();
    });

    // Settings button
    document.getElementById('openSettings').addEventListener('click', function() {
        alert('Settings feature coming soon!');
    });
});

// Enhanced Phishing detection rules
const PHISHING_RULES = {
    // Known legitimate domains (whitelist)
    safeDomains: [
        'google.com', 'github.com', 'microsoft.com', 'paypal.com', 
        'facebook.com', 'instagram.com', 'linkedin.com', 'twitter.com',
        'youtube.com', 'amazon.com', 'netflix.com', 'stackoverflow.com',
        'wikipedia.org', 'reddit.com', 'whatsapp.com', 'discord.com',
        'apple.com', 'adobe.com', 'spotify.com', 'wordpress.org'
    ],
    
    // Known legitimate banks and financial institutions
    legitimateBanks: [
        'paypal.com', 'chase.com', 'bankofamerica.com', 'wellsfargo.com',
        'citibank.com', 'hsbc.com', 'barclays.com', 'santander.com',
        'americanexpress.com', 'mastercard.com', 'visa.com'
    ],
    
    // High-risk keywords in domain names
    suspiciousDomainKeywords: [
        'banking', 'security', 'verify', 'login', 'account',
        'online', 'secure', 'auth', 'validation', 'confirm',
        'update', 'service', 'portal', 'access', 'signin'
    ],
    
    // Suspicious path patterns
    suspiciousPaths: [
        '/wpadmin/', '/admin/', '/login/', '/signin/', '/verify/',
        '/account/', '/security/', '/update/', '/confirm/',
        '/validation/', '/authenticate/', '/portal/'
    ],
    
    // Suspicious TLDs
    suspiciousTlds: [
        '.tk', '.ml', '.ga', '.cf', '.gq', '.xyz', 
        '.top', '.club', '.site', '.online', '.info'
    ],
    
    // URL shorteners
    shorteners: [
        'bit.ly', 'goo.gl', 'tinyurl.com', 'ow.ly', 't.co',
        'is.gd', 'buff.ly', 'adf.ly', 'shorte.st', 'bc.vc'
    ],
    
    // Brand names often spoofed in phishing
    spoofedBrands: [
        'paypal', 'google', 'microsoft', 'apple', 'facebook',
        'amazon', 'netflix', 'instagram', 'whatsapp', 'twitter',
        'chase', 'bankofamerica', 'wellsfargo', 'citibank'
    ]
};

// Main URL checking function
function checkUrl(url) {
    const statusIndicator = document.getElementById('statusIndicator');
    const resultDetails = document.getElementById('resultDetails');
    const currentUrlElement = document.getElementById('currentUrl');
    
    // Update URL display
    if (currentUrlElement && url) {
        currentUrlElement.textContent = url.length > 50 ? 
            url.substring(0, 50) + '...' : url;
    }
    
    // Show loading state
    statusIndicator.className = 'status checking';
    statusIndicator.innerHTML = `
        <div class="loading">
            <div class="spinner"></div>
            Analyzing URL...
        </div>
    `;
    resultDetails.style.display = 'none';
    
    console.log('Checking URL:', url);
    
    // Simulate analysis delay
    setTimeout(() => {
        const result = enhancedUrlAnalysis(url);
        displayResult(result);
    }, 600);
}

// Enhanced URL analysis with better scoring
function enhancedUrlAnalysis(url) {
    let score = 0;
    let issues = [];
    let confidence = 0;
    
    try {
        const urlObj = new URL(url);
        const hostname = urlObj.hostname.toLowerCase();
        const pathname = urlObj.pathname.toLowerCase();
        
        console.log('Analyzing:', { hostname, pathname });

        // === CHECK 1: Known Safe Domains (Negative scoring) ===
        const isSafeDomain = PHISHING_RULES.safeDomains.some(domain => 
            hostname === domain || hostname.endsWith('.' + domain)
        );
        
        if (isSafeDomain) {
            return {
                prediction: 'Safe',
                confidence: 95,
                issues: ['Known legitimate domain'],
                method: 'Safe List Verification'
            };
        }

        // === CHECK 2: Legitimate Banks Check ===
        const isLegitimateBank = PHISHING_RULES.legitimateBanks.some(bank => 
            hostname === bank || hostname.endsWith('.' + bank)
        );
        
        if (isLegitimateBank) {
            return {
                prediction: 'Safe',
                confidence: 90,
                issues: ['Verified financial institution'],
                method: 'Bank Verification'
            };
        }

        // === CHECK 3: Suspicious Domain Keywords ===
        const hasSuspiciousKeywords = PHISHING_RULES.suspiciousDomainKeywords.some(keyword => 
            hostname.includes(keyword)
        );
        
        if (hasSuspiciousKeywords) {
            score += 25;
            issues.push('Suspicious keywords in domain name');
        }

        // === CHECK 4: Brand Spoofing Detection ===
        const hasSpoofedBrand = PHISHING_RULES.spoofedBrands.some(brand => 
            hostname.includes(brand) && !PHISHING_RULES.safeDomains.some(safe => hostname.endsWith(safe))
        );
        
        if (hasSpoofedBrand) {
            score += 35;
            issues.push('Possible brand spoofing detected');
        }

        // === CHECK 5: Suspicious Paths ===
        const hasSuspiciousPath = PHISHING_RULES.suspiciousPaths.some(suspiciousPath => 
            pathname.includes(suspiciousPath)
        );
        
        if (hasSuspiciousPath) {
            score += 30;
            issues.push('Suspicious URL path detected');
        }

        // === CHECK 6: Suspicious TLDs ===
        const hasSuspiciousTld = PHISHING_RULES.suspiciousTlds.some(tld => 
            hostname.endsWith(tld)
        );
        
        if (hasSuspiciousTld) {
            score += 20;
            issues.push('Suspicious domain extension');
        }

        // === CHECK 7: URL Shorteners ===
        const isShortener = PHISHING_RULES.shorteners.some(shortener => 
            hostname.includes(shortener)
        );
        
        if (isShortener) {
            score += 15;
            issues.push('URL shortening service detected');
        }

        // === CHECK 8: Subdomain Analysis ===
        const subdomainCount = hostname.split('.').length - 2;
        if (subdomainCount > 2) {
            score += 10;
            issues.push('Multiple subdomains detected');
        }

        // === CHECK 9: HTTPS Check ===
        if (urlObj.protocol !== 'https:') {
            score += 15;
            issues.push('No HTTPS encryption (insecure connection)');
        }

        // === CHECK 10: Domain Age Simulation (Basic) ===
        // New domains are more suspicious for phishing
        const domainLength = hostname.replace(/\./g, '').length;
        if (domainLength > 20) {
            score += 5;
            issues.push('Long, complex domain name');
        }

        // === CALCULATE FINAL SCORE ===
        confidence = Math.min(score, 95);
        
        // === DETERMINE PREDICTION ===
        let prediction = 'Safe';
        if (score >= 70) {
            prediction = 'Phishing';
        } else if (score >= 40) {
            prediction = 'Suspicious';
        } else if (score >= 20) {
            prediction = 'Risky';
        }

        // Special case: If no issues but low confidence, mark as Unknown
        if (issues.length === 0 && score === 0) {
            prediction = 'Unknown';
            confidence = 50;
            issues.push('No clear indicators detected');
        }

        return {
            prediction: prediction,
            confidence: confidence,
            issues: issues.length > 0 ? issues : ['No obvious phishing indicators'],
            method: 'Enhanced Local Analysis'
        };
        
    } catch (error) {
        return {
            prediction: 'Error',
            confidence: 0,
            issues: ['Invalid URL format'],
            method: 'URL Parse Error'
        };
    }
}

// Display results
function displayResult(result) {
    const statusIndicator = document.getElementById('statusIndicator');
    const resultDetails = document.getElementById('resultDetails');
    
    console.log('Displaying result:', result);
    
    // Update confidence display
    const confidenceElement = document.getElementById('confidenceValue');
    if (confidenceElement) confidenceElement.textContent = `${result.confidence}%`;
    
    // Update risk level
    const riskElement = document.getElementById('riskLevel');
    if (riskElement) {
        riskElement.textContent = result.prediction;
        // Set colors based on risk level
        if (result.prediction === 'Phishing') {
            riskElement.style.color = '#e74c3c';
        } else if (result.prediction === 'Suspicious') {
            riskElement.style.color = '#f39c12';
        } else if (result.prediction === 'Risky') {
            riskElement.style.color = '#f1c40f';
        } else if (result.prediction === 'Safe') {
            riskElement.style.color = '#2ecc71';
        } else {
            riskElement.style.color = '#95a5a6';
        }
    }
    
    // Update detection method
    const detectionElement = document.getElementById('detectionMethod');
    if (detectionElement) detectionElement.textContent = result.method;
    
    // Update issues found
    const issuesElement = document.getElementById('issuesFound');
    if (issuesElement) {
        if (result.issues && result.issues.length > 0) {
            issuesElement.textContent = result.issues.join(', ');
            issuesElement.style.color = '#e74c3c';
        } else {
            issuesElement.textContent = 'No issues detected';
            issuesElement.style.color = '#2ecc71';
        }
    }
    
    // Set status based on prediction
    let statusClass = 'warning';
    let statusIcon = '⚠️';
    let statusText = `${result.prediction} (${result.confidence}% confidence)`;
    
    if (result.prediction === 'Phishing') {
        statusClass = 'danger';
        statusIcon = '❌';
    } else if (result.prediction === 'Suspicious') {
        statusClass = 'warning';
        statusIcon = '🚨';
    } else if (result.prediction === 'Risky') {
        statusClass = 'warning';
        statusIcon = '⚠️';
    } else if (result.prediction === 'Safe') {
        statusClass = 'safe';
        statusIcon = '✅';
    } else {
        statusClass = 'error';
        statusIcon = '❓';
    }
    
    statusIndicator.className = `status ${statusClass}`;
    statusIndicator.innerHTML = `${statusIcon} ${statusText}`;
    
    // Show result details
    resultDetails.style.display = 'block';
}

// Show detailed report
function showDetailedReport() {
    const currentUrl = document.getElementById('currentUrl').textContent;
    const riskLevel = document.getElementById('riskLevel').textContent;
    const confidence = document.getElementById('confidenceValue').textContent;
    const issues = document.getElementById('issuesFound').textContent;
    const method = document.getElementById('detectionMethod').textContent;
    
    const report = `
🛡️ PHISHING DETECTION REPORT

🔗 URL: ${currentUrl}
⚠️ Risk Level: ${riskLevel}
📊 Confidence: ${confidence}
🔍 Method: ${method}
📝 Issues Found: ${issues}

---- ANALYSIS DETAILS ----
• Domain name analysis
• URL path inspection  
• Security protocol check
• Brand spoofing detection
• Suspicious pattern matching

💡 RECOMMENDATION: ${
    riskLevel === 'Phishing' ? 'AVOID THIS SITE - High phishing risk!' :
    riskLevel === 'Suspicious' ? 'Proceed with caution - Verify legitimacy' :
    riskLevel === 'Risky' ? 'Be careful - Some suspicious elements' :
    riskLevel === 'Safe' ? 'This site appears legitimate' :
    'Unable to determine safety'
}

🔒 SAFETY TIP: Always verify URLs before entering personal information!
    `;
    
    alert(report);
}