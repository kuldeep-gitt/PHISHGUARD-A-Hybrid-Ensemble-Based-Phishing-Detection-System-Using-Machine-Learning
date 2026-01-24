// Content script that runs on every page
console.log('Phishing Detector content script loaded on:', window.location.href);

// Simple warning for suspicious pages (you can enhance this later)
function checkPageForWarnings() {
    const suspiciousKeywords = [
        'paypal', 'login', 'password', 'verify', 'security', 'banking'
    ];
    
    const pageText = document.body.innerText.toLowerCase();
    const hasSuspiciousContent = suspiciousKeywords.some(keyword => 
        pageText.includes(keyword)
    );
    
    if (hasSuspiciousContent) {
        console.log('Page contains sensitive keywords - user should verify');
    }
}

// Run check after page loads
setTimeout(checkPageForWarnings, 2000);