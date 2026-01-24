// Enhanced Background Service
console.log('Phishing Detector background script loaded');

chrome.runtime.onInstalled.addListener(() => {
    console.log('Phishing Detector extension installed successfully');
});

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
    if (changeInfo.status === 'complete' && tab.url) {
        enhancedUrlCheck(tabId, tab.url);
    }
});

function enhancedUrlCheck(tabId, url) {
    try {
        if (url.startsWith('chrome://') || url.startsWith('about:') || url.startsWith('edge://')) {
            return;
        }

        const urlObj = new URL(url);
        const hostname = urlObj.hostname.toLowerCase();
        
        // Enhanced safety check
        const safeDomains = [
            'google.com', 'github.com', 'microsoft.com', 'paypal.com', 
            'facebook.com', 'youtube.com', 'amazon.com', 'wikipedia.org'
        ];
        
        const isSafe = safeDomains.some(domain => 
            hostname === domain || hostname.endsWith('.' + domain)
        );
        
        // Check for obvious phishing signs
        const isPhishing = hostname.includes('banking') && 
                          !hostname.includes('chase') && 
                          !hostname.includes('bankofamerica');
        
        let tooltip = 'Phishing Detector';
        
        if (isSafe) {
            tooltip = '✅ SAFE - Verified legitimate website';
        } else if (isPhishing) {
            tooltip = '❌ PHISHING - High risk detected!';
        } else {
            tooltip = '⚠️ UNVERIFIED - Proceed with caution';
        }
        
        chrome.action.setTitle({
            tabId: tabId,
            title: tooltip
        });
        
    } catch (error) {
        console.log('Background check error:', error);
    }
}