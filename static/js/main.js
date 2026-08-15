// Main application functionality
class SheMartApp {
    constructor() {
        this.init();
        this.setupEventListeners();
    }

    init() {
        console.log('SheMart Application Initialized');
        this.trackPageView();
    }

    setupEventListeners() {
        // Smooth scrolling for navigation links
        document.querySelectorAll('a[href^="#"]').forEach(anchor => {
            anchor.addEventListener('click', (e) => {
                e.preventDefault();
                const target = document.querySelector(anchor.getAttribute('href'));
                if (target) {
                    target.scrollIntoView({
                        behavior: 'smooth',
                        block: 'start'
                    });
                }
            });
        });

        // Navigation menu toggle for mobile
        this.setupMobileNavigation();
    }

    setupMobileNavigation() {
        // Add mobile menu toggle if needed
        const header = document.querySelector('.header');
        if (window.innerWidth <= 768) {
            this.addMobileMenuToggle(header);
        }

        // Handle window resize
        window.addEventListener('resize', () => {
            if (window.innerWidth <= 768) {
                this.addMobileMenuToggle(header);
            } else {
                this.removeMobileMenuToggle(header);
            }
        });
    }

    addMobileMenuToggle(header) {
        if (header.querySelector('.mobile-menu-toggle')) return;

        const toggleButton = document.createElement('button');
        toggleButton.className = 'mobile-menu-toggle';
        toggleButton.innerHTML = '<i class="fas fa-bars"></i>';
        toggleButton.style.cssText = `
            display: block;
            background: none;
            border: none;
            color: white;
            font-size: 1.5rem;
            cursor: pointer;
            padding: 0.5rem;
        `;

        const container = header.querySelector('.container');
        container.appendChild(toggleButton);

        toggleButton.addEventListener('click', () => {
            const navMenu = header.querySelector('.nav-menu');
            const authButtons = header.querySelector('.auth-buttons');
            
            if (navMenu.style.display === 'block') {
                navMenu.style.display = 'none';
                authButtons.style.display = 'none';
                toggleButton.innerHTML = '<i class="fas fa-bars"></i>';
            } else {
                navMenu.style.display = 'block';
                authButtons.style.display = 'flex';
                toggleButton.innerHTML = '<i class="fas fa-times"></i>';
            }
        });
    }

    removeMobileMenuToggle(header) {
        const toggle = header.querySelector('.mobile-menu-toggle');
        if (toggle) {
            toggle.remove();
            // Reset navigation display
            const navMenu = header.querySelector('.nav-menu');
            const authButtons = header.querySelector('.auth-buttons');
            navMenu.style.display = '';
            authButtons.style.display = '';
        }
    }

    // Analytics and tracking
    trackPageView() {
        const pageData = {
            page: window.location.pathname,
            title: document.title,
            timestamp: new Date().toISOString(),
            userAgent: navigator.userAgent,
            screenSize: `${screen.width}x${screen.height}`,
            viewport: `${window.innerWidth}x${window.innerHeight}`,
            referrer: document.referrer
        };

        this.logAnalytics('page_view', pageData);
    }

    trackProductInteraction(productId, action) {
        this.logAnalytics('product_interaction', {
            productId,
            action, // 'view', 'click', 'add_to_cart', etc.
            timestamp: new Date().toISOString()
        });
    }

    trackSearchQuery(query, resultsCount) {
        this.logAnalytics('search', {
            query,
            resultsCount,
            timestamp: new Date().toISOString()
        });
    }

    async logAnalytics(event, data) {
        // Send analytics data to Flask backend
        const analyticsData = {
            action: event,
            data: data
        };

        try {
            await fetch('/api/analytics/log', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                },
                body: JSON.stringify(analyticsData)
            });
        } catch (error) {
            console.error('Analytics logging failed:', error);
        }

        console.log('Analytics Event:', analyticsData);
    }

    getSessionId() {
        let sessionId = sessionStorage.getItem('sessionId');
        if (!sessionId) {
            sessionId = 'session_' + Date.now() + '_' + Math.random().toString(36).substr(2, 9);
            sessionStorage.setItem('sessionId', sessionId);
        }
        return sessionId;
    }

    getCurrentUserId() {
        // This would return the actual user ID if logged in
        return localStorage.getItem('currentUserId') || 'anonymous';
    }

    // Utility functions
    formatCurrency(amount, currency = 'GBP') {
        return new Intl.NumberFormat('en-GB', {
            style: 'currency',
            currency: currency
        }).format(amount);
    }

    formatDate(date) {
        return new Intl.DateTimeFormat('en-US', {
            year: 'numeric',
            month: 'long',
            day: 'numeric'
        }).format(new Date(date));
    }

    showNotification(message, type = 'info') {
        const notification = document.createElement('div');
        notification.className = `notification notification-${type}`;
        notification.innerHTML = `
            <div class="notification-content">
                <span>${message}</span>
                <button class="notification-close" style="color: #D87093; opacity: 0.8;">
                    <i class="fas fa-times"></i>
                </button>
            </div>
        `;

        notification.style.cssText = `
            position: fixed;
            top: 20px;
            right: 20px;
            background: rgba(255, 240, 245, 0.5);
            color: #B8859A;
            padding: 1rem 1.5rem;
            border-radius: 12px;
            box-shadow: 0 4px 15px rgba(216, 112, 147, 0.15);
            z-index: 3000;
            animation: slideInRight 0.3s ease-out;
            border: 1px solid rgba(216, 112, 147, 0.3);
            backdrop-filter: blur(10px);
            -webkit-backdrop-filter: blur(10px);
            min-width: 400px;
            max-width: 550px;
            white-space: normal;
            word-wrap: break-word;
        `;

        document.body.appendChild(notification);

        // Auto remove after 5 seconds
        setTimeout(() => {
            this.removeNotification(notification);
        }, 5000);

        // Manual close
        notification.querySelector('.notification-close').addEventListener('click', () => {
            this.removeNotification(notification);
        });
    }

    getNotificationIcon(type) {
        const icons = {
            info: 'info-circle',
            success: 'check-circle',
            warning: 'exclamation-triangle',
            error: 'exclamation-circle'
        };
        return icons[type] || icons.info;
    }

    getNotificationColor(type) {
        const colors = {
            info: 'rgba(255, 240, 245, 0.95)',
            success: '#27ae60',
            warning: '#f39c12',
            error: 'rgba(255, 240, 245, 0.95)'
        };
        return colors[type] || colors.info;
    }

    removeNotification(notification) {
        notification.style.animation = 'slideOutRight 0.3s ease-out';
        setTimeout(() => {
            if (notification.parentNode) {
                notification.parentNode.removeChild(notification);
            }
        }, 300);
    }
}

// Initialize application when DOM is loaded
document.addEventListener('DOMContentLoaded', () => {
    window.sheMartApp = new SheMartApp();
});

// Add CSS animations for notifications
const style = document.createElement('style');
style.textContent = `
    @keyframes slideInRight {
        from {
            transform: translateX(100%);
            opacity: 0;
        }
        to {
            transform: translateX(0);
            opacity: 1;
        }
    }

    @keyframes slideOutRight {
        from {
            transform: translateX(0);
            opacity: 1;
        }
        to {
            transform: translateX(100%);
            opacity: 0;
        }
    }

    .notification {
        max-width: 350px;
    }

    .notification-content {
        display: flex;
        align-items: center;
        gap: 10px;
    }

    .notification-close {
        background: none;
        border: none;
        color: white;
        cursor: pointer;
        margin-left: auto;
        padding: 0;
    }

    .notification-close:hover {
        opacity: 0.8;
    }
`;
document.head.appendChild(style);

// Custom minimum length validation (shows "Too short!" and red border)

// Removed live validation for data-minlength fields. Validation now only happens on form submit in the registration page.