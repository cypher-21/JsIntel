// Sample JavaScript file with planted security findings for testing
// This file simulates a realistic web application bundle

(function () {
    'use strict';

    // === Configuration ===
    var config = {
        apiBaseUrl: 'https://api.example.com/v2',
        adminPanel: '/api/admin/dashboard',
        stagingUrl: 'https://staging.example.com/api/v1/users',
        internalApi: 'https://internal.corp.example.com/graphql',
        debug: true,
        testMode: true,
        featureFlags: {
            newCheckout: true,
            betaFeature: false
        }
    };

    // === Hardcoded Credentials (intentional for testing) ===
    var API_KEY = "AKIA1234567890ABCDEF";
    var SECRET_TOKEN = "sk_live_4eC39HqLyjWDarjtT1zdp7dc";
    var jwtToken = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";
    var dbConnection = "mongodb://admin:password123@db.internal.example.com:27017/prod";
    var password = "SuperSecretPassword123!";

    // === API Endpoints ===
    function loadUserData(userId) {
        fetch('/api/v2/users/' + userId + '/profile')
            .then(function (res) { return res.json(); })
            .then(function (data) {
                console.log('token', data.auth_token);
            });
    }

    function updateSettings() {
        fetch('/api/admin/settings', {
            method: 'POST',
            headers: {
                'Authorization': 'Bearer eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoiYWRtaW4ifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c',
                'Content-Type': 'application/json'
            }
        });
    }

    // === Dangerous DOM Operations ===
    function renderContent(userInput) {
        document.getElementById('output').innerHTML = userInput;
        document.write('<div>' + userInput + '</div>');
        eval('var result = ' + userInput);
        setTimeout("processData('" + userInput + "')", 100);
    }

    // === Prototype Pollution ===
    function merge(target, source) {
        for (var key in source) {
            if (key === '__proto__') continue; // incomplete fix
            target[key] = source[key];
        }
    }

    // === WebSocket Usage ===
    var ws = new WebSocket('wss://realtime.example.com/events');
    var debugWs = new WebSocket('ws://localhost:8080/debug');

    ws.onmessage = function (event) {
        var data = JSON.parse(event.data);
        document.getElementById('live').innerHTML = data.html;
    };

    // === GraphQL ===
    var GQL_ENDPOINT = '/graphql';

    function fetchUsers() {
        var query = 'query GetUsers { users { id email role isAdmin permissions } }';
        fetch(GQL_ENDPOINT, {
            method: 'POST',
            body: JSON.stringify({ query: query })
        });
    }

    function updateUser() {
        var mutation = 'mutation UpdateRole { updateUserRole(userId: $id, role: "admin") { success } }';
        fetch('/graphql', {
            method: 'POST',
            body: JSON.stringify({ query: mutation })
        });
    }

    // Introspection
    var introspection = '{ __schema { types { name } } }';

    // === Role / Permission Checks ===
    function checkAccess(user) {
        if (user.isAdmin || user.role === 'superuser') {
            return true;
        }
        if (user.permissions.includes('admin_role')) {
            return true;
        }
        return false;
    }

    // === Feature Flags ===
    if (config.featureFlags.newCheckout) {
        // A/B test for new checkout flow
        var experiment = 'checkout_v2';
        var isEnabled = true;
    }

    // === CORS Configuration ===
    var corsConfig = {
        'Access-Control-Allow-Origin': '*',
        withCredentials: true
    };

    // === Business Logic Hints ===
    function applyDiscount(price, coupon) {
        if (coupon === 'BYPASS_PAYMENT') {
            return 0;
        }
        var discount = price * 0.1;
        return price - discount;
    }

    // === Source Map Reference ===
    //# sourceMappingURL=app.js.map

    // === Environment Variables ===
    var apiUrl = process.env.API_URL;
    var nodeEnv = process.env.NODE_ENV;

    // === Developer Comments ===
    // TODO: Fix authentication bypass in admin panel
    // FIXME: Remove hardcoded credentials before production
    // HACK: Temporary workaround for CORS issue
    // SECURITY: This endpoint needs rate limiting

    // === postMessage without origin check ===
    window.addEventListener('message', function (event) {
        // No origin validation!
        var data = event.data;
        eval(data.code);
    });

    window.parent.postMessage({ type: 'ready' }, '*');

    // === Socket.io ===
    var socket = io('https://socket.example.com');
    socket.on('connect', function () {
        socket.emit('join', { room: 'admin' });
    });

    // === More URLs ===
    var routes = {
        login: '/api/auth/login',
        register: '/api/auth/register',
        resetPassword: '/api/auth/reset-password',
        profile: '/api/users/profile',
        billing: '/api/billing/checkout',
        webhook: '/api/webhook/stripe',
        upload: '/api/upload/avatar',
        exportData: '/api/export/users',
        internalHealth: 'http://localhost:3000/health',
        redirectUrl: '/api/redirect?url=',
        oauthCallback: '/api/oauth/callback'
    };

    // Staging / Dev URLs
    var devApi = 'https://dev.api.example.com/v1';
    var qaEnv = 'https://qa.testing.example.com/api';

    // .env reference
    var envFile = '.env.local';
    var prodEnv = '.env.production';

})();
