(function() {
  'use strict';

  var TROTH_CONFIG = window.TrothConfig || {};
  var BASE_URL = TROTH_CONFIG.baseUrl || '/';
  var CLIENT_ID = TROTH_CONFIG.clientId || '';
  var REDIRECT_URI = TROTH_CONFIG.redirectUri || window.location.href.split('?')[0];

  function generateState() {
    var b = new Uint8Array(16);
    crypto.getRandomValues(b);
    return Array.from(b).map(function(v) { return v.toString(16).padStart(2, '0'); }).join('');
  }

  function generateCodeVerifier() {
    var b = new Uint8Array(32);
    crypto.getRandomValues(b);
    return base64url(b);
  }

  function base64url(buf) {
    var binary = '';
    for (var i = 0; i < buf.length; i++) {
      binary += String.fromCharCode(buf[i]);
    }
    return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  function sha256(verifier) {
    var enc = new TextEncoder();
    return crypto.subtle.digest('SHA-256', enc.encode(verifier));
  }

  function createButton() {
    var btn = document.createElement('button');
    btn.textContent = TROTH_CONFIG.buttonText || 'Verify with Troth';
    btn.className = TROTH_CONFIG.buttonClass || 'troth-verify-button';
    btn.style.cssText = TROTH_CONFIG.buttonStyle ||
      'padding:12px 24px;background:#2563eb;color:#fff;border:none;border-radius:6px;cursor:pointer;font-size:16px;';

    btn.addEventListener('click', function() {
      var state = generateState();
      var verifier = generateCodeVerifier();

      sha256(verifier).then(function(hash) {
        var challenge = base64url(new Uint8Array(hash));
        var params = new URLSearchParams({
          client_id: CLIENT_ID,
          redirect_uri: REDIRECT_URI,
          response_type: 'code',
          scope: TROTH_CONFIG.scope || 'openid',
          state: state,
          code_challenge: challenge,
          code_challenge_method: 'S256'
        });

        var authUrl = BASE_URL.replace(/\/+$/, '') + '/oauth/authorize?' + params.toString();
        sessionStorage.setItem('troth_code_verifier_' + state, verifier);
        sessionStorage.setItem('troth_state_' + state, state);

        if (TROTH_CONFIG.popup) {
          var popup = window.open(authUrl, 'troth-auth', 'width=600,height=700');
          var timer = setInterval(function() {
            try {
              if (popup.closed) {
                clearInterval(timer);
                return;
              }
              if (popup.location.href.indexOf(REDIRECT_URI) === 0) {
                var url = new URL(popup.location.href);
                var code = url.searchParams.get('code');
                var returnedState = url.searchParams.get('state');
                popup.close();
                clearInterval(timer);

                if (!code || returnedState !== state) {
                  if (TROTH_CONFIG.onError) TROTH_CONFIG.onError(new Error('auth_cancelled'));
                  return;
                }

                exchangeCode(code, verifier);
              }
            } catch(e) {}
          }, 500);
        } else {
          window.location.href = authUrl;
        }
      });
    });

    return btn;
  }

  function exchangeCode(code, verifier) {
    var params = new URLSearchParams({
      grant_type: 'authorization_code',
      client_id: CLIENT_ID,
      code: code,
      redirect_uri: REDIRECT_URI,
      code_verifier: verifier
    });

    fetch(BASE_URL.replace(/\/+$/, '') + '/oauth/token', {
      method: 'POST',
      headers: {'Content-Type': 'application/x-www-form-urlencoded'},
      body: params.toString()
    })
    .then(function(res) { return res.json(); })
    .then(function(data) {
      if (data.error) {
        if (TROTH_CONFIG.onError) TROTH_CONFIG.onError(new Error(data.error));
        return;
      }
      if (TROTH_CONFIG.onSuccess) TROTH_CONFIG.onSuccess(data);
    })
    .catch(function(err) {
      if (TROTH_CONFIG.onError) TROTH_CONFIG.onError(err);
    });
  }

  function init() {
    if (!CLIENT_ID) {
      console.error('Troth: clientId is required. Set window.TrothConfig.clientId');
      return;
    }

    var container = document.getElementById(TROTH_CONFIG.containerId || 'troth-button');
    if (container) {
      container.appendChild(createButton());
    }

    if (TROTH_CONFIG.auto) {
      var params = new URLSearchParams(window.location.search);
      var code = params.get('code');
      var state = params.get('state');
      if (code && state) {
        var savedVerifier = sessionStorage.getItem('troth_code_verifier_' + state);
        if (savedVerifier) {
          sessionStorage.removeItem('troth_code_verifier_' + state);
          sessionStorage.removeItem('troth_state_' + state);
          exchangeCode(code, savedVerifier);
        }
      }
    }
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
