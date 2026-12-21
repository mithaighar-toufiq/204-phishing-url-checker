'use strict';
(function () {
  var BRANDS = [
    { name: 'Google', domains: ['google.com', 'google.co.in', 'gmail.com', 'youtube.com'] },
    { name: 'PayPal', domains: ['paypal.com'] },
    { name: 'Amazon', domains: ['amazon.com', 'amazon.in'] },
    { name: 'Apple', domains: ['apple.com', 'icloud.com'] },
    { name: 'Microsoft', domains: ['microsoft.com', 'live.com', 'outlook.com', 'office.com'] },
    { name: 'Facebook', domains: ['facebook.com', 'fb.com'] },
    { name: 'Instagram', domains: ['instagram.com'] },
    { name: 'WhatsApp', domains: ['whatsapp.com'] },
    { name: 'Netflix', domains: ['netflix.com'] },
    { name: 'SBI', domains: ['sbi.co.in', 'onlinesbi.sbi'] },
    { name: 'HDFC Bank', domains: ['hdfcbank.com'] },
    { name: 'ICICI Bank', domains: ['icicibank.com'] },
    { name: 'Paytm', domains: ['paytm.com'] },
    { name: 'PhonePe', domains: ['phonepe.com'] },
    { name: 'Flipkart', domains: ['flipkart.com'] },
    { name: 'LinkedIn', domains: ['linkedin.com'] },
    { name: 'GitHub', domains: ['github.com'] }
  ];
  var SHORTENERS = ['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly', 'rb.gy', 'cutt.ly', 'shorturl.at', 'rebrand.ly', 'bl.ink', 's.id'];
  var SUSPICIOUS_TLDS = ['xyz', 'top', 'click', 'loan', 'work', 'party', 'gq', 'tk', 'ml', 'cf', 'ga', 'buzz', 'rest', 'quest', 'cam', 'icu', 'monster', 'zip', 'mov'];
  var KEYWORDS = ['login', 'signin', 'sign-in', 'verify', 'verification', 'secure', 'security', 'update', 'confirm', 'account', 'banking', 'wallet', 'password', 'suspended', 'locked', 'unlock', 'prize', 'winner', 'free', 'gift', 'claim', 'refund', 'kyc', 'otp', 'urgent', 'alert', 'support', 'recover', 'billing'];
  var SECOND_LEVEL = ['co.in', 'com.au', 'co.uk', 'org.uk', 'com.br', 'co.jp', 'com.cn', 'co.nz', 'com.sg', 'co.za', 'net.in', 'org.in', 'firm.in', 'gen.in', 'ind.in'];

  function registrableDomain(host) {
    var labels = host.split('.').filter(Boolean);
    if (labels.length <= 2) return host;
    var lastTwo = labels.slice(-2).join('.');
    if (SECOND_LEVEL.indexOf(lastTwo) !== -1) return labels.slice(-3).join('.');
    return lastTwo;
  }

  function levenshtein(a, b) {
    var row = [];
    var i, j;
    for (j = 0; j <= b.length; j++) row[j] = j;
    for (i = 1; i <= a.length; i++) {
      var prev = row[0];
      row[0] = i;
      for (j = 1; j <= b.length; j++) {
        var tmp = row[j];
        row[j] = Math.min(row[j] + 1, row[j - 1] + 1, prev + (a[i - 1] === b[j - 1] ? 0 : 1));
        prev = tmp;
      }
    }
    return row[b.length];
  }

  function normalizeLookalike(s) {
    var map = { '0': 'o', '1': 'l', '3': 'e', '4': 'a', '5': 's', '7': 't', '8': 'b', '@': 'a' };
    return s.toLowerCase().split('').map(function (c) { return map[c] || c; }).join('').replace(/rn/g, 'm').replace(/vv/g, 'w');
  }

  function isIpHost(host) {
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) return true;
    if (/^\[.*\]$/.test(host)) return true; // IPv6 literal
    if (/^0x[0-9a-f]+$/i.test(host)) return true; // hex IP form
    if (/^\d+$/.test(host)) return true; // decimal IP form
    return false;
  }

  function analyzeUrl(rawInput) {
    var input = String(rawInput || '').trim();
    var result = {
      input: input, valid: false, error: '', score: 0, verdict: '', verdictText: '',
      flags: [], good: [], parts: {}, host: '', registrable: ''
    };
    if (!input) { result.error = 'Paste a URL first.'; return result; }
    if (/\s/.test(input)) { result.error = 'That contains spaces, so it is not a single valid URL. Check what you pasted.'; return result; }

    var hasScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(input);
    var toParse = hasScheme ? input : 'https://' + input;
    var url;
    try {
      url = new URL(toParse);
    } catch (e) {
      result.error = 'That could not be parsed as a URL. Check for missing or extra characters.';
      return result;
    }
    if (!url.hostname) { result.error = 'No host name found in that URL.'; return result; }

    result.valid = true;
    var host = url.hostname.toLowerCase();
    var registrable = registrableDomain(host);
    result.host = host;
    result.registrable = registrable;
    var labels = host.split('.').filter(Boolean);
    var sld = registrable.split('.')[0];
    var subdomain = host === registrable ? '' : host.slice(0, host.length - registrable.length - 1);
    var tld = labels[labels.length - 1] || '';
    result.parts = {
      'Scheme': url.protocol.replace(':', '') + (hasScheme ? '' : ' (assumed, none was pasted)'),
      'Real host': host,
      'Registered domain': registrable,
      'Subdomain': subdomain || '(none)',
      'Path': url.pathname || '/',
      'Query': url.search || '(none)'
    };

    function flag(id, points, title, detail) {
      result.flags.push({ id: id, points: points, title: title, detail: detail });
    }
    function good(text) { result.good.push(text); }

    // Scheme checks
    if (!hasScheme) flag('no-scheme', 5, 'No scheme pasted', 'The link had no http:// or https:// part, so the real scheme is unknown.');
    if (url.protocol === 'http:') flag('no-https', 15, 'Not HTTPS', 'Plain HTTP means anything you type, including passwords, can be read or changed in transit. Legitimate login and banking pages use HTTPS.');
    else if (url.protocol === 'https:') good('Uses HTTPS, so the connection itself is encrypted. (HTTPS alone does not prove the site is honest.)');
    if (['http:', 'https:'].indexOf(url.protocol) === -1) {
      flag('odd-scheme', 25, 'Unusual scheme: ' + url.protocol, 'Links in messages should be http or https. Other schemes can trigger apps or downloads.');
    }

    // @ trick / embedded credentials
    if (url.username || url.password) {
      flag('at-trick', 30, 'The @ trick (embedded credentials)',
        'Everything before the @ is a username, not the site. The real host is ' + host + ', whatever the text before the @ claims.');
    }

    // IP host
    if (isIpHost(host)) {
      flag('ip-host', 25, 'IP address instead of a domain name',
        'Real banks and brands use named domains. A raw IP address hides who owns the server and is a classic phishing pattern.');
    }

    // Punycode and homograph
    if (host.indexOf('xn--') !== -1) {
      flag('punycode', 25, 'Punycode domain (xn--)',
        'Punycode encodes lookalike international characters. Attackers use it to imitate brand names with letters from other alphabets that look identical.');
    }
    if (/[^\x00-\x7F]/.test(input)) {
      flag('unicode', 20, 'Non-English lookalike characters',
        'The link contains unicode characters. Some letters from other alphabets look exactly like English letters, which is how homograph attacks imitate brands.');
    }

    // Shorteners
    if (SHORTENERS.indexOf(registrable) !== -1) {
      flag('shortener', 15, 'URL shortener hides the destination',
        registrable + ' redirects elsewhere. You cannot see the real site until after you click, so treat shortened links in messages with suspicion.');
    }

    // Brand checks
    var officialBrand = null;
    BRANDS.forEach(function (brand) {
      brand.domains.forEach(function (d) {
        if (registrable === d || host === d || host.endsWith('.' + d)) officialBrand = brand;
      });
    });
    if (officialBrand) {
      good('The registered domain really belongs to ' + officialBrand.name + ' (' + registrable + ').');
    } else {
      BRANDS.forEach(function (brand) {
        var brandWord = brand.name.toLowerCase().replace(/[^a-z]/g, '');
        var officialSlds = brand.domains.map(function (d) { return d.split('.')[0]; });
        // brand in subdomain
        if (subdomain && normalizeLookalike(subdomain).replace(/[^a-z]/g, '').indexOf(brandWord) !== -1) {
          flag('brand-subdomain', 30, brand.name + ' appears in the subdomain, not the real domain',
            'The registered domain is ' + registrable + '. Anyone can put "' + brandWord + '" in a subdomain of a domain they own. Read domains from the right.');
          return;
        }
        // brand inside the registered name
        var sldNorm = normalizeLookalike(sld);
        if (sldNorm.indexOf(brandWord) !== -1 && officialSlds.indexOf(sld) === -1) {
          flag('brand-in-domain', 25, 'Imitates ' + brand.name + ' inside the domain name',
            '"' + sld + '" contains the brand name but is not an official ' + brand.name + ' domain. Official: ' + brand.domains.join(', ') + '.');
          return;
        }
        // typosquat: close edit distance to an official name
        officialSlds.forEach(function (official) {
          if (official.length < 4 || sld === official) return;
          var dist = levenshtein(sldNorm, official);
          var distRaw = levenshtein(sld, official);
          if ((dist >= 1 && dist <= 2) || (distRaw >= 1 && distRaw <= 2 && sld.length >= 4)) {
            flag('typosquat', 25, 'Lookalike spelling of ' + brand.name,
              '"' + sld + '" is only ' + Math.min(dist === 0 ? 9 : dist, distRaw) + ' character change(s) away from the real "' + official + '". Typosquatting relies on you not noticing.');
          }
        });
      });
    }

    // Structure checks
    var subLabels = subdomain ? subdomain.split('.').length : 0;
    if (subLabels >= 3) {
      flag('many-subdomains', 10, 'Very deep subdomain chain',
        subLabels + ' subdomain levels push the real domain far to the right, where people stop reading.');
    }
    var hyphens = (sld.match(/-/g) || []).length;
    if (hyphens >= 2) {
      flag('hyphens', 10, 'Many hyphens in the domain',
        'Domains like secure-bank-login-verify are cheap to register and typical of phishing kits. Real brands rarely need ' + hyphens + ' hyphens.');
    }
    var digits = (sld.match(/\d/g) || []).length;
    if (digits >= 3 && !isIpHost(host)) {
      flag('digits', 8, 'Many digits in the domain name',
        'Random digits suggest an automatically generated throwaway domain.');
    }
    if (SUSPICIOUS_TLDS.indexOf(tld) !== -1) {
      flag('tld', 10, 'Cheap, abuse-prone domain ending (.' + tld + ')',
        'Endings like .' + tld + ' are sold very cheaply and appear in a large share of phishing. Not proof on its own, but a warning sign with other flags.');
    }
    if (input.length > 75) {
      flag('long', 8, 'Unusually long URL (' + input.length + ' characters)',
        'Extra length is often padding to push the real domain out of sight on a phone screen.');
    }
    if (url.port && !((url.protocol === 'https:' && url.port === '443') || (url.protocol === 'http:' && url.port === '80'))) {
      flag('port', 12, 'Non-standard port ' + url.port,
        'Normal websites use the default port. A custom port often means a hastily set up server.');
    }
    if (/%[0-9a-fA-F]{2}/.test(host) || /%40|%2f|%5c/i.test(input)) {
      flag('encoding', 12, 'Encoded characters hiding parts of the link',
        'Percent-encoding can disguise @, slashes or letters so the link reads differently from where it goes.');
    }
    if (/\.(exe|apk|scr|bat|msi|dmg|jar)(\?|#|$)/i.test(url.pathname)) {
      flag('download', 20, 'Link points to a program download',
        'The path ends in an executable file type. Installing programs from message links is how phones and computers get infected.');
    }

    // Keyword bait
    var haystack = (host + url.pathname).toLowerCase();
    var foundKeywords = KEYWORDS.filter(function (k) { return haystack.indexOf(k) !== -1; });
    if (foundKeywords.length && !officialBrand) {
      var points = Math.min(18, 6 + foundKeywords.length * 4);
      flag('keywords', points, 'Urgency / bait words: ' + foundKeywords.slice(0, 5).join(', '),
        'Words like verify, secure, suspended and prize pressure you to act before thinking. They are common in phishing links.');
    }

    if (url.protocol === 'https:' && !result.flags.length) {
      good('No red flags found in the link structure.');
    }
    if (!subdomain && !isIpHost(host)) good('Simple domain with no misleading subdomain.');
    if (input.length <= 75) good('Normal link length.');

    var score = result.flags.reduce(function (sum, f) { return sum + f.points; }, 0);
    result.score = Math.min(100, score);
    if (result.score >= 50) {
      result.verdict = 'High risk - likely phishing';
      result.verdictText = 'Do not open this link and do not enter any details. If it claims to be your bank or a brand, contact them through the official app or the number on your card.';
    } else if (result.score >= 25) {
      result.verdict = 'Suspicious - be careful';
      result.verdictText = 'Several warning signs. Do not log in through this link. Reach the service through its official app or by typing the address yourself.';
    } else if (result.score >= 10) {
      result.verdict = 'Some caution needed';
      result.verdictText = 'A minor warning sign or two. Check the registered domain carefully before entering anything sensitive.';
    } else {
      result.verdict = 'Low risk by structure';
      result.verdictText = 'No structural red flags found. This is not a guarantee: a clean-looking link can still lead to a dishonest page, so stay alert.';
    }
    return result;
  }

  // ---------- UI ----------
  function $(id) { return document.getElementById(id); }
  var ICON_BAD = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3 L22 20 H2 Z" fill="none" stroke="#b3261e" stroke-width="2" stroke-linejoin="round"/><path d="M12 10 V14" stroke="#b3261e" stroke-width="2.4" stroke-linecap="round"/><circle cx="12" cy="17" r="1.3" fill="#b3261e"/></svg>';
  var ICON_OK = '<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="10" fill="none" stroke="#2e9e5b" stroke-width="2"/><path d="M8 12.5 L11 15.5 L16.5 9" fill="none" stroke="#2e9e5b" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"/></svg>';

  function render(result) {
    $('urlError').textContent = result.error || '';
    var box = $('result');
    if (!result.valid) { box.hidden = true; return; }
    box.hidden = false;
    $('scoreNum').textContent = String(result.score);
    var color = result.score >= 50 ? '#b3261e' : result.score >= 25 ? '#e07b39' : result.score >= 10 ? '#d9a514' : '#2e9e5b';
    $('scoreNum').style.color = color;
    $('verdictLabel').textContent = result.verdict;
    $('verdictLabel').style.color = color;
    $('verdictText').textContent = result.verdictText;
    $('realHost').textContent = result.host;
    var bar = $('riskBar');
    bar.style.width = result.score + '%';
    bar.style.background = color;
    $('riskMeterWrap').setAttribute('aria-valuenow', String(result.score));

    var flagList = $('flagList');
    flagList.textContent = '';
    if (!result.flags.length) {
      flagList.appendChild(flagItem(ICON_OK, 'No red flags found.', 'The structure of this link looks normal. That alone does not prove the page is honest.', ''));
    } else {
      result.flags.slice().sort(function (a, b) { return b.points - a.points; }).forEach(function (f) {
        flagList.appendChild(flagItem(ICON_BAD, f.title, f.detail, '+' + f.points));
      });
    }
    var goodList = $('goodList');
    goodList.textContent = '';
    if (!result.good.length) {
      goodList.appendChild(flagItem(ICON_BAD, 'No good signs found.', 'Nothing about this link structure looks reassuring.', ''));
    } else {
      result.good.forEach(function (g) { goodList.appendChild(flagItem(ICON_OK, g, '', '')); });
    }

    var body = $('partsBody');
    body.textContent = '';
    Object.keys(result.parts).forEach(function (key) {
      var tr = document.createElement('tr');
      var th = document.createElement('th');
      th.textContent = key;
      var td = document.createElement('td');
      td.textContent = result.parts[key];
      tr.appendChild(th);
      tr.appendChild(td);
      body.appendChild(tr);
    });
  }

  function flagItem(icon, title, detail, points) {
    var li = document.createElement('li');
    var iconSpan = document.createElement('span');
    iconSpan.innerHTML = icon;
    var textSpan = document.createElement('span');
    var strong = document.createElement('strong');
    strong.textContent = title;
    textSpan.appendChild(strong);
    if (detail) {
      textSpan.appendChild(document.createElement('br'));
      var detailSpan = document.createElement('span');
      detailSpan.textContent = detail;
      textSpan.appendChild(detailSpan);
    }
    li.appendChild(iconSpan);
    li.appendChild(textSpan);
    if (points) {
      var p = document.createElement('span');
      p.className = 'flag-points';
      p.textContent = points;
      li.appendChild(p);
    }
    return li;
  }

  function runCheck() { render(analyzeUrl($('urlInput').value)); }

  function init() {
    $('checkBtn').addEventListener('click', runCheck);
    $('urlInput').addEventListener('keydown', function (ev) {
      if (ev.key === 'Enter') runCheck();
    });
    Array.prototype.forEach.call(document.querySelectorAll('.sample'), function (btn) {
      btn.addEventListener('click', function () {
        $('urlInput').value = btn.getAttribute('data-url');
        runCheck();
      });
    });
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();

  window.PHISHCHECK = { analyzeUrl: analyzeUrl, levenshtein: levenshtein, registrableDomain: registrableDomain };
})();
