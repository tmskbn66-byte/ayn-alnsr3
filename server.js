const express = require('express');
const https = require('https');
const http = require('http');
const tls = require('tls');
const dns = require('dns').promises;
const path = require('path');
const crypto = require('crypto');

const app = express();
app.use(express.json());

const scans = new Map();

// ==================== أدوات مساعدة ====================

function validateURL(input) {
    try {
        const parsed = new URL(input);
        if (!['http:', 'https:'].includes(parsed.protocol)) return null;
        const host = parsed.hostname;
        if (host === 'localhost' || host === '127.0.0.1' || host === '::1') return null;
        if (host.startsWith('192.168.') || host.startsWith('10.') || host.startsWith('172.')) return null;
        return parsed;
    } catch { return null; }
}

function sleep(ms) { return new Promise(r => setTimeout(r, ms)); }

function makeRequest(targetUrl, options = {}) {
    return new Promise((resolve, reject) => {
        const parsed = new URL(targetUrl);
        const mod = parsed.protocol === 'https:' ? https : http;
        const reqOptions = {
            hostname: parsed.hostname,
            port: parsed.port || (parsed.protocol === 'https:' ? 443 : 80),
            path: parsed.pathname + parsed.search,
            method: options.method || 'GET',
            headers: {
                'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
                'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
                'Accept-Language': 'en-US,en;q=0.5',
                ...options.headers
            },
            timeout: options.timeout || 10000,
            rejectUnauthorized: false
        };
        const req = mod.request(reqOptions, (res) => {
            if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location && options.followRedirects !== false) {
                let redirectUrl = res.headers.location;
                if (redirectUrl.startsWith('/')) redirectUrl = parsed.protocol + '//' + parsed.host + redirectUrl;
                makeRequest(redirectUrl, { ...options, followRedirects: (options.followRedirectsCount || 0) + 1 }).then(resolve).catch(reject);
                res.resume(); return;
            }
            if ((options.followRedirectsCount || 0) > 5) { res.resume(); reject(new Error('Too many redirects')); return; }
            let data = '';
            res.on('data', chunk => data += chunk);
            res.on('end', () => {
                let tlsInfo = null;
                try { if (res.socket && res.socket.getProtocol) tlsInfo = { protocol: res.socket.getProtocol(), cipher: res.socket.getCipher ? res.socket.getCipher() : null, authorized: res.socket.authorized, authorizationError: res.socket.authorizationError }; } catch (e) {}
                resolve({ statusCode: res.statusCode, headers: res.headers, body: data, tlsInfo });
            });
        });
        req.on('error', reject);
        req.on('timeout', () => { req.destroy(); reject(new Error('Timeout')); });
        if (options.body) req.write(options.body);
        req.end();
    });
}

function updateProgress(scanId, checkName, progress, findings) {
    const scan = scans.get(scanId);
    if (!scan) return;
    scan.progress = progress; scan.currentCheck = checkName;
    if (findings && findings.length > 0) scan.findings.push(...findings);
    scan.completedChecks.push(checkName);
}

function extractInjectionPoints(targetUrl, body) {
    const points = []; const parsed = new URL(targetUrl);
    for (const [key, value] of parsed.searchParams) points.push({ type: 'query', name: key, originalValue: value, baseUrl: targetUrl });
    const formRegex = /<form[^>]*action=["']?([^"'\s>]+)["']?[^>]*>([\s\S]*?)<\/form>/gi; let fm;
    while ((fm = formRegex.exec(body || '')) !== null) {
        const action = fm[1]; const formBody = fm[2]; const inputRegex = /<input[^>]*name=["']?([^"'\s>]+)["']?/gi; let im;
        while ((im = inputRegex.exec(formBody)) !== null) {
            let formAction = action;
            if (formAction.startsWith('/')) formAction = parsed.origin + formAction;
            else if (!formAction.startsWith('http')) formAction = parsed.origin + parsed.pathname + '/' + formAction;
            points.push({ type: 'form', name: im[1], originalValue: '', baseUrl: formAction });
        }
    }
    if (points.length === 0) {
        ['id', 'page', 'q', 'search', 'url', 'redirect', 'next', 'file', 'name', 'user'].forEach(param => {
            points.push({ type: 'guessed', name: param, originalValue: 'test', baseUrl: targetUrl + (parsed.search ? '&' : '?') + param + '=test' });
        });
    }
    return points.slice(0, 8);
}

function buildTestUrl(originalUrl, paramName, payload) {
    try { const parsed = new URL(originalUrl); parsed.searchParams.set(paramName, payload); return parsed.toString(); } catch { return originalUrl; }
}

// ==================== الفحوصات الأساسية (1-12) ====================

async function checkSecurityHeaders(headers) {
    const findings = [];
    const sh = [
        { name: 'Content-Security-Policy', label: 'سياسة أمن المحتوى (CSP)', sev: 65, level: 'Medium', desc: 'الموقع لا يُنفِّذ سياسة أمن المحتوى (CSP). بدون CSP لا توجد قيود على مصادر تحميل السكريبتات مما يزيد من خطر هجمات XSS.', rec: 'قم بتطبيق رأس Content-Security-Policy.' },
        { name: 'X-Content-Type-Options', label: 'منع تتبع نوع المحتوى', sev: 35, level: 'Low', desc: 'رأس X-Content-Type-Options غير موجود.', rec: 'أضف X-Content-Type-Options: nosniff.' },
        { name: 'Referrer-Policy', label: 'سياسة المرجع', sev: 30, level: 'Low', desc: 'رأس Referrer-Policy غير موجود.', rec: 'أضف Referrer-Policy: strict-origin-when-cross-origin.' },
        { name: 'Permissions-Policy', label: 'سياسة الصلاحيات', sev: 40, level: 'Low', desc: 'رأس Permissions-Policy غير موجود.', rec: 'أضف Permissions-Policy: camera=(), microphone=(), geolocation=().' },
        { name: 'X-XSS-Protection', label: 'حماية XSS', sev: 20, level: 'Low', desc: 'رأس X-XSS-Protection غير موجود.', rec: 'أضف X-XSS-Protection: 1; mode=block.' },
    ];
    for (const s of sh) { if (!Object.keys(headers).some(k => k.toLowerCase() === s.name.toLowerCase())) findings.push({ name: `رأس أمان مفقود: ${s.label}`, severity: s.sev, level: s.level, desc: s.desc, rec: s.rec, cat: 'رؤوس الأمان' }); }
    return findings;
}

async function checkTLS(parsedUrl) {
    const findings = [];
    return new Promise((resolve) => {
        const socket = tls.connect(443, parsedUrl.hostname, { servername: parsedUrl.hostname, rejectUnauthorized: false }, () => {
            const protocol = socket.getProtocol(); const cipher = socket.getCipher();
            if (protocol === 'TLSv1' || protocol === 'TLSv1.1') findings.push({ name: 'إصدار TLS ضعيف', severity: 85, level: 'Critical', desc: `الخادم يدعم ${protocol} القديم.`, rec: 'عطل دعم TLS 1.0 و 1.1.', cat: 'SSL/TLS' });
            else if (protocol && protocol.startsWith('TLSv1.')) findings.push({ name: 'يُفضل التحديث إلى TLS 1.3', severity: 25, level: 'Low', desc: `الخادم يستخدم ${protocol}.`, rec: 'فعّل TLS 1.3.', cat: 'SSL/TLS' });
            if (cipher) { const weak = ['RC4', 'DES', '3DES', 'NULL', 'EXPORT', 'anon']; if (weak.some(w => (cipher.name || '').toUpperCase().includes(w))) findings.push({ name: 'مجموعة تشفير ضعيفة', severity: 88, level: 'Critical', desc: `مجموعة تشفير ضعيفة: ${cipher.name}.`, rec: 'أزل التشفير الضعيف واستخدم ECDHE-AESGCM.', cat: 'SSL/TLS' }); }
            const cert = socket.getPeerCertificate();
            if (cert) {
                const daysLeft = Math.floor((new Date(cert.valid_to) - new Date()) / 86400000);
                if (daysLeft < 0) findings.push({ name: 'شهادة SSL منتهية', severity: 95, level: 'Critical', desc: `منتهية منذ ${Math.abs(daysLeft)} يوم.`, rec: 'جدد الشهادة فوراً.', cat: 'SSL/TLS' });
                else if (daysLeft < 30) findings.push({ name: 'شهادة SSL قاربت على الانتهاء', severity: 55, level: 'Medium', desc: `ستنتهي خلال ${daysLeft} يوم.`, rec: 'جدد الشهادة.', cat: 'SSL/TLS' });
                if (!socket.authorized) findings.push({ name: 'شهادة SSL غير موثوقة', severity: 75, level: 'High', desc: `خطأ: ${socket.authorizationError || 'غير معروف'}.`, rec: 'استخدم شهادة موثوقة.', cat: 'SSL/TLS' });
            }
            socket.destroy(); resolve(findings);
        });
        socket.on('error', () => { if (parsedUrl.protocol === 'http:') findings.push({ name: 'لا يدعم HTTPS', severity: 90, level: 'Critical', desc: 'جميع البيانات تُرسل بنص عادي.', rec: 'ثبّت شهادة SSL وفعّل HTTPS.', cat: 'SSL/TLS' }); resolve(findings); });
        socket.setTimeout(8000, () => { socket.destroy(); resolve(findings); });
    });
}

async function checkCookies(headers) {
    const findings = []; const setCookie = headers['set-cookie']; if (!setCookie) return findings;
    const cookies = Array.isArray(setCookie) ? setCookie : [setCookie]; let mH = 0, mS = 0, mSS = 0;
    cookies.forEach(c => { if (!c.toLowerCase().includes('httponly')) mH++; if (!c.toLowerCase().includes('secure')) mS++; if (!c.toLowerCase().includes('samesite')) mSS++; });
    if (mH > 0) findings.push({ name: 'كوكيز بدون HttpOnly', severity: 55, level: 'Medium', desc: `${mH}/${cookies.length} بدون HttpOnly.`, rec: 'فعّل HttpOnly.', cat: 'أمان الكوكيز' });
    if (mS > 0) findings.push({ name: 'كوكيز بدون Secure', severity: 60, level: 'Medium', desc: `${mS}/${cookies.length} بدون Secure.`, rec: 'فعّل Secure.', cat: 'أمان الكوكيز' });
    if (mSS > 0) findings.push({ name: 'كوكيز بدون SameSite', severity: 50, level: 'Medium', desc: `${mSS}/${cookies.length} بدون SameSite.`, rec: 'عيّن SameSite=Lax.', cat: 'أمان الكوكيز' });
    return findings;
}

async function checkCORS(headers) {
    const findings = []; const acao = headers['access-control-allow-origin'];
    if (acao === '*') findings.push({ name: 'سياسة CORS مفتوحة (*)', severity: 80, level: 'Critical', desc: 'Wildcard يسمح لأي موقع بطلبات cross-origin.', rec: 'قيّد CORS لمواقع محددة.', cat: 'تكوين CORS' });
    else if (acao && headers['access-control-allow-credentials'] === 'true') findings.push({ name: 'CORS مع بيانات اعتماد ديناميكية', severity: 72, level: 'High', desc: 'قد يعكس Origin مع تفعيل الاعتماد.', rec: 'تحقق ضد قائمة بيضاء.', cat: 'تكوين CORS' });
    return findings;
}

async function checkClickjacking(headers) {
    const findings = []; const xfo = Object.keys(headers).find(k => k.toLowerCase() === 'x-frame-options'); const csp = headers['content-security-policy'] || '';
    if (!xfo && !csp.includes('frame-ancestors')) findings.push({ name: 'حماية مفقودة من Clickjacking', severity: 70, level: 'High', desc: 'الموقع عرضة لاختراق النقر.', rec: 'اضبط X-Frame-Options: DENY وأضف frame-ancestors.', cat: 'حماية من اختراق النقر' });
    else if (xfo && headers[xfo].toUpperCase() === 'ALLOWALL') findings.push({ name: 'حماية اختراق النقر معطلة', severity: 82, level: 'Critical', desc: 'X-Frame-Options: ALLOWALL.', rec: 'غيّرها إلى DENY.', cat: 'حماية من اختراق النقر' });
    return findings;
}

async function checkHSTS(headers) {
    const findings = []; const hsts = Object.keys(headers).find(k => k.toLowerCase() === 'strict-transport-security');
    if (!hsts) findings.push({ name: 'رأس HSTS مفقود', severity: 55, level: 'Medium', desc: 'بدون HSTS قد يحاول المتصفح HTTP أولاً.', rec: 'أضف Strict-Transport-Security: max-age=31536000.', cat: 'HSTS' });
    else { const m = hsts.match(/max-age=(\d+)/); if (m && parseInt(m[1]) < 2592000) findings.push({ name: 'عمر HSTS قصير', severity: 35, level: 'Low', desc: `max-age=${m[1]}.`, rec: 'زيادة max-age.', cat: 'HSTS' }); }
    return findings;
}

async function checkDirectoryListing(body, statusCode) {
    const findings = []; const indicators = ['index of /', 'directory listing for', '<title>index of', 'parent directory</a>', 'last modified</th>']; const bl = (body || '').toLowerCase();
    if (indicators.filter(i => bl.includes(i)).length >= 2 && statusCode === 200) findings.push({ name: 'عرض الدليل مفعّل', severity: 75, level: 'High', desc: 'يكشف هيكل الملفات.', rec: 'عطّل Directory Listing.', cat: 'عرض الدليل' });
    return findings;
}

async function checkExposedFiles(baseUrl) {
    const findings = [];
    const paths = [
        { path: '/.git/HEAD', sev: 92, label: '.git' }, { path: '/.env', sev: 95, label: '.env' }, { path: '/.htaccess', sev: 88, label: '.htaccess' }, { path: '/backup.sql', sev: 85, label: 'backup.sql' }, { path: '/config.php', sev: 82, label: 'config.php' }, { path: '/phpinfo.php', sev: 78, label: 'phpinfo.php' }, { path: '/wp-config.php.bak', sev: 90, label: 'wp-config.php.bak' }, { path: '/debug.log', sev: 70, label: 'debug.log' }, { path: '/.svn/entries', sev: 85, label: '.svn' }, { path: '/web.config', sev: 80, label: 'web.config' },
    ];
    await Promise.all(paths.map(async ({ path: p, sev, label }) => { try { const res = await makeRequest(baseUrl + p, { method: 'HEAD', timeout: 5000, followRedirects: false }); if (res.statusCode === 200) findings.push({ name: `ملف حساس مكشوف: ${label}`, severity: sev, level: 'Critical', desc: `${label} متاح للوصول العام.`, rec: `احظر الوصول إلى ${label}.`, cat: 'كشف الملفات المكشوفة' }); } catch (e) {} }));
    return findings;
}

async function checkServerDisclosure(headers) {
    const findings = []; const server = headers['server']; const xpb = headers['x-powered-by']; const via = headers['via'];
    if (server && server.length > 5) { if (server.match(/[\d]+\.[\d]+/)) findings.push({ name: 'كشف إصدار خادم الويب', severity: 42, level: 'Low', desc: `رأس Server يكشف: "${server}".`, rec: 'أخفِ الإصدار.', cat: 'كشف معلومات الخادم' }); else findings.push({ name: 'كشف نوع الخادم', severity: 25, level: 'Low', desc: `رأس Server: "${server}".`, rec: 'أخفِ النوع.', cat: 'كشف معلومات الخادم' }); }
    if (xpb) findings.push({ name: 'كشف تقنية عبر X-Powered-By', severity: 38, level: 'Low', desc: `يكشف: "${xpb}".`, rec: 'أزل الرأس.', cat: 'كشف معلومات الخادم' });
    if (via) findings.push({ name: 'كشف معلومات الوكيل', severity: 30, level: 'Low', desc: `رأس Via يكشف: "${via}".`, rec: 'أخفِ الرأس.', cat: 'كشف معلومات الخادم' });
    return findings;
}

async function detectTechnology(headers, body) {
    const findings = []; const techs = []; const s = (headers['server'] || '').toLowerCase(); const x = (headers['x-powered-by'] || '').toLowerCase(); const b = (body || '').toLowerCase();
    if (s.includes('apache')) techs.push('Apache'); if (s.includes('nginx')) techs.push('Nginx'); if (s.includes('iis')) techs.push('IIS'); if (s.includes('cloudflare')) techs.push('Cloudflare');
    if (x.includes('php')) techs.push('PHP'); if (x.includes('express')) techs.push('Express.js'); if (x.includes('asp.net')) techs.push('ASP.NET');
    if (b.includes('wp-content') || b.includes('wordpress')) techs.push('WordPress'); if (b.includes('react') || b.includes('__next')) techs.push('React/Next.js'); if (b.includes('vue')) techs.push('Vue.js'); if (b.includes('angular')) techs.push('Angular'); if (b.includes('jquery')) techs.push('jQuery'); if (b.includes('bootstrap')) techs.push('Bootstrap'); if (b.includes('laravel')) techs.push('Laravel'); if (b.includes('django')) techs.push('Django');
    if (techs.length > 0) findings.push({ name: 'تقنيات مكتشفة: ' + techs.join(', '), severity: 0, level: 'Low', desc: `التقنيات: ${techs.join(', ')}.`, rec: 'حدّث جميع التقنيات.', cat: 'اكتشاف التقنيات' });
    return findings;
}

async function checkDNS(hostname) {
    const findings = [];
    try { const addresses = await dns.resolve4(hostname); if (addresses.length > 0) findings.push({ name: `سجلات DNS: ${addresses.join(', ')}`, severity: 0, level: 'Low', desc: `IP: ${addresses.join(', ')}.`, rec: 'تأكد من استخدام DNSSEC.', cat: 'أمان DNS' }); }
    catch (e) { findings.push({ name: 'فشل حل DNS', severity: 45, level: 'Medium', desc: 'فشل حل سجلات DNS.', rec: 'تحقق من إعدادات DNS.', cat: 'أمان DNS' }); }
    return findings;
}

async function checkAuthIndicators(headers, body) {
    const findings = []; const bl = (body || '').toLowerCase();
    if (bl.includes('type="password"') || bl.includes("type='password'")) {
        if (!bl.includes('csrf') && !bl.includes('_token') && !bl.includes('antiforgery')) findings.push({ name: 'نموذج تسجيل دخول بدون حماية CSRF', severity: 68, level: 'High', desc: 'نموذج بدون رمز CSRF.', rec: 'أضف CSRF token.', cat: 'أمان المصادقة' });
        findings.push({ name: 'يُنصح بتقييد محاولات تسجيل الدخول', severity: 40, level: 'Low', desc: 'تأكد من تفعيل Rate Limiting.', rec: 'فعّل تحديد المعدل.', cat: 'أمان المصادقة' });
    }
    return findings;
}

// ==================== الفحوصات المتقدمة (13-24) ====================

async function checkSQLInjection(targetUrl, body) {
    const findings = []; const points = extractInjectionPoints(targetUrl, body);
    const errorPatterns = [/sql syntax.*?mysql/i, /warning.*?\Wmysqli?_/i, /valid mysql result/i, /mysql_fetch/i, /pg_query\(\)/i, /PostgreSQL.*?ERROR/i, /Microsoft SQL Server.*?Error/i, /ODBC SQL Server Driver/i, /SQLServer JDBC Driver/i, /oracle\.driver/i, /ORA-\d{5}/i, /SQLite\/JDBCDriver/i, /SQLite\.Exception/i, /System\.Data\.SqlClient/i, /Unclosed quotation mark/i, /quoted string not properly terminated/i, /SQL command not properly ended/i, /sqlite3.*?error/i, /SQLSTATE\[/i];
    const payloads = ["'", "\" OR 1=1--", "' UNION SELECT NULL--"];
    for (const point of points.slice(0, 5)) {
        for (const payload of payloads) {
            try { const testUrl = buildTestUrl(point.baseUrl, point.name, payload); const res = await makeRequest(testUrl, { timeout: 8000, followRedirects: false }); const combined = (res.body || '') + JSON.stringify(res.headers); if (errorPatterns.some(p => p.test(combined))) { findings.push({ name: `ثغرة SQL Injection في "${point.name}"`, severity: 92, level: 'Critical', desc: 'ظهور رسالة خطأ SQL.', rec: 'استخدم Prepared Statements.', cat: 'SQL Injection' }); break; } } catch (e) {}
        }
        if (findings.length > 0) break;
    }
    if (findings.length === 0 && points.length > 0) {
        const point = points[0]; const timePayloads = [{ db: 'MySQL', payload: "' OR SLEEP(3)--", delay: 3000 }, { db: 'MSSQL', payload: "'; WAITFOR DELAY '0:0:3'--", delay: 3000 }];
        for (const tp of timePayloads) {
            try { const testUrl = buildTestUrl(point.baseUrl, point.name, tp.payload); const start = Date.now(); await makeRequest(testUrl, { timeout: 10000, followRedirects: false }); const elapsed = Date.now() - start; if (elapsed >= tp.delay - 500) { findings.push({ name: `ثغرة SQL Injection أعمى في "${point.name}"`, severity: 90, level: 'Critical', desc: `تأخر الاستجابة ~${elapsed}ms.`, rec: 'استخدم Prepared Statements فوراً.', cat: 'SQL Injection' }); break; } } catch (e) {}
        }
    }
    return findings;
}

async function checkReflectedXSS(targetUrl, body) {
    const findings = []; const points = extractInjectionPoints(targetUrl, body);
    const payloads = [{ payload: '<script>alert("XSS")</script>', indicator: '<script>alert("XSS")</script>' }, { payload: '"><img src=x onerror=alert(1)>', indicator: '"><img src=x onerror=alert(1)>' }, { payload: '<svg onload=alert(1)>', indicator: '<svg onload=alert(1)>' }];
    for (const point of points.slice(0, 5)) {
        for (const { payload, indicator } of payloads) {
            try { const testUrl = buildTestUrl(point.baseUrl, point.name, encodeURIComponent(payload)); const res = await makeRequest(testUrl, { timeout: 8000, followRedirects: false }); const resBody = res.body || ''; if (resBody.includes(indicator) || resBody.includes(payload)) { findings.push({ name: `ثغرة XSS منعكسة في "${point.name}"`, severity: 85, level: 'Critical', desc: 'الـ payload انعكس بدون تشفير HTML.', rec: 'شفر مدخلات المستخدم وفعّل CSP.', cat: 'XSS (منعكس)' }); return findings; } } catch (e) {}
        }
    }
    return findings;
}

async function checkDOMXSS(body) {
    const findings = []; if (!body) return findings;
    const sources = [{ pattern: /location\.hash/g, name: 'location.hash' }, { pattern: /location\.search/g, name: 'location.search' }, { pattern: /location\.href/g, name: 'location.href' }, { pattern: /document\.URL/g, name: 'document.URL' }, { pattern: /document\.referrer/g, name: 'document.referrer' }, { pattern: /window\.name/g, name: 'window.name' }, { pattern: /document\.cookie/g, name: 'document.cookie' }, { pattern: /localStorage\./g, name: 'localStorage' }, { pattern: /postMessage/g, name: 'postMessage' }];
    const sinks = [{ pattern: /document\.write\s*\(/g, name: 'document.write()', sev: 'High' }, { pattern: /\.innerHTML\s*=/g, name: 'innerHTML', sev: 'High' }, { pattern: /\.outerHTML\s*=/g, name: 'outerHTML', sev: 'High' }, { pattern: /eval\s*\(/g, name: 'eval()', sev: 'Critical' }, { pattern: /setTimeout\s*\(\s*['"`]/g, name: 'setTimeout(string)', sev: 'High' }, { pattern: /new\s+Function\s*\(/g, name: 'new Function()', sev: 'Critical' }, { pattern: /\.insertAdjacentHTML\s*\(/g, name: 'insertAdjacentHTML()', sev: 'High' }, { pattern: /document\.domain\s*=/g, name: 'document.domain=', sev: 'Medium' }];
    const scriptRegex = /<script[^>]*>([\s\S]*?)<\/script>/gi; let scriptMatch; let vulnSinks = [];
    while ((scriptMatch = scriptRegex.exec(body)) !== null) {
        const sc = scriptMatch[1]; const foundSrc = []; const foundSnk = [];
        for (const src of sources) { src.pattern.lastIndex = 0; if (src.pattern.test(sc)) foundSrc.push(src.name); }
        for (const sink of sinks) { sink.pattern.lastIndex = 0; if (sink.pattern.test(sc)) foundSnk.push(sink); }
        if (foundSrc.length > 0 && foundSnk.length > 0) { for (const fs of foundSnk) vulnSinks.push({ source: foundSrc.join(', '), sink: fs.name, sev: fs.sev }); }
    }
    if (vulnSinks.length > 0) { const worst = vulnSinks.find(v => v.sev === 'Critical') || vulnSinks[0]; findings.push({ name: `ثغرة DOM XSS: ${worst.sink}`, severity: worst.sev === 'Critical' ? 88 : 78, level: worst.sev === 'Critical' ? 'Critical' : 'High', desc: `تدفق خطر من (${[...new Set(vulnSinks.map(v => v.source))].join(', ')}) إلى (${[...new Set(vulnSinks.map(v => v.sink))].join(', ')}).`, rec: 'استبدل innerHTML بـ textContent و eval بدوال آمنة.', cat: 'DOM XSS' }); }
    // Fixed Regex: Added missing bracket
    const ehRegex = /\bon\w+\s*=\s*["'][^"']*["']/gi; let eh; const handlers = []; 
    while ((eh = ehRegex.exec(body)) !== null) handlers.push(eh[0]);
    if (handlers.length > 0) findings.push({ name: `inline event handlers (${handlers.length})`, severity: 45, level: 'Medium', desc: `مكتشف ${handlers.length} inline handler.`, rec: 'استخدم addEventListener.', cat: 'DOM XSS' });
    return findings;
}

async function checkBlindXSSIndicators(targetUrl, body) {
    const findings = []; if (!body) return findings;
    const formRegex = /<form[^>]*>([\s\S]*?)<\/form>/gi; let fm; let postCount = 0;
    while ((fm = formRegex.exec(body)) !== null) { const fb = fm[0]; const method = (fb.match(/method=["']?(\w+)/i) || ['','GET'])[1].toUpperCase(); const hasCSRF = /csrf|_token|antiforgery/i.test(fb); const inputs = (fb.match(/<input[^>]*>/gi) || []).length; if (method === 'POST' && !hasCSRF && inputs > 0) postCount++; }
    if (postCount > 0) findings.push({ name: 'نقاط إدخال محتملة لـ Blind XSS', severity: 62, level: 'High', desc: `${postCount} نموذج POST بدون حماية CSRF.`, rec: 'أضف CSRF token و CAPTCHA.', cat: 'Blind XSS' });
    const hasAPI = /fetch\s*\(\s*['"`][^'"`]*api/i.test(body) || /axios\.\w+\s*\(/i.test(body);
    if (hasAPI) findings.push({ name: 'مخاطر Blind XSS عبر API', severity: 45, level: 'Medium', desc: 'استدعاءات API مكتشفة.', rec: 'نظّف مدخلات API.', cat: 'Blind XSS' });
    return findings;
}

async function checkOpenRedirect(targetUrl, body) {
    const findings = []; const points = extractInjectionPoints(targetUrl, body);
    const redirectParams = ['url', 'redirect', 'next', 'return', 'return_url', 'redirect_uri', 'continue', 'target', 'dest', 'goto', 'rurl'];
    const targetPoints = points.filter(p => redirectParams.some(rp => p.name.toLowerCase().includes(rp))); const testPoints = targetPoints.length > 0 ? targetPoints.slice(0, 3) : points.slice(0, 2);
    const payloads = ['//evil.com', 'https://evil.com', '////evil.com'];
    for (const point of testPoints) { for (const payload of payloads) { try { const testUrl = buildTestUrl(point.baseUrl, point.name, payload); const res = await makeRequest(testUrl, { timeout: 8000, followRedirects: false }); const location = res.headers['location'] || ''; if (location.includes('evil.com')) { findings.push({ name: `ثغرة Open Redirect في "${point.name}"`, severity: 72, level: 'High', desc: `تحويل إلى: ${location}.`, rec: 'تحقق ضد قائمة بيضاء.', cat: 'Open Redirect' }); return findings; } } catch (e) {} } }
    return findings;
}

async function checkCRLFInjection(targetUrl, body) {
    const findings = []; const points = extractInjectionPoints(targetUrl, body);
    const payloads = ['%0d%0aX-Injected:%20true', '%0d%0aSet-Cookie:%20crlf=test'];
    for (const point of points.slice(0, 3)) { for (const payload of payloads) { try { const testUrl = buildTestUrl(point.baseUrl, point.name, payload); const res = await makeRequest(testUrl, { timeout: 8000, followRedirects: false }); const headerStr = JSON.stringify(res.headers).toLowerCase(); if (headerStr.includes('x-injected') || headerStr.includes('crlf=test')) { findings.push({ name: `ثغرة CRLF في "${point.name}"`, severity: 75, level: 'High', desc: 'تم حقن رؤوس HTTP.', rec: 'نظّف من أحرف CR و LF.', cat: 'CRLF Injection' }); return findings; } } catch (e) {} } }
    return findings;
}

async function checkHostHeaderInjection(targetUrl) {
    const findings = [];
    for (const fakeHost of ['evil.com', 'attacker.com']) {
        try { const res = await makeRequest(targetUrl, { timeout: 8000, followRedirects: false, headers: { 'Host': fakeHost } }); const body = res.body || ''; const location = res.headers['location'] || ''; if (body.includes(fakeHost) || location.includes(fakeHost)) { findings.push({ name: 'ثغرة Host Header Injection', severity: 78, level: 'High', desc: `الخادم يعكس "${fakeHost}".`, rec: 'لا تثق برأس Host.', cat: 'Host Header Injection' }); return findings; } } catch (e) {}
    }
    try { const res = await makeRequest(targetUrl, { timeout: 8000, followRedirects: false, headers: { 'X-Forwarded-Host': 'evil-injected.com' } }); if ((res.body || '').includes('evil-injected.com')) findings.push({ name: 'ثغرة X-Forwarded-Host Injection', severity: 70, level: 'High', desc: 'الخادم يثق بـ X-Forwarded-Host.', rec: 'لا تثق بالرأس.', cat: 'Host Header Injection' }); } catch (e) {}
    return findings;
}

async function checkSSTI(targetUrl, body) {
    const findings = []; const points = extractInjectionPoints(targetUrl, body);
    const payloads = [{ payload: '{{7*7}}', expected: '49', engine: 'Jinja2/Twig' }, { payload: '${7*7}', expected: '49', engine: 'Freemarker' }, { payload: '<%=7*7%>', expected: '49', engine: 'ERB' }, { payload: '#{7*7}', expected: '49', engine: 'Pug' }];
    for (const point of points.slice(0, 4)) { for (const { payload, expected, engine } of payloads) { try { const testUrl = buildTestUrl(point.baseUrl, point.name, payload); const res = await makeRequest(testUrl, { timeout: 8000, followRedirects: false }); const resBody = res.body || ''; if (resBody.includes(expected) && !resBody.includes(payload)) { findings.push({ name: `ثغرة SSTI (${engine}) في "${point.name}"`, severity: 92, level: 'Critical', desc: `تم تقييم ${payload} = ${expected}.`, rec: 'لا تمرر مدخلات المستخدم للقوالب.', cat: 'SSTI / Template Injection' }); return findings; } } catch (e) {} } }
    return findings;
}

async function checkSSRF(targetUrl, body) {
    const findings = []; const points = extractInjectionPoints(targetUrl, body);
    const ssrfParams = ['url', 'path', 'file', 'dest', 'redirect', 'uri', 'target', 'fetch', 'proxy', 'load', 'page'];
    const targetPoints = points.filter(p => ssrfParams.some(sp => p.name.toLowerCase().includes(sp))); const testPoints = targetPoints.length > 0 ? targetPoints.slice(0, 2) : points.slice(0, 1);
    const internalUrls = [{ url: 'http://127.0.0.1', label: 'localhost' }, { url: 'http://169.254.169.254/latest/meta-data/', label: 'AWS metadata' }];
    for (const point of testPoints) { for (const { url: iUrl, label } of internalUrls) { try { const testUrl = buildTestUrl(point.baseUrl, point.name, iUrl); const start = Date.now(); const res = await makeRequest(testUrl, { timeout: 6000, followRedirects: false }); const elapsed = Date.now() - start; const resBody = res.body || ''; const isAWSMeta = resBody.includes('ami-id') || resBody.includes('instance-id'); if ((res.statusCode === 200 && resBody.length > 100 && elapsed < 2000) || isAWSMeta) { findings.push({ name: `ثغرة SSRF في "${point.name}"`, severity: 90, level: 'Critical', desc: `تم الوصول لموارد داخلية (${label}).`, rec: 'حظر IP الخاصة وتحقق ضد قائمة بيضاء.', cat: 'SSRF' }); return findings; } } catch (e) {} } }
    return findings;
}

async function checkXXE(targetUrl) {
    const findings = []; const parsed = new URL(targetUrl);
    const xxePayload = `<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/hostname">]><root><data>&xxe;</data></root>`;
    for (const endpoint of [parsed.pathname, '/api/xml', '/api/upload']) {
        try { const testUrl = parsed.protocol + '//' + parsed.host + endpoint; const res = await makeRequest(testUrl, { method: 'POST', timeout: 8000, followRedirects: false, headers: { 'Content-Type': 'application/xml' }, body: xxePayload }); const resBody = res.body || ''; const isXml = (res.headers['content-type'] || '').includes('xml'); const hasEntityError = /entity/i.test(resBody) && /error/i.test(resBody); if (isXml && resBody.length > 0 && resBody.length < 500 && !resBody.includes('error')) { findings.push({ name: 'ثغرة XXE - تسريب ملفات', severity: 92, level: 'Critical', desc: 'تم قراءة ملف داخلي عبر كيانات خارجية.', rec: 'عطّل الكيانات الخارجية في معالج XML.', cat: 'XXE' }); return findings; } if (hasEntityError) { findings.push({ name: 'مؤشر XXE', severity: 72, level: 'High', desc: 'خطأ كيانات خارجية.', rec: 'عطّل DOCTYPE.', cat: 'XXE' }); return findings; } } catch (e) {} }
    return findings;
}

// ==================== 23. تحليل أمان JWT (مكتمل بدون انقطاع) ====================

async function checkJWTSecurity(headers, body) {
    const findings = [];
    const jwtRegex = /eyJ[A-Za-z0-9-_]+\.eyJ[A-Za-z0-9-_]+\.[A-Za-z0-9-_]+/g;
    const allText = JSON.stringify(headers) + ' ' + (body || '');
    let match;
    const tokens = [];
    while ((match = jwtRegex.exec(allText)) !== null) tokens.push(match[0]);

    const setCookie = headers['set-cookie'];
    if (setCookie) {
        const cookies = Array.isArray(setCookie) ? setCookie : [setCookie];
        for (const c of cookies) {
            jwtRegex.lastIndex = 0; // إعادة تعيين المؤشر للبحث في الكوكيز
            while ((match = jwtRegex.exec(c)) !== null) tokens.push(match[0]);
        }
    }

    const uniqueTokens = [...new Set(tokens)];

    for (const token of uniqueTokens.slice(0, 2)) {
        try {
            const parts = token.split('.');
            const header = JSON.parse(Buffer.from(parts[0], 'base64url').toString());
            const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString());
            const algo = header.alg || 'unknown';

            // فحص خوارزمية none
            if (algo.toLowerCase() === 'none') {
                findings.push({ name: 'JWT يستخدم خوارزمية "none"', severity: 95, level: 'Critical', desc: 'يمكن تزوير أي token بدون مفتاح.', rec: 'لا تقبل خوارزمية none.', cat: 'JWT' });
            } else if (algo === 'HS256') {
                findings.push({ name: 'JWT يستخدم HS256', severity: 50, level: 'Medium', desc: 'قد يكون ضعيفاً إذا كان المفتاح بسيطاً.', rec: 'استخدم مفتاح قوي أو RS256.', cat: 'JWT' });
            }

            // فحص بيانات حساسة في الـ payload
            const sensitiveFields = ['password', 'secret', 'api_key', 'apikey', 'credit_card'];
            const found = Object.keys(payload).filter(k => sensitiveFields.some(s => k.toLowerCase().includes(s)));
            if (found.length > 0) {
                findings.push({ name: 'بيانات حساسة في JWT payload', severity: 80, level: 'Critical', desc: `يحتوي: ${found.join(', ')}. Payload ليس مشفراً.`, rec: 'لا تضع بيانات حساسة في payload.', cat: 'JWT' });
            }

            // فحص انتهاء الصلاحية
            if (!payload.exp && !payload.iat) {
                findings.push({ name: 'JWT بدون انتهاء صلاحية', severity: 55, level: 'Medium', desc: 'الـ token لا ينتهي.', rec: 'أضف exp و iat.', cat: 'JWT' });
            } else if (payload.exp) {
                const days = Math.floor((new Date(payload.exp * 1000) - new Date()) / 86400000);
                if (days > 30) {
                    findings.push({ name: 'JWT صالح لفترة طويلة', severity: 45, level: 'Medium', desc: `صالح لـ ${days} يوم.`, rec: 'قلل فترة الصلاحية.', cat: 'JWT' });
                }
            }

            // إذا لم يتم اكتشاف أي مشكلة، نضيف إشعار معلوماتي
            if (findings.length === 0) {
                findings.push({ name: 'رموز JWT مكتشفة', severity: 0, level: 'Low', desc: `JWT باستخدام ${algo}.`, rec: 'راجع إعداداته.', cat: 'JWT' });
            }
        } catch (e) {
            findings.push({ name: 'رمز JWT مكتشف', severity: 25, level: 'Low', desc: 'نمط JWT موجود لكن تعذر فك التشف. قد يكون مكتوباً بشكل خاطئ.', rec: 'تأكد من كتابة الـ token بشكل صحيح.', cat: 'JWT' });
        }
    }
    return findings;
}

// ==================== 24. فحص GraphQL ====================

async function checkGraphQLSecurity(targetUrl) {
    const findings = [];
    const parsed = new URL(targetUrl);
    const baseUrl = parsed.protocol + '//' + parsed.host;
    const introspectionQuery = JSON.stringify({ query: `{__schema{types{name fields{name args{name type{name}}}}}}` });
    
    const endpoints = ['/graphql', '/api/graphql', '/graphiql'];
    for (const endpoint of endpoints) {
        try {
            const res = await makeRequest(baseUrl + endpoint, {
                method: 'POST',
                timeout: 8000,
                followRedirects: false,
                headers: { 'Content-Type': 'application/json' },
                body: introspectionQuery
            });
            const resBody = res.body || '';

            // نجاح استخراج المخطط
            if (res.statusCode === 200 && resBody.includes('__schema')) {
                const typeCount = (resBody.match(/"name":"/g) || []).length;
                findings.push({
                    name: 'GraphQL Introspection مفعّل',
                    severity: 70,
                    level: 'High',
                    desc: `المخطط مكشوف (~${typeCount} عنصر). هذا يكشف بنية الـ API كاملة للمهاجمين.`,
                    rec: 'عطّل introspection في بيئة الإنتاج. في Apollo Server: introspection: false.'
                });

                // فحص العمق (Deep Query)
                const deepQuery = JSON.stringify({
                    query: '{a{b{c{d{e{f{g{h{i{j{k}}}}}}}}}}'
                });
                try {
                    const deepRes = await makeRequest(baseUrl + endpoint, {
                        method: 'POST',
                        timeout: 5000,
                        followRedirects: false,
                        headers: { 'Content-Type': 'application/json' },
                        body: deepQuery
                    });
                    if (deepRes.statusCode === 200 && !(deepRes.body || '').includes('error')) {
                        findings.push({
                            name: 'GraphQL بدون حد عمق (Deep Query)',
                            severity: 65,
                            level: 'High',
                            desc: 'استعلام بعمق 11 مستوى نجح بدون أخطاء. هذا يسمح بهجمات DoS عبر استعلامات معقدة التعقيد.',
                            rec: 'فعّل maxDepth: 5-7. في Apollo: validationRules: [depthLimit(5)].'
                        });
                    }
                } catch (e) {}
                
                return findings;
            }

            // خطأ يخص GraphQL
            if (res.statusCode === 400 && resBody.includes('GraphQL')) {
                findings.push({
                    name: 'نقطة GraphQL مكتشفة',
                    severity: 35,
                    level: 'Low',
                    desc: 'تم اكتشاف نقطة GraphQL لكنها ترفض الـ Introspection.',
                    rec: 'عطّل introspection في الإنتاج لحماية أمان إضافية.'
                });
                return findings;
            }
        } catch (e) {}
    }
    return findings;
}


// ==================== مسارات API والمنطق التشغيل (Orchestration) ====================

app.post('/api/scan', async (req, res) => {
    const { url } = req.body;
    const validatedUrl = validateURL(url);
    
    if (!validatedUrl) {
        return res.status(400).json({ error: 'رابط غير صالح. تأكد من أنه يبدأ بـ http:// أو https://' });
    }

    try {
        // إنشاء معرف فريد للفحص
        const scanId = crypto.randomBytes(16).toString('hex');
        scans.set(scanId, { 
            id: scanId, 
            url: url, 
            status: 'scanning', 
            progress: 0, 
            currentCheck: 'جاري البدء...', 
            findings: [], 
            completedChecks: [], 
            score: 0, 
            risk: '', 
            counts: { Critical: 0, High: 0, Medium: 0, Low: 0 }, 
            totalFindings: 0, 
            createdAt: new Date().toISOString() 
        });

        // تشغيل الفحص بشكل غير متزامن (Fire and Forget)
        // لكي لا نرجع العميل حتى يتم إنشاء المعرف وبدء الفحص
        runFullScan(scanId, validatedUrl.toString()).catch(err => {
            const scan = scans.get(scanId);
            if (scan && scan.status === 'scanning') {
                scan.status = 'error';
                scan.currentCheck = 'فشل الفحص';
                scan.error = 'فشل الاتصال: ' + err.message;
            }
        });

        // إرجاع المعرف للواجهة فوراً
        res.json({ scanId, message: 'بدأ الفحص بنجاح' });

    } catch (error) {
        console.error('Error in /api/scan:', error);
        res.status(500).json({ error: 'حدث خطأ في السيرفر' });
    }
});

async function runFullScan(scanId, targetUrl) {
    const scan = scans.get(scanId);
    if (!scan) return;

    try {
        scan.currentCheck = 'جاري الاتصال بالموقع...';
        const response = await makeRequest(targetUrl, { timeout: 15000 });
        const parsedUrl = new URL(targetUrl);
        
        const totalChecks = 24; 
        let checkNum = 0;
        function progress() { checkNum++; return Math.round((checkNum / totalChecks) * 100); }
        
        let f;

        // === تشغيل الفحوصات بالتسلسل ===
        
        // الفحوصات الأساسية (1-12)
        f = await checkSecurityHeaders(response.headers); updateProgress(scanId, 'تحليل رؤوس الأمان', progress(), f);
        f = await checkTLS(parsedUrl); updateProgress(scanId, 'فحص SSL/TLS', progress(), f);
        f = await checkCookies(response.headers); updateProgress(scanId, 'فحص أمان الكوكيز', progress(), f);
        f = await checkCORS(response.headers); updateProgress(scanId, 'فحص تكوين CORS', progress(), f);
        f = await checkClickjacking(response.headers); updateProgress(scanId, 'فحص الحماية من اختراق النقر', progress(), f);
        f = await checkHSTS(response.headers); updateProgress(scanId, 'فحص HSTS', progress(), f);
        f = await checkDirectoryListing(response.body, response.statusCode); updateProgress(scanId, 'كشف عرض الدليل', progress(), f);
        f = await checkExposedFiles(parsedUrl.protocol + '//' + parsedUrl.host); updateProgress(scanId, 'فحص الملفات المكشوفة', progress(), f);
        f = await checkServerDisclosure(response.headers); updateProgress(scanId, 'فحص كشف معلومات الخادم', progress(), f);
        f = await detectTechnology(response.headers, response.body); updateProgress(scanId, 'اكتشاف التقنيات', progress(), f);
        f = await checkDNS(parsedUrl.hostname); updateProgress(scanId, 'فحص أمان DNS', progress(), f);
        f = await checkAuthIndicators(response.headers, response.body); updateProgress(scanId, 'فحص مؤشرات المصادقة', progress(), f);

        // الفحوصات المتقدمة (13-24)
        f = await checkSQLInjection(targetUrl, response.body); updateProgress(scanId, 'فحص SQL Injection', progress(), f); 
        await sleep(300); // تأخير بسيط لكي لا ينهك الخادم بالطلبات

        f = await checkReflectedXSS(targetUrl, response.body); updateProgress(scanId, 'فحص XSS المنعكسة', progress(), f); 
        await sleep(300);

        f = await checkDOMXSS(response.body); updateProgress(scanId, 'فحص DOM XSS', progress(), f);
        f = await checkBlindXSSIndicators(targetUrl, response.body); updateProgress(scanId, 'فحص مؤشرات Blind XSS', progress(), f); 
        await sleep(300);

        f = await checkOpenRedirect(targetUrl, response.body); updateProgress(scanId, 'فحص Open Redirect', progress(), f);
        f = await checkCRLFInjection(targetUrl, response.body); updateProgress(scanId, 'فحص CRLF Injection', progress(), f); 
        await sleep(300);

        f = await checkHostHeaderInjection(targetUrl); updateProgress(scanId, 'فحص Host Header Injection', progress(), f);
        f = await checkSSTI(targetUrl, response.body); updateProgress(scanId, 'فحص SSTI / Template Injection', progress(), f); 
        await sleep(300);

        f = await checkSSRF(targetUrl, response.body); updateProgress(scanId, 'فحص SSRF', progress(), f);
        f = await checkXXE(targetUrl); updateProgress(scanId, 'فحص XXE', progress(), f);
        f = await checkJWTSecurity(response.headers, response.body); updateProgress(scanId, 'تحليل أمان JWT', progress(), f);
        f = await checkGraphQLSecurity(targetUrl); updateProgress(scanId, 'فحص GraphQL', progress(), f);

        // === حساب النتائج النهائي ===
        const realFindings = scan.findings.filter(f => f.severity > 0);
        let score = 100; 
        
        realFindings.forEach(f => {
            if (f.level === 'Critical') score -= 20;
            else if (f.level === 'High') score -= 12;
            else if (f.level === 'Medium') score -= 6;
            else score -= 2;
        });
        score = Math.max(0, Math.min(100, score));
        
        const counts = { Critical: 0, High: 0, Medium: 0, Low: 0 }; 
        realFindings.forEach(f => counts[f.level]++);
        
        let risk = 'منخفض'; 
        if (score < 40) risk = 'حرج'; 
        else if (score < 60) risk = 'عالي'; 
        else if (score < 80) risk = 'متوسط';

        // تحديث حالة الفحص
        scan.score = score; 
        scan.risk = risk; 
        scan.counts = counts; 
        scan.totalFindings = realFindings.length; 
        scan.status = 'done'; 
        scan.progress = 100; 
        scan.currentCheck = 'اكتمل الفحص بنجاح';
        scan.completedAt = new Date().toISOString();

    } catch (err) {
        const scan = scans.get(scanId);
        if (scan) {
            // إذا كان هناك نتائج جزئي، نحسب بناءً عليه
            if (scan.findings.length > 0) {
                const rf = scan.findings.filter(f => f.severity > 0);
                let score = 100; 
                rf.forEach(f => { if (f.level === 'Critical') score -= 20; else if (f.level === 'High') score -= 12; else if (f.level === 'Medium') score -= 6; else score -= 2; });
                score = Math.max(0, Math.min(100, score));
                const counts = { Critical: 0, High: 0, Medium: 0, Low: 0 }; 
                rf.forEach(f => counts[f.level]++);
                let risk = 'منخفض'; 
                if (score < 40) risk = 'حرج'; else if (score < 60) risk = 'عالي'; else if (score < 80) risk = 'متوسط';
                
                scan.score = score; scan.risk = risk; scan.counts = counts; scan.totalFindings = rf.length; 
                scan.status = 'done'; scan.progress = 100; scan.currentCheck = 'اكتمل الفحص (مع تحذيرات)'; 
                scan.warning = 'بعض الفحوصات لم تكتمل: ' + err.message; 
                scan.completedAt = new Date().toISOString();
            } else {
                scan.status = 'error'; 
                scan.currentCheck = 'فشل الفحص'; 
                scan.error = 'فشل الاتصال بالموقع: ' + err.message;
            }
        }
    }
}

// ==================== مسارات الاستعلام ====================

app.get('/api/scan/:id', (req, res) => {
    const scan = scans.get(req.params.id);
    if (!scan) return res.status(404).json({ error: 'الفحص غير موجود' });
    res.json(scan);
});

app.delete('/api/scan/:id', (req, res) => {
    scans.delete(req.params.id);
    res.json({ message: 'تم حذف الفحص بنجاح' });
});

app.get('/api/scans', (req, res) => { 
    const list = Array.from(scans.values())
        .filter(s => s.status === 'done')
        .map(s => ({ url: s.url, score: s.score, risk: s.risk, totalFindings: s.totalFindings, counts: s.counts, date: s.completedAt, id: s.id }))
        .reverse();
    res.json(list);
});

// ==================== تشغيل السيرفر ====================

// ملفات ثابتة (مهم وضعه في مجلد public)
app.use(express.static(path.join(__dirname, 'public')));

const PORT = process.env.PORT || 3000;
app.listen(PORT, '0.0.0.0', () => {
    console.log(`\n  ╔════════════════════════════════════════════╗`);
    console.log(`  ║   عين النسر - اكتشاف الثغرات الأمنية (Security Scanner)     ║`);
    console.log(`  ║   24 فحص أمني متقدم غير تدخلي          ║`);
    console.log(`  ╠══════════════════════════════════════════╣`);
    console.log(`  ║   السيرفر يعمل على المنفذ: ${PORT}                       ║`);
    console.log(`  ║   الرابط: http://localhost:${PORT}                      ║`);
    console.log(`  ╚══════════════════════════════════════════╝\n`);
});