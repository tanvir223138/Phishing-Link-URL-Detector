// static/js/script.js

const urlInput = document.getElementById('urlInput');
const analyzeBtn = document.getElementById('analyzeBtn');
const deepScanBtn = document.getElementById('deepScanBtn');
const feedback = document.getElementById('urlFeedback');
const resultCard = document.getElementById('resultCard');
const riskBadge = document.getElementById('riskBadge');
const scoreDisplay = document.getElementById('scoreDisplay');
const domainInfo = document.getElementById('domainInfo');
const ipInfo = document.getElementById('ipInfo');
const reasonsList = document.getElementById('reasonsList');
const aiBtn = document.getElementById('aiBtn');
const copyBtn = document.getElementById('copyBtn');
const pdfBtn = document.getElementById('pdfBtn');
const jsonBtn = document.getElementById('jsonBtn');
const mdBtn = document.getElementById('mdBtn');
const aiReport = document.getElementById('aiReport');
const aiContent = document.getElementById('aiContent');
const historyList = document.getElementById('historyList');
const clearHistoryBtn = document.getElementById('clearHistoryBtn');
const exportCsvBtn = document.getElementById('exportCsvBtn');
const themeToggle = document.getElementById('themeToggle');
const toastContainer = document.getElementById('toastContainer');
const gaugeFill = document.getElementById('gaugeFill');
const domainRegistrar = document.getElementById('domainRegistrar');
const fullAuditBtn = document.getElementById('fullAuditBtn');
const compareUrlsBtn = document.getElementById('compareUrlsBtn');
const GAUGE_CIRCUMFERENCE = 251.2;

const sslStatus = document.getElementById('sslStatus');
const sslDetails = document.getElementById('sslDetails');
const domainAge = document.getElementById('domainAge');
const redirectCount = document.getElementById('redirectCount');
const redirectFinal = document.getElementById('redirectFinal');
const formStatus = document.getElementById('formStatus');
const typosquatStatus = document.getElementById('typosquatStatus');
const typosquatDetail = document.getElementById('typosquatDetail');
const certAgeStatus = document.getElementById('certAgeStatus');
const dnsStatus = document.getElementById('dnsStatus');
const dnsDetail = document.getElementById('dnsDetail');
const headerStatus = document.getElementById('headerStatus');
const headerDetail = document.getElementById('headerDetail');
const pageTitle = document.getElementById('pageTitle');
const pageDesc = document.getElementById('pageDesc');
const scannedUrl = document.getElementById('scannedUrl');

// Feature result elements
const featureResult = document.getElementById('featureResult');
const featureTitle = document.getElementById('featureTitle');
const featureContent = document.getElementById('featureContent');
const closeFeatureBtn = document.getElementById('closeFeatureBtn');

let currentReport = '';
let currentAnalysis = null;

// ---------- TOAST NOTIFICATIONS ----------
function showToast(message, type = 'info') {
    const toast = document.createElement('div');
    toast.className = `toast ${type}`;
    const icon = type === 'success' ? 'fa-circle-check' : type === 'error' ? 'fa-circle-exclamation' : 'fa-circle-info';
    toast.innerHTML = `<i class="fas ${icon}"></i> <span>${message}</span>`;
    toastContainer.appendChild(toast);
    setTimeout(() => toast.remove(), 3000);
}

// ---------- DARK MODE ----------
function applyTheme(theme) {
    document.body.setAttribute('data-theme', theme);
    themeToggle.innerHTML = theme === 'dark' ? '<i class="fas fa-sun"></i>' : '<i class="fas fa-moon"></i>';
    localStorage.setItem('phishing_theme', theme);
}
themeToggle.addEventListener('click', () => {
    const current = document.body.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
    applyTheme(current);
});
applyTheme(localStorage.getItem('phishing_theme') || 'light');

// ---------- SCORE GAUGE ----------
function updateGauge(score, risk) {
    const pct = Math.max(0, Math.min(100, score || 0)) / 100;
    const offset = GAUGE_CIRCUMFERENCE * (1 - pct);
    gaugeFill.style.strokeDashoffset = offset;
    let color = '#16a34a';
    if (risk === 'Suspicious') color = '#d97706';
    else if (risk === 'Phishing' || risk === 'Invalid URL') color = '#dc2626';
    gaugeFill.style.stroke = color;
}

// ---------- AI REPORT: structured section rendering ----------
function formatAiText(raw) {
    return raw
        .split(/\n{2,}/)                 // split into paragraphs on blank lines
        .map(p => p.replace(/\s*\n\s*/g, ' ').trim())  // collapse single line-wraps into one line
        .filter(p => p.length > 0)
        .map(p => `<p>${p.replace(/\*\*(.*?)\*\*/g, '<strong>$1</strong>')}</p>`)
        .join('');
}

function renderAiReport(text) {
    const sectionRegex = /(?:^|\n)(\d+)\.\s+([^\n]+)\n([\s\S]*?)(?=\n\d+\.\s+[^\n]+\n|$)/g;
    const sections = [];
    let match;
    while ((match = sectionRegex.exec(text)) !== null) {
        sections.push({ num: match[1], title: match[2].trim(), body: match[3].trim() });
    }
    if (!sections.length) {
        return `<div class="ai-report-content">${formatAiText(text)}</div>`;
    }
    const iconMap = [
        ['summary', 'fa-file-lines'],
        ['domain', 'fa-globe'],
        ['threat', 'fa-triangle-exclamation'],
        ['risk', 'fa-gauge-high'],
        ['recommendation', 'fa-shield-halved'],
        ['security', 'fa-shield-halved']
    ];
    let html = '<div class="ai-report-sections">';
    sections.forEach(sec => {
        const found = iconMap.find(([key]) => sec.title.toLowerCase().includes(key));
        const icon = found ? found[1] : 'fa-circle-info';
        const body = formatAiText(sec.body);
        html += `
            <div class="ai-section">
                <div class="ai-section-header"><i class="fas ${icon}"></i> ${sec.num}. ${sec.title}</div>
                <div class="ai-section-body">${body}</div>
            </div>`;
    });
    html += '</div>';
    return html;
}

function isValidUrl(string) {
    try { new URL(string); return true; } catch (_) { return false; }
}

function buildReport(url, data) {
    let txt = `========== URL ANALYSIS ==========\n\nURL: ${url}\n\nRisk Level: ${data.risk}\nRisk Score: ${data.score}/100\n\nDetected Indicators:\n`;
    if (data.reasons && data.reasons.length) {
        data.reasons.forEach(r => txt += `• ${r}\n`);
    } else {
        txt += 'No suspicious indicators found.\n';
    }
    if (data.typosquat) {
        txt += `\n⚠️ Typosquat Warning: "${data.typosquat.domain}" resembles brand "${data.typosquat.matched_brand}" (distance ${data.typosquat.distance})\n`;
    }
    if (data.cert_info && data.cert_info.oldest_cert_date) {
        txt += `SSL Certificate First Seen: ${data.cert_info.oldest_cert_date} (${data.cert_info.age_days} days ago)\n`;
    }
    txt += '\n---------------------------------------\n';
    if (data.dns || data.headers || data.meta) {
        txt += '\n========== DEEP SCAN DETAILS ==========\n';
        if (data.dns) {
            txt += `DNS MX Records: ${data.dns.mx ? data.dns.mx.length : 0}\n`;
            txt += `DNS TXT Records: ${data.dns.txt ? data.dns.txt.length : 0}\n`;
        }
        if (data.headers) {
            txt += `Security Headers Present: ${data.headers.present_count || 0}/5\n`;
        }
        if (data.meta) {
            txt += `Page Title: ${data.meta.title || 'N/A'}\n`;
        }
    }
    return txt;
}

function renderResult(data) {
    riskBadge.textContent = data.risk;
    riskBadge.className = 'badge';
    if (data.risk === 'Safe') riskBadge.classList.add('safe');
    else if (data.risk === 'Suspicious') riskBadge.classList.add('suspicious');
    else riskBadge.classList.add('phishing');

    scoreDisplay.textContent = `${data.score}/100`;
    updateGauge(data.score, data.risk);
    domainInfo.textContent = data.domain || 'Unknown';
    ipInfo.textContent = data.ip || 'Unknown';
    if (data.url) {
        scannedUrl.innerHTML = `<i class="fas fa-link"></i> <span>${data.url}</span>`;
    }

    reasonsList.innerHTML = '';
    if (data.reasons && data.reasons.length) {
        data.reasons.forEach(r => {
            const li = document.createElement('li');
            li.textContent = r;
            reasonsList.appendChild(li);
        });
    } else {
        const li = document.createElement('li');
        li.textContent = '✅ No suspicious indicators detected.';
        li.className = 'no-indicators';
        reasonsList.appendChild(li);
    }

    const ssl = data.ssl || {};
    if (ssl.valid) {
        sslStatus.textContent = '✅ Valid';
        sslStatus.className = 'sec-value badge-valid';
        sslDetails.textContent = `Issuer: ${ssl.issuer} (Expires: ${ssl.expiry})`;
    } else {
        sslStatus.textContent = '❌ Invalid / No HTTPS';
        sslStatus.className = 'sec-value badge-invalid';
        sslDetails.textContent = ssl.error || 'Certificate not found or expired.';
    }

    const age = data.domain_age;
    if (age) {
        domainAge.textContent = `${age.age_days} days old (${age.registered})`;
        if (age.is_recent) {
            domainAge.className = 'sec-value badge-warn';
            domainAge.textContent += ' ⚠️ Recently registered!';
        } else {
            domainAge.className = 'sec-value badge-valid';
        }
        domainRegistrar.textContent = age.registrar ? `Registrar: ${age.registrar} | Country: ${age.country || 'Unknown'}` : '';
    } else {
        domainAge.textContent = 'Could not fetch';
        domainAge.className = 'sec-value';
        domainRegistrar.textContent = '';
    }

    const redir = data.redirects || {};
    redirectCount.textContent = redir.redirect_count || 0;
    if (redir.redirect_count > 0) {
        redirectFinal.textContent = `Final: ${redir.final_url}`;
        redirectFinal.className = 'sec-detail badge-warn';
    } else {
        redirectFinal.textContent = 'No redirects detected';
        redirectFinal.className = 'sec-detail';
    }

    const forms = data.forms || {};
    if (forms.is_suspicious) {
        formStatus.textContent = `⚠️ External submit (${forms.external_actions.length} forms)`;
        formStatus.className = 'sec-value badge-invalid';
    } else if (forms.has_forms) {
        formStatus.textContent = '✅ Secure (internal forms only)';
        formStatus.className = 'sec-value badge-valid';
    } else {
        formStatus.textContent = 'No forms detected';
        formStatus.className = 'sec-value';
    }

    const typo = data.typosquat;
    if (typo) {
        typosquatStatus.textContent = `⚠️ Looks like "${typo.matched_brand}"`;
        typosquatStatus.className = 'sec-value badge-invalid';
        typosquatDetail.textContent = `Domain "${typo.domain}" is ${typo.distance} character(s) off from "${typo.matched_brand}".`;
    } else {
        typosquatStatus.textContent = '✅ No brand impersonation';
        typosquatStatus.className = 'sec-value badge-valid';
        typosquatDetail.textContent = '';
    }

    const cert = data.cert_info;
    if (cert && cert.oldest_cert_date) {
        certAgeStatus.textContent = cert.is_recent
            ? `⚠️ First issued ${cert.age_days} days ago (${cert.oldest_cert_date})`
            : `✅ First issued ${cert.age_days} days ago (${cert.oldest_cert_date})`;
        certAgeStatus.className = cert.is_recent ? 'sec-value badge-warn' : 'sec-value badge-valid';
    } else {
        certAgeStatus.textContent = 'Could not fetch (crt.sh)';
        certAgeStatus.className = 'sec-value';
    }

    document.querySelectorAll('.deep-only').forEach(el => el.style.display = 'none');
    aiReport.classList.add('hidden');
    aiContent.textContent = '';
    // Hide feature result if showing
    featureResult.classList.add('hidden');
}

function renderDeepResult(data) {
    renderResult(data);
    document.querySelectorAll('.deep-only').forEach(el => el.style.display = 'flex');

    const dns = data.dns || {};
    if (dns.mx && dns.mx.length > 0) {
        dnsStatus.textContent = `✅ MX: ${dns.mx.length} record(s)`;
        dnsStatus.className = 'sec-value badge-valid';
    } else {
        dnsStatus.textContent = '⚠️ No MX Records';
        dnsStatus.className = 'sec-value badge-warn';
    }
    dnsDetail.textContent = `TXT: ${dns.txt && dns.txt.length ? dns.txt[0].substring(0, 50) + '...' : 'None'} | NS: ${dns.ns ? dns.ns.length : 0}`;

    const headers = data.headers || {};
    const count = headers.present_count || 0;
    headerStatus.textContent = `${count}/5 Headers Present`;
    headerStatus.className = count >= 3 ? 'sec-value badge-valid' : 'sec-value badge-warn';
    headerDetail.textContent = `HSTS: ${headers.hsts ? '✅' : '❌'} | CSP: ${headers.csp ? '✅' : '❌'} | X-Frame: ${headers.x_frame ? '✅' : '❌'}`;

    const meta = data.meta || {};
    pageTitle.textContent = meta.title || 'N/A';
    pageDesc.textContent = meta.description || 'N/A';
}

// ---- Event Listeners ----

analyzeBtn.addEventListener('click', async () => {
    const url = urlInput.value.trim();
    if (!url || !isValidUrl(url)) {
        feedback.textContent = 'Please enter a valid URL (including http:// or https://).';
        return;
    }
    feedback.textContent = '⏳ Analyzing...';
    analyzeBtn.disabled = true;
    try {
        const response = await fetch('/analyze', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ url })
        });
        const data = await response.json();
        if (data.error) throw new Error(data.error);
        currentAnalysis = data;
        currentAnalysis.url = url;
        currentReport = buildReport(url, data);
        renderResult(data);
        resultCard.classList.remove('hidden');
        feedback.textContent = '✅ Analysis complete.';
        loadHistory();
    } catch (err) {
        feedback.textContent = 'Error: ' + err.message;
    } finally {
        analyzeBtn.disabled = false;
    }
});

deepScanBtn.addEventListener('click', async () => {
    const url = urlInput.value.trim();
    if (!url || !isValidUrl(url)) {
        feedback.textContent = 'Please enter a valid URL.';
        return;
    }
    feedback.textContent = '⏳ Running Deep Network & Server Audit...';
    deepScanBtn.disabled = true;
    try {
        const response = await fetch('/deep_analyze', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ url })
        });
        const data = await response.json();
        if (data.error) throw new Error(data.error);
        currentAnalysis = data;
        currentAnalysis.url = url;
        currentReport = buildReport(url, data);
        renderDeepResult(data);
        resultCard.classList.remove('hidden');
        feedback.textContent = '✅ Deep Scan Complete.';
        loadHistory();
    } catch (err) {
        feedback.textContent = 'Error: ' + err.message;
    } finally {
        deepScanBtn.disabled = false;
    }
});

aiBtn.addEventListener('click', async () => {
    if (!currentAnalysis) {
        showToast('Please scan a URL first.', 'error');
        return;
    }
    aiBtn.disabled = true;
    aiBtn.textContent = '⏳ Generating...';
    try {
        const response = await fetch('/ai_analysis', { method: 'POST' });
        const data = await response.json();
        if (data.error) throw new Error(data.error);
        // Render AI report as structured section cards
        aiContent.innerHTML = renderAiReport(data.ai_report);
        aiReport.classList.remove('hidden');
        currentReport += `\n\n========== AI SECURITY ANALYSIS ==========\n\n${data.ai_report}\n\n=========================================\n`;
    } catch (err) {
        showToast('AI analysis failed: ' + err.message, 'error');
    } finally {
        aiBtn.disabled = false;
        aiBtn.textContent = '🤖 AI Analysis';
    }
});

copyBtn.addEventListener('click', () => {
    if (!currentReport) { showToast('No report to copy.', 'error'); return; }
    navigator.clipboard.writeText(currentReport).then(() => {
        showToast('Report copied to clipboard.', 'success');
    }).catch(() => {
        const ta = document.createElement('textarea');
        ta.value = currentReport;
        document.body.appendChild(ta);
        ta.select();
        document.execCommand('copy');
        ta.remove();
        showToast('Report copied.', 'success');
    });
});

pdfBtn.addEventListener('click', async () => {
    if (!currentReport) { showToast('No report to download.', 'error'); return; }
    try {
        const response = await fetch('/download_report', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ report: currentReport })
        });
        if (!response.ok) throw new Error('PDF generation failed');
        const blob = await response.blob();
        const link = document.createElement('a');
        link.href = URL.createObjectURL(blob);
        link.download = 'Phishing_Report.pdf';
        link.click();
        URL.revokeObjectURL(link.href);
    } catch (err) {
        showToast('Error downloading PDF: ' + err.message, 'error');
    }
});

jsonBtn.addEventListener('click', () => {
    if (!currentAnalysis) { showToast('Scan a URL first.', 'error'); return; }
    const jsonStr = JSON.stringify(currentAnalysis, null, 2);
    const blob = new Blob([jsonStr], { type: 'application/json' });
    const link = document.createElement('a');
    link.href = URL.createObjectURL(blob);
    link.download = 'security_audit.json';
    link.click();
    URL.revokeObjectURL(link.href);
});

mdBtn.addEventListener('click', () => {
    if (!currentAnalysis) { showToast('No data to export.', 'error'); return; }
    const md = `# 🛡 Phishing URL Security Report\n\n**URL:** ${currentAnalysis.url || 'N/A'}\n**Risk:** ${currentAnalysis.risk}\n**Score:** ${currentAnalysis.score}/100\n\n### Indicators\n${currentAnalysis.reasons && currentAnalysis.reasons.length ? currentAnalysis.reasons.map(r => '- ' + r).join('\n') : 'None'}\n\n### DNS & Headers (Deep Scan)\n- MX Records: ${currentAnalysis.dns?.mx?.length || 0}\n- Security Headers Present: ${currentAnalysis.headers?.present_count || 0}/5\n- Page Title: ${currentAnalysis.meta?.title || 'N/A'}`;
    navigator.clipboard.writeText(md).then(() => {
        showToast('Markdown copied to clipboard!', 'success');
    }).catch(() => {
        showToast('Failed to copy Markdown.', 'error');
    });
});

// ---------- RISK TREND SPARKLINE ----------
function renderSparkline(entries) {
    const scored = entries.filter(e => typeof e.score === 'number').slice(-15);
    if (scored.length < 2) return '';
    const w = 100, h = 30, pad = 3;
    const max = 100, min = 0;
    const step = (w - pad * 2) / (scored.length - 1);
    const points = scored.map((e, i) => {
        const x = pad + i * step;
        const y = h - pad - ((e.score - min) / (max - min)) * (h - pad * 2);
        return `${x.toFixed(1)},${y.toFixed(1)}`;
    }).join(' ');
    const lastScore = scored[scored.length - 1].score;
    const color = lastScore < 20 ? '#16a34a' : lastScore < 50 ? '#d97706' : '#dc2626';
    return `
        <div class="sparkline-wrap">
            <div class="label"><i class="fas fa-chart-line"></i> Risk Score Trend (last ${scored.length} scans)</div>
            <svg viewBox="0 0 ${w} ${h}" style="width:100%; height:50px;" preserveAspectRatio="none">
                <polyline points="${points}" fill="none" stroke="${color}" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"></polyline>
            </svg>
        </div>
    `;
}

async function loadHistory() {
    try {
        const response = await fetch('/history');
        const entries = await response.json();
        historyList.innerHTML = '';
        const existingSpark = document.getElementById('historySparkline');
        if (existingSpark) existingSpark.remove();
        if (entries.length === 0) {
            const li = document.createElement('li');
            li.textContent = 'No history yet.';
            historyList.appendChild(li);
            return;
        }
        const sparkHtml = renderSparkline(entries);
        if (sparkHtml) {
            const sparkDiv = document.createElement('div');
            sparkDiv.id = 'historySparkline';
            sparkDiv.innerHTML = sparkHtml;
            historyList.parentNode.insertBefore(sparkDiv, historyList);
        }
        entries.slice().reverse().forEach(entry => {
            const li = document.createElement('li');
            const urlSpan = document.createElement('span');
            const riskClass = entry.risk ? entry.risk.toLowerCase().replace(' ', '-') : 'unknown';
            const badgeClass = ['safe', 'suspicious', 'phishing'].includes(riskClass) ? riskClass : 'unknown';
            const scanTypeLabel = entry.scan_type ? ` <span class="scan-type-badge">${entry.scan_type}</span>` : '';
            urlSpan.innerHTML = `<span class="history-badge ${badgeClass}">${entry.risk || 'N/A'}</span>${scanTypeLabel}${entry.url}`;
            const timeSpan = document.createElement('span');
            timeSpan.className = 'timestamp';
            const dt = new Date(entry.timestamp);
            timeSpan.textContent = dt.toLocaleString();
            li.appendChild(urlSpan);
            li.appendChild(timeSpan);
            historyList.appendChild(li);
        });
    } catch (err) {
        console.error('Failed to load history:', err);
    }
}

clearHistoryBtn.addEventListener('click', async () => {
    if (!confirm('Delete all history?')) return;
    try {
        await fetch('/clear_history', { method: 'POST' });
        loadHistory();
    } catch (err) {
        showToast('Failed to clear history.', 'error');
    }
});

loadHistory();

urlInput.addEventListener('input', () => {
    const val = urlInput.value.trim();
    if (val && !isValidUrl(val)) {
        feedback.textContent = '⚠️ Please enter a valid URL (including http:// or https://)';
        analyzeBtn.disabled = true;
        deepScanBtn.disabled = true;
    } else {
        feedback.textContent = '';
        analyzeBtn.disabled = false;
        deepScanBtn.disabled = false;
    }
});

// ---------- KEYBOARD SHORTCUT: Enter to Quick Scan ----------
urlInput.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && !analyzeBtn.disabled) {
        e.preventDefault();
        analyzeBtn.click();
    }
});

// ---------- FEATURE: Close Feature Result ----------
closeFeatureBtn.addEventListener('click', () => {
    featureResult.classList.add('hidden');
});

// ---------- EXPORT HISTORY AS CSV ----------
exportCsvBtn.addEventListener('click', async () => {
    try {
        const response = await fetch('/history');
        const entries = await response.json();
        if (!entries.length) return showToast('No history to export.', 'error');
        let csv = 'URL,Timestamp,Risk,Score\n';
        entries.forEach(e => {
            const row = [e.url, e.timestamp, e.risk || 'N/A', e.score != null ? e.score : 'N/A']
                .map(v => `"${String(v).replace(/"/g, '""')}"`).join(',');
            csv += row + '\n';
        });
        const blob = new Blob([csv], { type: 'text/csv' });
        const link = document.createElement('a');
        link.href = URL.createObjectURL(blob);
        link.download = 'scan_history.csv';
        link.click();
        URL.revokeObjectURL(link.href);
        showToast('History exported as CSV.', 'success');
    } catch (err) {
        showToast('Failed to export history.', 'error');
    }
});

// ---------- FEATURE: Full Audit (Quick Scan + Resource Graph + Anchor Mismatch) ----------
fullAuditBtn.addEventListener('click', async function() {
    const url = urlInput.value.trim();
    if (!url || !isValidUrl(url)) return showToast('Please enter a valid URL.', 'error');

    featureResult.classList.remove('hidden');
    featureTitle.innerHTML = '<i class="fas fa-clipboard-check"></i> Full Audit Report';
    featureContent.innerHTML = '<div class="loading">⏳ Running full audit (scan + resource graph + anchor check)... Please wait.</div>';
    featureResult.scrollIntoView({ behavior: 'smooth', block: 'start' });

    try {
        const [analyzeRes, resourceRes, anchorRes] = await Promise.all([
            fetch('/analyze', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ url }) }),
            fetch('/resource_graph', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ url }) }),
            fetch('/anchor_mismatch', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ url }) })
        ]);
        const analyzeData = await analyzeRes.json();
        const resourceData = await resourceRes.json();
        const anchorData = await anchorRes.json();

        if (analyzeData.error) throw new Error(analyzeData.error);

        currentAnalysis = analyzeData;
        currentAnalysis.url = url;
        currentReport = buildReport(url, analyzeData);
        renderResult(analyzeData);
        resultCard.classList.remove('hidden');
        loadHistory();

        // renderResult() hides featureResult by default (used for quick/deep scan) —
        // re-show it here since Full Audit needs both the scan card AND this output visible.
        featureResult.classList.remove('hidden');

        const riskClass = analyzeData.risk === 'Safe' ? 'success' : analyzeData.risk === 'Suspicious' ? 'warning' : 'danger';

        featureContent.innerHTML = `
            <div class="stat-grid">
                <div class="stat-card">
                    <div class="number">${analyzeData.score}/100</div>
                    <div class="label">Risk Score</div>
                </div>
                <div class="stat-card">
                    <div class="number">${resourceData.total_external || 0}</div>
                    <div class="label">External Domains</div>
                </div>
                <div class="stat-card">
                    <div class="number">${anchorData.count || 0}</div>
                    <div class="label">Anchor Mismatches</div>
                </div>
            </div>
            <p><span class="badge-status ${riskClass}">${analyzeData.risk}</span></p>
            <p style="margin-top:12px;"><strong>Indicators:</strong></p>
            <ul>${(analyzeData.reasons && analyzeData.reasons.length) ? analyzeData.reasons.map(r => `<li>${r}</li>`).join('') : '<li>No suspicious indicators found.</li>'}</ul>
            ${resourceData.total_external ? `<p style="margin-top:12px;"><strong>External Domains:</strong></p><ul>${resourceData.external_domains.map(d => `<li><i class="fas fa-globe"></i> ${d}</li>`).join('')}</ul>` : ''}
            ${anchorData.count ? `<p style="margin-top:12px;"><strong>Anchor Mismatches:</strong></p><ul>${anchorData.mismatches.map(m => `<li>"${m.text}" → ${m.href}</li>`).join('')}</ul>` : ''}
        `;
        showToast('Full audit complete.', 'success');
    } catch (err) {
        featureContent.innerHTML = `<p style="color:red;"><i class="fas fa-circle-exclamation"></i> Error: ${err.message}</p>`;
        showToast('Full audit failed: ' + err.message, 'error');
    }
});

// ---------- FEATURE: Compare URLs (side-by-side) ----------
compareUrlsBtn.addEventListener('click', async function() {
    const urlA = urlInput.value.trim();
    if (!urlA || !isValidUrl(urlA)) return showToast('Enter a valid URL in the input box first.', 'error');
    const urlB = prompt('Enter a second URL to compare against (e.g., the official brand site):', 'https://');
    if (!urlB || !isValidUrl(urlB)) return showToast('A valid second URL is required.', 'error');

    featureResult.classList.remove('hidden');
    featureTitle.innerHTML = '<i class="fas fa-scale-balanced"></i> Side-by-Side Comparison';
    featureContent.innerHTML = '<div class="loading">⏳ Scanning both URLs... Please wait.</div>';
    featureResult.scrollIntoView({ behavior: 'smooth', block: 'start' });

    try {
        const [resA, resB] = await Promise.all([
            fetch('/analyze', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ url: urlA }) }),
            fetch('/analyze', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ url: urlB }) })
        ]);
        const dataA = await resA.json();
        const dataB = await resB.json();
        if (dataA.error) throw new Error(dataA.error);
        if (dataB.error) throw new Error(dataB.error);

        const row = (label, valA, valB) => `<tr><td>${label}</td><td>${valA}</td><td>${valB}</td></tr>`;
        featureContent.innerHTML = `
            <table class="compare-table">
                <thead>
                    <tr><th>Metric</th><th>${urlA.length > 30 ? urlA.slice(0, 30) + '…' : urlA}</th><th>${urlB.length > 30 ? urlB.slice(0, 30) + '…' : urlB}</th></tr>
                </thead>
                <tbody>
                    ${row('Risk', `<span class="badge-status ${dataA.risk === 'Safe' ? 'success' : dataA.risk === 'Suspicious' ? 'warning' : 'danger'}">${dataA.risk}</span>`, `<span class="badge-status ${dataB.risk === 'Safe' ? 'success' : dataB.risk === 'Suspicious' ? 'warning' : 'danger'}">${dataB.risk}</span>`)}
                    ${row('Score', `${dataA.score}/100`, `${dataB.score}/100`)}
                    ${row('Domain', dataA.domain || '—', dataB.domain || '—')}
                    ${row('SSL Valid', dataA.ssl?.valid ? '✅ Yes' : '❌ No', dataB.ssl?.valid ? '✅ Yes' : '❌ No')}
                    ${row('Domain Age', dataA.domain_age ? `${dataA.domain_age.age_days} days` : 'Unknown', dataB.domain_age ? `${dataB.domain_age.age_days} days` : 'Unknown')}
                    ${row('Redirects', dataA.redirects?.redirect_count ?? 0, dataB.redirects?.redirect_count ?? 0)}
                    ${row('External Forms', dataA.forms?.is_suspicious ? '⚠️ Yes' : '✅ No', dataB.forms?.is_suspicious ? '⚠️ Yes' : '✅ No')}
                    ${row('Typosquat', dataA.typosquat ? `⚠️ Looks like ${dataA.typosquat.matched_brand}` : '✅ None', dataB.typosquat ? `⚠️ Looks like ${dataB.typosquat.matched_brand}` : '✅ None')}
                </tbody>
            </table>
        `;
        showToast('Comparison complete.', 'success');
    } catch (err) {
        featureContent.innerHTML = `<p style="color:red;"><i class="fas fa-circle-exclamation"></i> Error: ${err.message}</p>`;
        showToast('Comparison failed: ' + err.message, 'error');
    }
});

// ---------- FEATURE: Visual Comparison ----------
document.getElementById('visualCompareBtn').addEventListener('click', async function() {
    const url = urlInput.value.trim();
    if (!url) return showToast('Please enter a URL', 'error');
    const target = prompt('Enter the brand URL to compare with (e.g., https://www.paypal.com):', 'https://www.paypal.com');
    if (!target) return;
    
    featureResult.classList.remove('hidden');
    featureResult.scrollIntoView({ behavior: 'smooth', block: 'start' });
    featureTitle.innerHTML = '<i class="fas fa-image"></i> Visual Comparison Result';
    featureContent.innerHTML = '<div class="loading">⏳ Comparing images... Please wait.</div>';
    
    try {
        const response = await fetch('/visual_compare', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ url: url, target_url: target })
        });
        const data = await response.json();
        if (data.error) throw new Error(data.error);
        
        let statusClass = 'success';
        let statusText = '✅ Safe';
        if (data.is_visual_phishing) {
            statusClass = 'danger';
            statusText = '⚠️ Visual Phishing Detected';
        }
        
        featureContent.innerHTML = `
            <div class="stat-grid">
                <div class="stat-card">
                    <div class="number">${data.similarity_percent || 0}%</div>
                    <div class="label">Visual Similarity</div>
                </div>
                <div class="stat-card">
                    <div class="number" style="color: ${data.is_visual_phishing ? '#dc2626' : '#16a34a'}">
                        <i class="fas ${data.is_visual_phishing ? 'fa-triangle-exclamation' : 'fa-check-circle'}"></i>
                    </div>
                    <div class="label">Status</div>
                </div>
            </div>
            <p><span class="badge-status ${statusClass}">${statusText}</span></p>
            <p><strong>Message:</strong> ${data.message || 'Comparison complete.'}</p>
            ${data.error ? `<p style="color:red;margin-top:12px;"><i class="fas fa-circle-exclamation"></i> Error: ${data.error}</p>` : ''}
        `;
    } catch (err) {
        featureContent.innerHTML = `<p style="color:red;"><i class="fas fa-circle-exclamation"></i> Error: ${err.message}</p>`;
    }
});

// ---------- FEATURE: Resource Graph ----------
document.getElementById('resourceGraphBtn').addEventListener('click', async function() {
    const url = urlInput.value.trim();
    if (!url) return showToast('Please enter a URL', 'error');
    
    featureResult.classList.remove('hidden');
    featureResult.scrollIntoView({ behavior: 'smooth', block: 'start' });
    featureTitle.innerHTML = '<i class="fas fa-sitemap"></i> Resource Graph - External Domains';
    featureContent.innerHTML = '<div class="loading">⏳ Scanning resources... Please wait.</div>';
    
    try {
        const response = await fetch('/resource_graph', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ url: url })
        });
        const data = await response.json();
        if (data.error) throw new Error(data.error);
        
        let statusClass = data.is_suspicious ? 'warning' : 'success';
        let statusText = data.is_suspicious ? '⚠️ Suspicious' : '✅ Safe';
        
        let domainsHtml = '';
        if (data.external_domains && data.external_domains.length) {
            domainsHtml = `<ul>${data.external_domains.map(d => `<li><i class="fas fa-globe"></i> ${d}</li>`).join('')}</ul>`;
        } else {
            domainsHtml = '<p><i class="fas fa-check-circle" style="color:#16a34a;"></i> No external domains found.</p>';
        }
        
        featureContent.innerHTML = `
            <div class="stat-grid">
                <div class="stat-card">
                    <div class="number">${data.total_external || 0}</div>
                    <div class="label">External Domains</div>
                </div>
                <div class="stat-card">
                    <div class="number" style="color: ${data.is_suspicious ? '#d97706' : '#16a34a'}">
                        <i class="fas ${data.is_suspicious ? 'fa-triangle-exclamation' : 'fa-check-circle'}"></i>
                    </div>
                    <div class="label">Status</div>
                </div>
            </div>
            <p><span class="badge-status ${statusClass}">${statusText}</span></p>
            <div style="margin-top:16px;">
                <strong>External Domains:</strong>
                ${domainsHtml}
            </div>
            ${data.error ? `<p style="color:red;margin-top:12px;"><i class="fas fa-circle-exclamation"></i> Error: ${data.error}</p>` : ''}
        `;
    } catch (err) {
        featureContent.innerHTML = `<p style="color:red;"><i class="fas fa-circle-exclamation"></i> Error: ${err.message}</p>`;
    }
});

// ---------- FEATURE: Anchor Mismatch ----------
document.getElementById('anchorMismatchBtn').addEventListener('click', async function() {
    const url = urlInput.value.trim();
    if (!url) return showToast('Please enter a URL', 'error');
    
    featureResult.classList.remove('hidden');
    featureResult.scrollIntoView({ behavior: 'smooth', block: 'start' });
    featureTitle.innerHTML = '<i class="fas fa-link"></i> Anchor Text Mismatch Check';
    featureContent.innerHTML = '<div class="loading">⏳ Analyzing anchor texts... Please wait.</div>';
    
    try {
        const response = await fetch('/anchor_mismatch', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ url: url })
        });
        const data = await response.json();
        if (data.error) throw new Error(data.error);
        
        let statusClass = data.is_suspicious ? 'danger' : 'success';
        let statusText = data.is_suspicious ? '⚠️ Suspicious Mismatches Found' : '✅ Safe - No mismatches';
        
        let mismatchesHtml = '';
        if (data.mismatches && data.mismatches.length) {
            mismatchesHtml = `<ul>`;
            data.mismatches.forEach(m => {
                mismatchesHtml += `<li><strong>Text:</strong> "${m.text}" → <strong>Href:</strong> ${m.href} <br><span style="font-size:0.85rem;color:#64748b;">Target: ${m.target_domain}</span></li>`;
            });
            mismatchesHtml += `</ul>`;
        } else {
            mismatchesHtml = '<p><i class="fas fa-check-circle" style="color:#16a34a;"></i> No suspicious anchor mismatches found.</p>';
        }
        
        featureContent.innerHTML = `
            <div class="stat-grid">
                <div class="stat-card">
                    <div class="number">${data.count || 0}</div>
                    <div class="label">Mismatches Found</div>
                </div>
                <div class="stat-card">
                    <div class="number" style="color: ${data.is_suspicious ? '#dc2626' : '#16a34a'}">
                        <i class="fas ${data.is_suspicious ? 'fa-triangle-exclamation' : 'fa-check-circle'}"></i>
                    </div>
                    <div class="label">Status</div>
                </div>
            </div>
            <p><span class="badge-status ${statusClass}">${statusText}</span></p>
            <div style="margin-top:16px;">
                <strong>Details:</strong>
                ${mismatchesHtml}
            </div>
        `;
    } catch (err) {
        featureContent.innerHTML = `<p style="color:red;"><i class="fas fa-circle-exclamation"></i> Error: ${err.message}</p>`;
    }
});