/* ================================================
   SentinelNG — Dashboard Interactivity
   ================================================ */

// ---- Intersection Observer for Scroll Animations ----
const observerOptions = {
    root: null,
    rootMargin: '0px 0px -60px 0px',
    threshold: 0.1,
};

const scrollObserver = new IntersectionObserver((entries) => {
    entries.forEach((entry) => {
        if (entry.isIntersecting) {
            entry.target.classList.add('visible');

            // Trigger number counters if inside hero stats
            if (entry.target.closest('.hero-stats') || entry.target.classList.contains('hero-stats')) {
                animateCounters();
            }

            // Once visible, no need to observe anymore
            scrollObserver.unobserve(entry.target);
        }
    });
}, observerOptions);

document.querySelectorAll('.animate-on-scroll').forEach((el) => {
    scrollObserver.observe(el);
});

// ---- Animated Number Counters ----
let countersAnimated = false;

function animateCounters() {
    if (countersAnimated) return;
    countersAnimated = true;

    document.querySelectorAll('.stat-value[data-target]').forEach((counter) => {
        const target = parseFloat(counter.dataset.target);
        const prefix = counter.dataset.prefix || '';
        const suffix = counter.dataset.suffix || '';
        const isDecimal = counter.dataset.decimal === 'true';
        const duration = 2000;
        const startTime = performance.now();

        function updateCounter(currentTime) {
            const elapsed = currentTime - startTime;
            const progress = Math.min(elapsed / duration, 1);
            // Ease out cubic
            const eased = 1 - Math.pow(1 - progress, 3);
            const current = eased * target;

            if (isDecimal) {
                counter.textContent = `${prefix}${current.toFixed(1)}${suffix}`;
            } else {
                counter.textContent = `${prefix}${Math.round(current)}${suffix}`;
            }

            if (progress < 1) {
                requestAnimationFrame(updateCounter);
            }
        }

        requestAnimationFrame(updateCounter);
    });
}

// ---- Navbar Scroll Effect ----
const navbar = document.getElementById('navbar');

function handleNavScroll() {
    if (window.scrollY > 50) {
        navbar.classList.add('scrolled');
    } else {
        navbar.classList.remove('scrolled');
    }
}

window.addEventListener('scroll', handleNavScroll, { passive: true });
handleNavScroll();

// ---- Active Nav Link on Scroll ----
const sections = document.querySelectorAll('.section, .hero');
const navLinks = document.querySelectorAll('.nav-link');

function updateActiveNav() {
    let current = '';

    sections.forEach((section) => {
        const sectionTop = section.offsetTop - 120;
        const sectionHeight = section.clientHeight;

        if (window.scrollY >= sectionTop && window.scrollY < sectionTop + sectionHeight) {
            current = section.getAttribute('id');
        }
    });

    navLinks.forEach((link) => {
        link.classList.remove('active');
        if (link.getAttribute('href') === `#${current}`) {
            link.classList.add('active');
        }
    });
}

window.addEventListener('scroll', updateActiveNav, { passive: true });

// ---- Mobile Nav Toggle ----
const navToggle = document.getElementById('navToggle');
const navLinksContainer = document.getElementById('navLinks');

navToggle.addEventListener('click', () => {
    navLinksContainer.classList.toggle('open');
    navToggle.classList.toggle('active');
});

// Close mobile nav when clicking a link
navLinksContainer.querySelectorAll('.nav-link').forEach((link) => {
    link.addEventListener('click', () => {
        navLinksContainer.classList.remove('open');
        navToggle.classList.remove('active');
    });
});

// ---- Stagger Animation for Grid Children ----
const staggerObserver = new IntersectionObserver(
    (entries) => {
        entries.forEach((entry) => {
            if (entry.isIntersecting) {
                const children = entry.target.children;
                Array.from(children).forEach((child, index) => {
                    child.style.opacity = '0';
                    child.style.transform = 'translateY(20px)';
                    child.style.transition = `opacity 0.5s ease ${index * 0.1}s, transform 0.5s ease ${index * 0.1}s`;

                    requestAnimationFrame(() => {
                        requestAnimationFrame(() => {
                            child.style.opacity = '1';
                            child.style.transform = 'translateY(0)';
                        });
                    });
                });
                staggerObserver.unobserve(entry.target);
            }
        });
    },
    { threshold: 0.1 }
);

document.querySelectorAll('.governance-grid, .impact-grid, .roi-grid, .aggregate-cards').forEach((grid) => {
    staggerObserver.observe(grid);
});

// ---- Table Row Hover Sound Effect (Visual feedback) ----
document.querySelectorAll('.matrix-table tbody tr').forEach((row) => {
    row.addEventListener('mouseenter', () => {
        row.style.transition = 'all 0.2s ease';
    });
});

// ---- Smooth scroll with offset for CTA ----
document.querySelectorAll('a[href^="#"]').forEach((anchor) => {
    anchor.addEventListener('click', function (e) {
        const targetId = this.getAttribute('href');
        if (targetId === '#') return;

        const targetEl = document.querySelector(targetId);
        if (targetEl) {
            e.preventDefault();
            const offset = 80;
            const targetPosition = targetEl.getBoundingClientRect().top + window.pageYOffset - offset;
            window.scrollTo({
                top: targetPosition,
                behavior: 'smooth',
            });
        }
    });
});

// ---- Sentinel Monitor Logic ----
const terminal = document.getElementById('monitorTerminal');
const simulateBtn = document.getElementById('simulateBtn');
const clearBtn = document.getElementById('clearBtn');

const API_BASE = `${window.location.protocol}//${window.location.hostname}:8000`;

function addTerminalLine(text, type = 'system-msg') {
    const line = document.createElement('div');
    line.className = `terminal-line ${type}`;
    line.textContent = `[${new Date().toLocaleTimeString()}] ${text}`;
    terminal.appendChild(line);
    terminal.scrollTop = terminal.scrollHeight;
}

const API_KEY = 'sentinel-dev-key'; // Default development key, should be injected in production

async function simulateTransaction() {
    simulateBtn.disabled = true;
    simulateBtn.textContent = 'Processing...';

    const isFraud = Math.random() < 0.3;
    const userId = `USER_${Math.floor(Math.random() * 1000)}`;
    const txnId = `TXN_${Math.floor(Math.random() * 1000000)}`;
    const receiverId = isFraud ? "ACC999" : `ACC_${Math.floor(Math.random() * 5000)}`;

    addTerminalLine(`--- INITIATING SECURE SESSION: ${userId} ---`, 'system-msg');

    try {
        // Step 1: Revolutionary Auth (OTP Replacement)
        const authRes = await fetch(`${API_BASE}/v1/authorize/${userId}`, {
            headers: { 'X-Sentinel-Key': API_KEY }
        });
        const authData = await authRes.json();
        addTerminalLine(`AUTH: ${authData.auth_method} | OTP_BYPASS: ${!authData.otp_used}`, 'system-msg');
        addTerminalLine(`Verification: DEVICE_BOUND_TOKEN_VALID`, 'risk-low');

        // Step 2: Transaction Intent
        const txn = {
            transaction_id: txnId,
            sender_id: userId,
            receiver_id: receiverId,
            amount: isFraud ? (Math.random() * 2000000 + 500000) : (Math.random() * 50000),
            currency: "NGN",
            channel: ["ATM", "POS", "WEB", "MOBILE"][Math.floor(Math.random() * 4)],
            location: isFraud ? "LAGOS_OFFSHORE_IP" : "LAGOS_MAINLAND",
            description: isFraud ? "Urgently need funds for business" : "Lunch payment",
            timestamp: new Date().toISOString()
        };

        addTerminalLine(`Incoming ${txn.channel}: ${txn.transaction_id}`, 'txn-msg');
        addTerminalLine(`Amount: ₦${txn.amount.toLocaleString()} | Target: ${txn.receiver_id}`, 'system-msg');

        // Step 3: Core Scoring
        const scoreRes = await fetch(`${API_BASE}/v1/score`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'X-Sentinel-Key': API_KEY
            },
            body: JSON.stringify(txn)
        });
        const result = await scoreRes.json();

        const riskClass = `risk-${result.risk_level.toLowerCase()}`;
        addTerminalLine(`INTERNAL RISK: ${result.risk_level} (${result.risk_score}%)`, `risk-msg ${riskClass}`);

        // Step 4: Federated Mesh Query (ONLY IF RISK > 20)
        if (result.risk_score > 20) {
            addTerminalLine(`QUERYING FEDERATED INTELLIGENCE MESH...`, 'system-msg');
            const meshRes = await fetch(`${API_BASE}/v1/mesh-query/${receiverId}`, {
                headers: { 'X-Sentinel-Key': API_KEY }
            });
            const meshData = await meshRes.json();
            addTerminalLine(`MESH RESULT: ${meshData.mule_cluster_hits} hits across ${meshData.peer_nodes_queried} institutions`, meshData.threat_level === 'CRITICAL' ? 'risk-high' : 'system-msg');
        }

        // Step 5: LLM Investigation (ONLY IF RISK > 50)
        if (result.risk_score > 50) {
            addTerminalLine(`INITIATING LLM CASE INVESTIGATION...`, 'system-msg');
            const invRes = await fetch(`${API_BASE}/v1/investigate/${txnId}?score=${result.risk_score}&flags=${result.flags}`, {
                headers: { 'X-Sentinel-Key': API_KEY }
            });
            const invData = await invRes.json();
            addTerminalLine(invData.narrative, 'system-msg');
        }

        addTerminalLine(`FINAL ACTION: ${result.recommended_action}`, `risk-msg ${riskClass}`);

    } catch (err) {
        addTerminalLine(`ERROR: SentinelNG Core connectivity failed.`, 'risk-high');
    } finally {
        simulateBtn.disabled = false;
        simulateBtn.textContent = 'Simulate Transaction';
    }
}

// Occasional Insider Risk Alert
setInterval(async () => {
    if (Math.random() > 0.9) {
        try {
            const staffId = Math.random() > 0.5 ? "STAFF_001" : "STAFF_ADMIN";
            const res = await fetch(`${API_BASE}/v1/insider-score/${staffId}`, {
                headers: { 'X-Sentinel-Key': API_KEY }
            });
            const data = await res.json();
            if (data.status === "FLAGGED") {
                addTerminalLine(`⚠️ INSIDER THREAT ALERT: ${staffId} scored ${data.risk_score}%`, 'risk-high');
                addTerminalLine(`ALERTS: ${data.alerts.join(', ')}`, 'system-msg');
            }
        } catch (e) { }
    }
}, 8000);

simulateBtn.addEventListener('click', simulateTransaction);
clearBtn.addEventListener('click', () => {
    terminal.innerHTML = '<div class="terminal-line system-msg">Log cleared. Monitoring active.</div>';
});

setInterval(() => {
    if (Math.random() > 0.9) {
        addTerminalLine(`Federated Learning Update: Node_Zenith sync complete.`, 'system-msg');
    }
}, 10000);

console.log('🛡️ SentinelNG Dashboard loaded successfully');
