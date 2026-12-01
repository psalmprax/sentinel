import { api, credentials } from './shared/api.js';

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
    const open = navLinksContainer.classList.toggle('open');
    navToggle.classList.toggle('active', open);
    navToggle.setAttribute('aria-expanded', String(open));
});

// Close mobile nav when clicking a link
navLinksContainer.querySelectorAll('.nav-link').forEach((link) => {
    link.addEventListener('click', () => {
        navLinksContainer.classList.remove('open');
        navToggle.classList.remove('active');
    });
});

// ---- Stagger Animation for Grid Children ----
const reduceMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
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

if (!reduceMotion) {
    document.querySelectorAll('.governance-grid, .impact-grid, .roi-grid, .aggregate-cards').forEach((grid) => {
        staggerObserver.observe(grid);
    });
}


// ---- Smooth scroll with offset for CTA ----
document.querySelectorAll('a[href^="#"]').forEach((anchor) => {
    anchor.addEventListener('click', function (e) {
        const targetId = this.getAttribute('href');
        if (targetId === '#') return;

        let targetEl = null;
        try { targetEl = document.querySelector(targetId); } catch { return; }
        if (targetEl) {
            e.preventDefault();
            const offset = 80;
            const targetPosition = targetEl.getBoundingClientRect().top + window.pageYOffset - offset;
            window.scrollTo({
                top: targetPosition,
                behavior: reduceMotion ? 'auto' : 'smooth',
            });
        }
    });
});

// ---- Sentinel Monitor (live demo against the real API) ----
const terminal = document.getElementById('monitorTerminal');
const simulateBtn = document.getElementById('simulateBtn');
const clearBtn = document.getElementById('clearBtn');
const MAX_LINES = 200;

function addTerminalLine(text, type = 'system-msg') {
  const line = document.createElement('div');
  line.className = `terminal-line ${type}`;
  line.textContent = `[${new Date().toLocaleTimeString()}] ${text}`; // textContent: never HTML
  terminal.appendChild(line);
  while (terminal.children.length > MAX_LINES) terminal.firstChild.remove();
  terminal.scrollTop = terminal.scrollHeight;
}

function addConsoleHint() {
  const line = document.createElement('div');
  line.className = 'terminal-line system-msg';
  const link = document.createElement('a');
  link.href = '/admin.html';
  link.textContent = 'Sign in to the analyst console';
  line.append(link, ' to run live simulations against your SentinelNG API.');
  terminal.appendChild(line);
  terminal.scrollTop = terminal.scrollHeight;
}

const naira = new Intl.NumberFormat('en-NG', { style: 'currency', currency: 'NGN', maximumFractionDigits: 0 });
const randomId = (prefix) => `${prefix}_${Date.now().toString(36).toUpperCase()}${Math.random().toString(36).slice(2, 5).toUpperCase()}`;

async function simulateTransaction() {
  if (!credentials.signedIn) {
    addTerminalLine('No API key on this device.', 'risk-medium');
    addConsoleHint();
    return;
  }

  simulateBtn.disabled = true;
  const label = simulateBtn.firstChild;
  label.textContent = 'Scoring… ';

  const isFraud = Math.random() < 0.3;
  const senderId = `ACC_${Math.floor(1000 + Math.random() * 9000)}`;
  const txn = {
    transaction_id: randomId('SIM'),
    sender_id: senderId,
    receiver_id: isFraud ? 'ACC999' : `ACC_${Math.floor(1000 + Math.random() * 9000)}`,
    amount: Math.round(isFraud ? Math.random() * 2_000_000 + 500_000 : Math.random() * 50_000 + 500),
    currency: 'NGN',
    channel: ['ATM', 'POS', 'WEB', 'MOBILE'][Math.floor(Math.random() * 4)],
    location: isFraud ? 'LAGOS_OFFSHORE_IP' : 'Lagos Mainland',
    description: isFraud ? 'Urgently need funds for business' : 'Lunch payment',
    timestamp: new Date().toISOString(),
  };

  addTerminalLine(`Session ${senderId}: ${txn.channel} transfer ${txn.transaction_id}`, 'txn-msg');
  addTerminalLine(`Amount ${naira.format(txn.amount)} to ${txn.receiver_id}`);

  try {
    const auth = await api('/v1/authorize', {
      method: 'POST', body: { account_id: senderId, action: 'high_value_payment', device_id: `DEV_${senderId}` },
    });
    const methods = (auth.step_up_methods || []).map((m) => m.replace(/_/g, ' ')).join(', ');
    addTerminalLine(`Authentication: ${String(auth.decision).toLowerCase()}${methods ? ` (step-up: ${methods})` : ''}`,
      auth.decision === 'ALLOW' ? 'risk-low' : 'risk-msg');

    const result = await api('/v1/score', { method: 'POST', body: txn });
    const riskClass = `risk-${String(result.risk_level).toLowerCase()}`;
    addTerminalLine(`Risk ${result.risk_level} (${Math.round(result.risk_score)}/100)`, `risk-msg ${riskClass}`);
    if (result.flags) addTerminalLine(`Rules fired: ${result.flags.split(',').join(', ')}`);

    if (result.risk_score > 20) {
      const mesh = await api(`/v1/mesh-query/${encodeURIComponent(txn.receiver_id)}`);
      addTerminalLine(`Consortium: ${mesh.mule_cluster_hits} alerts from ${mesh.peer_nodes_queried} banks`,
        mesh.threat_level === 'CRITICAL' ? 'risk-high' : 'system-msg');
    }
    if (result.risk_score > 50) {
      addTerminalLine('Opening AI investigation…');
      const report = await api(`/v1/investigate/${encodeURIComponent(txn.transaction_id)}`);
      String(report.narrative || '').replace(/\*\*/g, '').split(/\n{2,}/).filter(Boolean)
        .forEach((p) => addTerminalLine(p.replace(/^_|_$/g, '')));
    }
    addTerminalLine(`Decision: ${String(result.recommended_action).replace(/_/g, ' ').toLowerCase()}`, `risk-msg ${riskClass}`);
  } catch (err) {
    addTerminalLine(err.message || 'Scoring failed.', 'risk-high');
    if (err.status === 401 || err.status === 403) addConsoleHint();
  } finally {
    simulateBtn.disabled = false;
    label.textContent = 'Simulate transaction ';
  }
}

simulateBtn.addEventListener('click', simulateTransaction);
clearBtn.addEventListener('click', () => {
  terminal.replaceChildren();
  addTerminalLine('Log cleared. Monitoring active.');
});

if (!credentials.signedIn) addConsoleHint();
