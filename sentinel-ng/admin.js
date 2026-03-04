// Fetch host dynamically from url or env
const currentHost = window.location.hostname;
const API_BASE = currentHost === 'localhost' || currentHost === '127.0.0.1'
    ? 'http://localhost:8000'
    : `https://${currentHost}/api`;

const API_KEY = "sentinel-dev-key";

// DOM Elements
const casesTableBody = document.getElementById('casesTableBody');
const refreshCasesBtn = document.getElementById('refreshCasesBtn');
const statPending = document.getElementById('statPending');
const statReversed = document.getElementById('statReversed');
const statDismissed = document.getElementById('statDismissed');

// Modal Elements
const narrativeModal = document.getElementById('narrativeModal');
const closeModalBtn = document.getElementById('closeModalBtn');
const modalNarrativeContent = document.getElementById('modalNarrativeContent');
const btnDismiss = document.getElementById('btnDismiss');
const btnReverse = document.getElementById('btnReverse');

let currentActiveInvestigation = null;
let currentCases = [];

/**
 * Fetch cases from backend
 */
async function loadCases() {
    casesTableBody.innerHTML = `<tr><td colspan="6" class="text-center py-8 text-gray-500">Loading cases...</td></tr>`;

    try {
        const res = await fetch(`${API_BASE}/v1/admin/cases`, {
            method: "GET",
            headers: {
                "Content-Type": "application/json",
                "X-Sentinel-Key": API_KEY
            }
        });

        if (!res.ok) throw new Error("Failed to fetch cases");

        const data = await res.json();
        currentCases = data.cases;
        renderCases(currentCases);
        updateStats(currentCases);

    } catch (error) {
        console.error(error);
        casesTableBody.innerHTML = `<tr><td colspan="6" class="text-center py-8 text-red-500">Error loading cases. Backend running?</td></tr>`;
    }
}

function updateStats(cases) {
    const pending = cases.filter(c => c.status === "COMPLETED_ASYNC" || c.status === "PENDING").length;
    const reversed = cases.filter(c => c.status === "REVERSED_BY_ANALYST").length;
    const dismissed = cases.filter(c => c.status === "DISMISSED_BY_ANALYST").length;

    statPending.innerText = pending;
    statReversed.innerText = reversed;
    statDismissed.innerText = dismissed;
}

function renderCases(cases) {
    if (cases.length === 0) {
        casesTableBody.innerHTML = `<tr><td colspan="6" class="text-center py-8 text-gray-500">No active investigations found.</td></tr>`;
        return;
    }

    casesTableBody.innerHTML = "";

    cases.forEach(c => {
        const tr = document.createElement("tr");
        tr.className = "hover:bg-gray-700/30 transition-colors cursor-pointer group";

        // Status Badge Core Logic
        let statusBadge = `<span class="px-2 inline-flex text-xs leading-5 font-semibold rounded-full bg-yellow-900/50 text-yellow-400 border border-yellow-700">Pending Review</span>`;
        if (c.status === "REVERSED_BY_ANALYST") {
            statusBadge = `<span class="px-2 inline-flex text-xs leading-5 font-semibold rounded-full bg-red-900/50 text-red-400 border border-red-700">Funds Reversed (Core)</span>`;
        } else if (c.status === "DISMISSED_BY_ANALYST") {
            statusBadge = `<span class="px-2 inline-flex text-xs leading-5 font-semibold rounded-full bg-green-900/50 text-green-400 border border-green-700">Dismissed</span>`;
        }

        // Extracted Preview
        const preview = c.narrative.substring(0, 100).replace(/\n/g, ' ') + "...";

        tr.innerHTML = `
      <td class="py-3 px-4 whitespace-nowrap"><span class="text-gray-400">#INV-</span>${c.investigation_id}</td>
      <td class="py-3 px-4 whitespace-nowrap text-blue-400 font-mono text-xs">${c.transaction_id.substring(0, 18)}...</td>
      <td class="py-3 px-4 whitespace-nowrap font-medium">${c.transaction_amount} ${c.transaction_currency}</td>
      <td class="py-3 px-4 whitespace-nowrap">${statusBadge}</td>
      <td class="py-3 px-4 text-gray-400 max-w-xs truncate">${preview}</td>
      <td class="py-3 px-4 whitespace-nowrap text-right">
        <button class="text-indigo-400 hover:text-indigo-300 font-medium btn-view" data-id="${c.investigation_id}">Review</button>
      </td>
    `;

        casesTableBody.appendChild(tr);
    });

    // Attach event listeners to new buttons
    document.querySelectorAll('.btn-view').forEach(btn => {
        btn.addEventListener('click', (e) => {
            const id = parseInt(e.target.getAttribute('data-id'));
            openModal(id);
        });
    });
}

function openModal(id) {
    const c = currentCases.find(caseItem => caseItem.investigation_id === id);
    if (!c) return;

    currentActiveInvestigation = id;

    // Format narrative for HTML
    const formattedNarrative = c.narrative
        .replace(/\n\n/g, '<br><br>')
        .replace(/\*\*(.*?)\*\*/g, '<strong class="text-white">$1</strong>');

    modalNarrativeContent.innerHTML = `
    <div class="mb-4 pb-4 border-b border-gray-700 grid grid-cols-2 gap-4">
      <div><span class="text-gray-500">Transaction ID:</span> <span class="text-blue-400">${c.transaction_id}</span></div>
      <div><span class="text-gray-500">Amount:</span> ${c.transaction_amount} ${c.transaction_currency}</div>
      <div><span class="text-gray-500">Sender ID:</span> ${c.sender}</div>
      <div><span class="text-gray-500">Receiver ID:</span> ${c.receiver}</div>
    </div>
    <div class="text-blue-200">${formattedNarrative}</div>
  `;

    // Re-enable/disable buttons based on status
    const isResolved = c.status === "REVERSED_BY_ANALYST" || c.status === "DISMISSED_BY_ANALYST";
    btnReverse.disabled = isResolved;
    btnDismiss.disabled = isResolved;

    if (isResolved) {
        btnReverse.classList.add("opacity-50", "cursor-not-allowed");
        btnDismiss.classList.add("opacity-50", "cursor-not-allowed");
    } else {
        btnReverse.classList.remove("opacity-50", "cursor-not-allowed");
        btnDismiss.classList.remove("opacity-50", "cursor-not-allowed");
    }

    narrativeModal.classList.remove('hidden');
}

function closeModal() {
    narrativeModal.classList.add('hidden');
    currentActiveInvestigation = null;
}

closeModalBtn.addEventListener('click', closeModal);
refreshCasesBtn.addEventListener('click', loadCases);

// Resolve Case Logic
async function resolveCase(action, note) {
    if (!currentActiveInvestigation) return;

    // UI Loading State
    btnReverse.innerText = "Processing...";
    btnReverse.disabled = true;
    btnDismiss.disabled = true;

    try {
        const res = await fetch(`${API_BASE}/v1/admin/cases/${currentActiveInvestigation}/resolve?action=${action}&resolution_notes=${encodeURIComponent(note)}`, {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
                "X-Sentinel-Key": API_KEY
            }
        });

        if (!res.ok) throw new Error("Failed to resolve case");

        // Reload UI
        closeModal();
        await loadCases();

        if (action === "REVERSE") {
            alert("Successfully triggered Finacle Core Reversal Logic.");
        }

    } catch (e) {
        console.error(e);
        alert("Error resolving case.");
    } finally {
        btnReverse.innerText = "Reverse Funds (Core API)";
    }
}

btnReverse.addEventListener('click', () => {
    if (confirm("Are you sure you want to trigger a manual core ledger reversal for these funds?")) {
        resolveCase("REVERSE", "Analyst confirmed fraud based on Gemini narrative. Ledger reversal triggered.");
    }
});

btnDismiss.addEventListener('click', () => resolveCase("DISMISS", "Analyst marked as legitimate."));

// Initial Load
document.addEventListener("DOMContentLoaded", loadCases);
