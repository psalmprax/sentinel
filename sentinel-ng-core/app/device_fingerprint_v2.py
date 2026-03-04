"""
Advanced Device Fingerprinting v2
Goes beyond basic IMEI/device ID with browser-level and hardware-level signals.

Fingerprint Components:
- Canvas fingerprint (GPU rendering uniqueness)
- Audio fingerprint (AudioContext processing variations)
- WebGL fingerprint (GPU renderer string)
- Font enumeration (installed system fonts)
- Screen/viewport characteristics
- Browser plugin signature
- Timezone + language stack

These signals are collected client-side (JavaScript SDK) and validated server-side.
"""
import hashlib
import logging
from typing import Optional, Dict, List
from datetime import datetime

logger = logging.getLogger("sentinel.device.v2")


class DeviceFingerprintV2:
    """
    Advanced device fingerprint composed of multiple signal categories.
    Each signal is independently verifiable and contributes to a composite score.
    """

    def __init__(self):
        self.canvas_hash: str = ""
        self.audio_hash: str = ""
        self.webgl_renderer: str = ""
        self.webgl_vendor: str = ""
        self.fonts_hash: str = ""
        self.screen_width: int = 0
        self.screen_height: int = 0
        self.color_depth: int = 0
        self.pixel_ratio: float = 1.0
        self.timezone: str = ""
        self.language: str = ""
        self.languages: List[str] = []
        self.platform: str = ""
        self.cpu_cores: int = 0
        self.memory_gb: int = 0
        self.touch_support: bool = False
        self.plugins_hash: str = ""
        self.do_not_track: bool = False
        self.hardware_imei: str = ""
        self.user_agent: str = ""

    def compute_composite_hash(self) -> str:
        """Generate a stable composite fingerprint hash from all signals."""
        components = [
            self.canvas_hash,
            self.audio_hash,
            self.webgl_renderer,
            self.fonts_hash,
            f"{self.screen_width}x{self.screen_height}x{self.color_depth}",
            self.timezone,
            self.language,
            self.platform,
            str(self.cpu_cores),
            str(self.memory_gb),
            self.plugins_hash,
        ]
        raw = "|".join(c for c in components if c)
        return hashlib.sha256(raw.encode()).hexdigest()

    def to_dict(self) -> dict:
        return {
            "composite_hash": self.compute_composite_hash(),
            "canvas_hash": self.canvas_hash,
            "audio_hash": self.audio_hash,
            "webgl_renderer": self.webgl_renderer,
            "webgl_vendor": self.webgl_vendor,
            "fonts_hash": self.fonts_hash,
            "screen": f"{self.screen_width}x{self.screen_height}",
            "color_depth": self.color_depth,
            "pixel_ratio": self.pixel_ratio,
            "timezone": self.timezone,
            "language": self.language,
            "platform": self.platform,
            "cpu_cores": self.cpu_cores,
            "memory_gb": self.memory_gb,
            "touch_support": self.touch_support,
            "do_not_track": self.do_not_track,
        }


class DeviceFingerprintStore:
    """
    Stores and compares device fingerprints for fraud detection.
    """

    def __init__(self):
        self.known_devices: Dict[str, DeviceFingerprintV2] = {}  # composite_hash → fingerprint
        self.account_devices: Dict[str, List[str]] = {}  # account_id → [composite_hashes]

    def register_device(self, account_id: str, fingerprint: DeviceFingerprintV2) -> dict:
        """Register a device fingerprint and associate with an account."""
        composite = fingerprint.compute_composite_hash()
        self.known_devices[composite] = fingerprint

        if account_id not in self.account_devices:
            self.account_devices[account_id] = []

        is_new = composite not in self.account_devices[account_id]
        if is_new:
            self.account_devices[account_id].append(composite)

        return {
            "composite_hash": composite,
            "is_new_device": is_new,
            "total_account_devices": len(self.account_devices[account_id]),
        }

    def compare_fingerprints(self, fp1: DeviceFingerprintV2,
                              fp2: DeviceFingerprintV2) -> dict:
        """
        Compare two fingerprints and return a similarity analysis.
        Used to detect device spoofing and emulation.
        """
        signals = {
            "canvas": fp1.canvas_hash == fp2.canvas_hash if fp1.canvas_hash else None,
            "audio": fp1.audio_hash == fp2.audio_hash if fp1.audio_hash else None,
            "webgl": fp1.webgl_renderer == fp2.webgl_renderer if fp1.webgl_renderer else None,
            "fonts": fp1.fonts_hash == fp2.fonts_hash if fp1.fonts_hash else None,
            "screen": (fp1.screen_width == fp2.screen_width and
                       fp1.screen_height == fp2.screen_height),
            "timezone": fp1.timezone == fp2.timezone if fp1.timezone else None,
            "language": fp1.language == fp2.language if fp1.language else None,
            "platform": fp1.platform == fp2.platform if fp1.platform else None,
            "cpu": fp1.cpu_cores == fp2.cpu_cores if fp1.cpu_cores else None,
            "touch": fp1.touch_support == fp2.touch_support,
        }

        # Calculate similarity
        checked = {k: v for k, v in signals.items() if v is not None}
        matching = sum(1 for v in checked.values() if v)
        total = len(checked) or 1
        similarity = matching / total

        # Detect anomalies
        anomalies = []
        if signals.get("canvas") is False:
            anomalies.append("CANVAS_MISMATCH")
        if signals.get("webgl") is False:
            anomalies.append("GPU_CHANGED")
        if signals.get("screen") is False:
            anomalies.append("SCREEN_CHANGED")
        if signals.get("timezone") is False:
            anomalies.append("TIMEZONE_CHANGED")
        if signals.get("platform") is False:
            anomalies.append("PLATFORM_CHANGED")

        # Spoofing indicators
        spoofing_indicators = []
        if signals.get("canvas") is True and signals.get("webgl") is False:
            spoofing_indicators.append("POSSIBLE_CANVAS_SPOOF")
        if fp1.platform != fp2.platform and fp1.user_agent == fp2.user_agent:
            spoofing_indicators.append("USER_AGENT_SPOOFING")

        return {
            "similarity": round(similarity, 4),
            "signals": signals,
            "matching_signals": matching,
            "total_signals": total,
            "anomalies": anomalies,
            "spoofing_indicators": spoofing_indicators,
            "risk_boost": self._calculate_risk_boost(similarity, anomalies, spoofing_indicators),
        }

    def _calculate_risk_boost(self, similarity: float, anomalies: List[str],
                               spoofing: List[str]) -> float:
        """Calculate risk boost based on fingerprint comparison."""
        boost = 0.0
        if similarity < 0.5:
            boost += 20  # Very different device
        elif similarity < 0.7:
            boost += 10  # Somewhat different
        boost += len(anomalies) * 3
        boost += len(spoofing) * 10  # Spoofing is high risk
        return min(boost, 40)

    def analyze_device_for_account(self, account_id: str,
                                    current_fp: DeviceFingerprintV2) -> dict:
        """
        Analyzes a device fingerprint against known account devices.
        Returns risk assessment.
        """
        known_hashes = self.account_devices.get(account_id, [])
        current_hash = current_fp.compute_composite_hash()

        if not known_hashes:
            return {
                "status": "FIRST_DEVICE",
                "risk_boost": 5,
                "message": "First device seen for this account",
            }

        if current_hash in known_hashes:
            return {
                "status": "KNOWN_DEVICE",
                "risk_boost": 0,
                "message": "Device matches known fingerprint",
            }

        # Compare against all known devices
        best_similarity = 0.0
        worst_anomalies = []

        for known_hash in known_hashes:
            known_fp = self.known_devices.get(known_hash)
            if known_fp:
                comparison = self.compare_fingerprints(current_fp, known_fp)
                if comparison["similarity"] > best_similarity:
                    best_similarity = comparison["similarity"]
                worst_anomalies.extend(comparison.get("anomalies", []))

        if best_similarity > 0.8:
            return {
                "status": "SIMILAR_DEVICE",
                "similarity": best_similarity,
                "risk_boost": 5,
                "message": "Device is similar to a known device (possible upgrade)",
            }
        else:
            return {
                "status": "UNKNOWN_DEVICE",
                "similarity": best_similarity,
                "risk_boost": 15,
                "anomalies": list(set(worst_anomalies)),
                "total_known_devices": len(known_hashes),
                "message": "Device does not match any known fingerprints",
            }


# JavaScript SDK snippet for client-side collection
CLIENT_SDK_SNIPPET = """
// SentinelNG Device Fingerprint v2 — Client-Side Collection
async function collectFingerprint() {
    const fp = {};
    
    // Canvas fingerprint
    const canvas = document.createElement('canvas');
    const ctx = canvas.getContext('2d');
    ctx.textBaseline = 'top';
    ctx.font = '14px Arial';
    ctx.fillText('SentinelNG-FP', 2, 2);
    fp.canvas_hash = btoa(canvas.toDataURL()).substring(0, 64);
    
    // Audio fingerprint
    try {
        const audioCtx = new (window.AudioContext || window.webkitAudioContext)();
        const oscillator = audioCtx.createOscillator();
        const analyser = audioCtx.createAnalyser();
        oscillator.connect(analyser);
        fp.audio_hash = audioCtx.sampleRate.toString();
        audioCtx.close();
    } catch(e) { fp.audio_hash = ''; }
    
    // WebGL
    const gl = document.createElement('canvas').getContext('webgl');
    if (gl) {
        const dbg = gl.getExtension('WEBGL_debug_renderer_info');
        fp.webgl_renderer = dbg ? gl.getParameter(dbg.UNMASKED_RENDERER_WEBGL) : '';
        fp.webgl_vendor = dbg ? gl.getParameter(dbg.UNMASKED_VENDOR_WEBGL) : '';
    }
    
    // Screen
    fp.screen_width = screen.width;
    fp.screen_height = screen.height;
    fp.color_depth = screen.colorDepth;
    fp.pixel_ratio = window.devicePixelRatio;
    
    // System
    fp.timezone = Intl.DateTimeFormat().resolvedOptions().timeZone;
    fp.language = navigator.language;
    fp.languages = navigator.languages;
    fp.platform = navigator.platform;
    fp.cpu_cores = navigator.hardwareConcurrency || 0;
    fp.memory_gb = navigator.deviceMemory || 0;
    fp.touch_support = 'ontouchstart' in window;
    fp.do_not_track = navigator.doNotTrack === '1';
    
    return fp;
}
"""


# Singleton
device_store = DeviceFingerprintStore()
