# Session SDK: catching scams during the payment

Authorised push-payment scams look normal in the payment itself: the real customer, on their own device, sends money to a new payee. What gives the scam away is the session around the payment. The customer is on a call with the fraudster, a remote-control app is running, the account number was pasted from a chat, or the customer keeps leaving the app to check messages.

The session SDK reports these signals, never their content. SentinelNG turns them into reason codes and, when they point to a scam, a `customer_warning` the bank's app shows before releasing the payment.

```
 bank app ──signals──▶ bank backend ──POST /v1/session/signals──▶ SentinelNG
           ◀─warning── bank backend ◀─POST /v1/score {session_id}─┘
 customer cancels or continues ──▶ POST /v1/session/warning-response
```

Never put a SentinelNG API key in an app. Send signals through the bank's backend, which holds a key with the `score` permission.

## 1. What is collected

| Signal | Web | Android | iOS | Reason code (points) |
|---|---|---|---|---|
| Active phone or VoIP call | – | `AudioManager.mode` | `CXCallObserver` | `ACTIVE_CALL_DURING_PAYMENT` (+15) |
| Remote-control app | – | enabled accessibility services | – | `REMOTE_ACCESS_TOOL` (+35) |
| Screen shared or recorded | – | `WindowManager` screen-recording callback (Android 15) | `UIScreen.isCaptured` | `SCREEN_BEING_SHARED` (+25) |
| Automation or emulator | `navigator.webdriver` | Play Integrity verdict | App Attest | `AUTOMATION_OR_EMULATOR` (+25) |
| Rooted or jailbroken | – | Play Integrity verdict | heuristics | `COMPROMISED_DEVICE` (+10) |
| Account number or amount pasted | ✓ | `OnReceiveContentListener` | `UITextPasteDelegate` | `PASTED_PAYMENT_DETAILS` (+8) |
| Left the app 3+ times, 60 s+ away | ✓ | lifecycle | `scenePhase` | `SWITCHING_AWAY_DURING_PAYMENT` (+5) |
| Typing rhythm, pointer activity | ✓ | optional | optional | stored for analysis |
| Pressure signal **and** new payee, amount spike, urgency text, collection account or consortium report | | | | `SCAM_COACHING_PATTERN` (+15) |

Signals expire after 30 minutes (`SESSION_SIGNAL_TTL_MINUTES`). They're used only when the session's `account_id` is the paying customer, and they're deleted after 90 days (`SESSION_SIGNAL_RETENTION_DAYS`).

## 2. Web

Serve `/sdk/sentinel-session.js` from the SentinelNG front end, or copy it into your site. It has no dependencies.

```html
<script src="https://sentinel.yourbank.ng/sdk/sentinel-session.js"></script>
<script>
  const session = SentinelSession.start({
    accountId: currentCustomer.accountId,
    fields: { beneficiary_account: '#acct', amount: '#amount', narration: '#narration' },
  });

  payForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const signals = await session.payload();
    // Your backend forwards `signals` to /v1/session/signals, then scores the payment
    // with session_id = signals.session_id and returns the decision.
    const decision = await fetch('/api/payments', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ...paymentFields(), signals }),
    }).then((r) => r.json());
    if (decision.customer_warning) showWarning(decision.customer_warning);
    session.stop();
  });
</script>
```

The SDK never reads key values or field contents. Keystroke timing is reduced to a count, a mean and a standard deviation.

Try it at `/sdk/demo.html` on a running stack. The demo calls the API from the browser with a key you type in, which is acceptable only for a demo.

## 3. Android (reference)

```kotlin
import android.accessibilityservice.AccessibilityServiceInfo
import android.content.Context
import android.media.AudioManager
import android.view.accessibility.AccessibilityManager

object SentinelSignals {
    // Known remote-control packages. Extend from your threat intelligence.
    private val REMOTE_CONTROL = setOf(
        "com.anydesk.anydeskandroid", "com.teamviewer.quicksupport.market",
        "com.teamviewer.host.market", "com.rustdesk.rustdesk", "com.sand.airdroid",
    )

    fun collect(context: Context): Map<String, Any> {
        val audio = context.getSystemService(Context.AUDIO_SERVICE) as AudioManager
        val onCall = audio.mode == AudioManager.MODE_IN_CALL ||
            audio.mode == AudioManager.MODE_IN_COMMUNICATION        // includes WhatsApp and other VoIP

        val am = context.getSystemService(Context.ACCESSIBILITY_SERVICE) as AccessibilityManager
        val services = am.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK)
            .map { it.resolveInfo.serviceInfo.packageName }
        val remote = services.filter { it in REMOTE_CONTROL }

        return buildMap {
            put("on_call", onCall)
            put("remote_access", remote.isNotEmpty())
            put("remote_access_apps", remote)
            // screen_sharing: on Android 15+, register WindowManager.addScreenRecordingCallback
            // (permission DETECT_SCREEN_RECORDING) and report SCREEN_RECORDING_STATE_VISIBLE.
            // rooted / emulator: use the Play Integrity API verdict from your backend.
        }
    }
}
```

For pasted fields, attach an `OnReceiveContentListener` (or a `TextWatcher` that flags an insertion of more than three characters at once) to the beneficiary and amount fields, and add the field name to `pasted_fields`.

## 4. iOS (reference)

```swift
import CallKit
import UIKit

enum SentinelSignals {
    private static let callObserver = CXCallObserver()

    static func collect(window: UIWindow?) -> [String: Any] {
        let onCall = callObserver.calls.contains { !$0.hasEnded }        // includes CallKit VoIP apps
        let captured: Bool
        if #available(iOS 17.0, *), let scene = window?.windowScene {
            captured = scene.traitCollection.sceneCaptureState == .active
        } else {
            captured = UIScreen.main.isCaptured                        // AirPlay mirroring, recording, broadcast
        }
        return ["on_call": onCall, "screen_sharing": captured]
    }
}
```

iOS doesn't allow third-party remote control, but screen broadcasting to a fraudster is common and is caught by the capture state. Use App Attest from your backend for device integrity.

## 5. Attestation: telling genuine apps from tampered ones

Session signals come from the customer's device. A fraudster with a modified app, or calling the bank's API directly, could report a clean session or none at all. Attestation closes that gap:

- **Android.** The app requests a Play Integrity token with `requestHash` set to the hex SHA-256 of the SentinelNG `session_id`, and sends it as `signals.integrity_token`. With `PLAY_INTEGRITY_PACKAGE` and Google service-account credentials configured, SentinelNG decodes it with Google and checks:
  - the package name;
  - the session binding;
  - freshness (under 10 minutes);
  - the app and device verdicts.

  The token is never stored, only the verdict.
- **iOS, or verification in the bank's own backend.** Verify App Attest (or Play Integrity) there and send `signals.integrity = {verified, provider, app_recognized, device_integrity}`.

| Situation | Reason code |
|---|---|
| Verified, and the app or device is not genuine (or the token is replayed or stale) | `TAMPERED_APP_OR_DEVICE` (+35) |
| Native session without a verified verdict, with rule `attestation_required` on | `UNVERIFIED_APP_SESSION` (+15) |
| Mobile or web payment with no session signals, with rule `session_signals_required` on | `NO_SESSION_SIGNALS` (+10) |

Turn the two rules on once your apps send signals and attestation reliably.

## 6. Customer warnings

`/v1/score` returns at most one warning, chosen by priority:

| Code | Severity | Shown when |
|---|---|---|
| `REMOTE_ACCESS` | stop | remote-control app or screen sharing |
| `SAFE_ACCOUNT_CALL` | stop | `SCAM_COACHING_PATTERN` |
| `REPORTED_RECEIVER` | stop | consortium report or watch-list hit on a party |
| `COLLECTION_ACCOUNT` | caution | `MULE_FAN_IN_PATTERN` |
| `URGENT_REQUEST` | caution | urgency language in the narration |
| `UNUSUAL_PAYMENT` | caution | amount spike **and** first-time payee |

Rules for showing warnings:
- Frozen payments and payments held by a CBN policy control get no warning; the bank contacts the customer, or the app explains the hold, instead.
- To avoid warning fatigue, caution warnings are skipped when the payment would be approved anyway.
- Wording can be replaced per language. Put one file per language in `WARNING_TEMPLATES_DIR` (see `sentinel-ng-core/warning_templates/`): `en.json`, `pcm.json`, `yo.json`, `ha.json`, `ig.json`. The customer's `language` setting, or the SDK's `navigator.language`, picks the file. Only English ships; have native speakers write and test the others.

Show the warning as a blocking step with the cancel button as the primary action. Then report the outcome:

```http
POST /v1/session/warning-response
{"transaction_id": "TXN_123", "response": "cancelled"}
```

The console's overview reports payments stopped by warnings and the value kept.

## 7. Switching off

`session_signals_enabled` and `customer_warnings_enabled` are rules under **Rules & lab → Session and device signals**.
