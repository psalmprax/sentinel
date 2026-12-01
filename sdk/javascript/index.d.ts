// Type declarations for @sentinel/sdk. Every request field except the first six is optional: send only what
// you have, and the API applies its defaults (for example, an unset currency is the bank's reporting currency).

export interface Transaction {
    transaction_id: string;
    sender_id: string;
    receiver_id: string;
    amount: number;
    timestamp: string;               // ISO 8601
    channel: string;                 // MOBILE, WEB, USSD, POS, ATM, SWIFT, ...
    currency?: string;               // ISO 4217; unset = reporting currency
    direction?: 'outflow' | 'inflow';
    session_id?: string;             // links the payment to session signals (coaching cues, remote access)
    description?: string;
    hardware_imei?: string;
    device_fingerprint?: string;
    ip_address?: string;
    location?: string;
    terminal_id?: string;
    mandate_id?: string;
    // Names and countries: payee checks, sanctions screening, cross-border and mule typologies
    sender_name?: string;
    receiver_name?: string;
    sender_country?: string;         // ISO 3166-1 alpha-2
    receiver_country?: string;
    // Each party's bank: a BIC or the national bank/sort/routing code, and its name (filings need them)
    sender_bank_code?: string;
    sender_bank_name?: string;
    receiver_bank_code?: string;
    receiver_bank_name?: string;
    // Confirmation of Payee / Verification of Payee result from your scheme, if you ran one
    payee_name_verdict?: 'MATCH' | 'CLOSE_MATCH' | 'NO_MATCH' | 'UNAVAILABLE' | string;
    payee_check_code?: string;
    payee_account_type?: 'personal' | 'business';
    payee_risk_score?: number;       // 0-100 from a payee-risk provider
    sender_balance?: number;         // available balance before this payment
    initiation?: 'push' | 'request_to_pay' | 'qr' | 'standing_order' | 'card' | 'direct_debit';
    sender_phone?: string;           // E.164, for the operator SIM-swap check
    ussd_imsi?: string;
    ussd_lac?: string;
    voice_sample_hash?: string;
    crypto_asset?: string;
    vasp_name?: string;
    vasp_jurisdiction?: string;
    mcc?: string;
    terminal_tenure_days?: number;
    video_facial_jitter?: number;
    video_texture_entropy?: number;
    video_blink_rate_bpm?: number;
    video_audio_sync_diff_ms?: number;
}

export interface Typology {
    code: string;
    name: string;
    family?: string;
    confidence: number;
    signals?: string[];
}

export interface ReasonCode {
    code: string;
    points?: number;
    description?: string;
    [key: string]: unknown;
}

export interface RiskAssessment {
    id?: number;
    transaction_id: string;
    risk_score: number;
    risk_level: string;
    recommended_action: string;
    flags: string;
    analysis: string;
    created_at?: string;
    ml_score?: number | null;
    reason_codes: ReasonCode[];
    investigation_id?: number | null;
    shadow?: Record<string, unknown> | null;
    /** The scam warning to show before releasing the payment. */
    customer_warning?: Record<string, unknown> | null;
    /** Refuse the payment when non-empty (limits, device caps, opt-outs). */
    policy_blocks: Record<string, unknown>[];
    /** Present when the payment must not settle until reviewed: hold_id, expires_at, expiry policy. */
    hold?: Record<string, unknown> | null;
    /** Scam or fraud typologies the signals point to, most likely first. */
    typologies: Typology[];
}

export type SensitiveAction = 'login' | 'add_beneficiary' | 'change_phone' | 'change_email' | 'reset_credentials'
    | 'enrol_device' | 'high_value_payment';

export interface AccessFields {
    device_id?: string;
    ip_address?: string;
    session_id?: string;             // links session SDK signals (remote access, screen sharing, a call)
    phone?: string;                  // E.164, for the SIM-swap check
}

export interface SessionRisk {
    account_id: string;
    risk_score: number;
    flags: string[];
    account_frozen: boolean;
    history: { known_devices: number; known_networks: number; first_access: boolean };
    failed_logins_15m: number;
    recommended_action?: 'ALLOW' | 'STEP_UP' | 'DENY';
    [key: string]: unknown;
}

export interface AuthorizeResult extends SessionRisk {
    action: SensitiveAction;
    decision: 'ALLOW' | 'STEP_UP' | 'DENY';
    /** Methods the situation has not compromised, strongest first (SMS OTP is dropped after a SIM swap). */
    step_up_methods: string[];
    reasons: string[];
    thresholds: { step_up: number; deny: number };
}

export interface StaffEvent {
    staff_id: string;
    event_type: 'customer_lookup' | 'contact_change' | 'account_change' | 'override' | 'export' | 'login';
    occurred_at: string;             // ISO 8601
    account_id?: string;
    branch_id?: string;
    record_count?: number;
    [key: string]: unknown;
}

export interface InsiderFinding {
    code: string;
    points: number;
    evidence: Record<string, unknown>;
}

export interface InsiderScore {
    staff_id: string;
    window_days: number;
    events: number;
    risk_score: number;
    status: 'FLAGGED' | 'WATCH' | 'CLEAN';
    findings: InsiderFinding[];
    alerts: string[];
}

export interface ClientOptions {
    timeoutMs?: number;
    maxRetries?: number;
}

export class SentinelError extends Error {}
export class SentinelAuthError extends SentinelError {}
export class SentinelConnectionError extends SentinelError {}
export class SentinelAPIError extends SentinelError {
    statusCode: number;
    detail: unknown;
}

export class SentinelClient {
    constructor(apiKey: string, baseUrl?: string, options?: ClientOptions);
    scoreTransaction(txn: Transaction): Promise<RiskAssessment>;
    onboardIdentity(regData: Record<string, unknown>): Promise<Record<string, unknown>>;
    authorize(accountId: string, action?: SensitiveAction, fields?: AccessFields): Promise<AuthorizeResult>;
    sessionCheck(accountId: string, event?: string, fields?: AccessFields): Promise<SessionRisk>;
    reportStaffActivity(events: StaffEvent[]): Promise<{ accepted: number }>;
    insiderScore(staffId: string, days?: number): Promise<InsiderScore>;
    insiderLeads(days?: number): Promise<{ window_days: number; staff_with_activity: number; leads: InsiderScore[] }>;
    openInsiderCase(staffId: string, days?: number): Promise<{ case_id: string; created: boolean; [key: string]: unknown }>;
    scoreCrossBorder(payment: Record<string, unknown>): Promise<{ flags: string[]; [key: string]: unknown }>;
}

export default SentinelClient;
