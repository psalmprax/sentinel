# SentinelNG API Data Parameters

Based on the current implementation in `models.py` and the `API_REFERENCE.md`, here are the data parameters required for the primary SentinelNG APIs:

## 1. Transaction Scoring API
This is the core endpoint used to evaluate the risk of a payment.

*   **Endpoint**: `POST /v1/score`
*   **Required Headers**: `X-Sentinel-Key`
*   **Body Parameters (JSON)**:
    *   `transaction_id` (String, Required): e.g., `"TXN_987654"`
    *   `sender_id` (String, Required): e.g., `"ACC_001"`
    *   `receiver_id` (String, Required): e.g., `"ACC_999"`
    *   `amount` (Float, Required): e.g., `150000.00`
    *   `timestamp` (String, Required): ISO-8601 format, e.g., `"2024-03-05T12:00:00Z"`
    *   `channel` (String, Required): Choose from `ATM`, `POS`, `WEB`, `MOBILE`.
*   **Identity & Device Parameters (Optional but Highly Recommended for Accuracy)**:
    *   `hardware_imei`: Mobile device hardware ID.
    *   `device_fingerprint`: Browser or App unique signature.
    *   `ip_address`: Source IP.
    *   `location`: Physical location string (e.g., `"Lagos, Nigeria"`).
    *   `terminal_id`: ID for ATM or POS hardware.
    *   `currency`: Default is `"NGN"`.
    *   `description`: Transaction narration/metadata.

## 2. Insider Threat (Staff Risk) API
Leads about staff from the bank's own audit events; admin keys only. Nothing acts against an employee automatically.

*   **Ingest**: `POST /v1/staff-activity` with `{"events": [...]}` (`staff_id`, `event_type`, `account_id`, `branch_id`,
    `record_count`, `detail`, `occurred_at`); up to 5,000 per call.
*   **Profile**: `PUT /v1/staff/{staff_id}/profile` with `linked_accounts` and `watchlisted`.
*   **Score**: `GET /v1/insider-score/{staff_id}?days=30`: findings with evidence (see API_REFERENCE.md).

## 3. AI Investigation API
Generates the Generative AI narrative report for a flagged transaction.

*   **Endpoint**: `GET /v1/investigate/{txn_id}`
*   **Path Parameters**:
    *   `txn_id` (String, Required): The ID of the transaction to investigate.
*   **Query Parameters (Optional)**:
    *   `score`: The risk score percentage.
    *   `flags`: Comma-separated list of triggered rules.

## 4. Consortium Mesh Query API
Counts active alerts other member banks shared about an account (no data: `NO_FEDERATION_DATA`).

*   **Endpoint**: `GET /v1/mesh-query/{account_id}`
*   **Path Parameters**:
    *   `account_id` (String, Required): The receiver ID to check across the inter-bank network.

## 5. Account Management (Lockdown) APIs
Enforces "Account Freeze" at the edge.

*   **Endpoint**: `POST /v1/account/{account_id}/freeze`
*   **Path Parameters**:
    *   `account_id` (String, Required): Target account for lockdown.
*   **Query Parameters**:
    *   `reason` (String, Optional): Narration for the freeze (default: `"Suspected Compromise"`).

## 6. Go edge ingestion API
Forwards each payment to the core's full decision within `EDGE_CORE_TIMEOUT_MS` (150 ms) and decides with its own
rules only when the core can't answer in time; such payments are queued for the core and carry
`"core_rescore": "queued"`.

*   **Path (Via Gateway)**: `POST /ingest/score`
*   **Data Parameters**: Identical to the Transaction Scoring API (Modelled to allow direct proxying).

## Summary of Scoring Constants:
*   **Risk Levels**: `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`
*   **Recommended Actions**: `APPROVE`, `MFA_REQUIRED`, `MANUAL_REVIEW`, `ACCOUNT_FREEZE`
