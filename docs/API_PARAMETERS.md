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
Used for documented internal employee monitoring.

*   **Endpoint**: `GET /v1/insider-score/{staff_id}`
*   **Path Parameters**:
    *   `staff_id` (String, Required): The internal employee ID (e.g., `STAFF_ADMIN_01`).

## 3. AI Investigation API
Generates the Generative AI narrative report for a flagged transaction.

*   **Endpoint**: `GET /v1/investigate/{txn_id}`
*   **Path Parameters**:
    *   `txn_id` (String, Required): The ID of the transaction to investigate.
*   **Query Parameters (Optional)**:
    *   `score`: The risk score percentage.
    *   `flags`: Comma-separated list of triggered rules.

## 4. Federated Mesh Query API
Checks the multi-bank intelligence mesh for known mule links.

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

## 6. Go High-Speed Ingestion API
Designed for sub-millisecond processing.

*   **Path (Via Gateway)**: `POST /ingest/score`
*   **Data Parameters**: Identical to the Transaction Scoring API (Modelled to allow direct proxying).

## Summary of Scoring Constants:
*   **Risk Levels**: `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`
*   **Recommended Actions**: `APPROVE`, `MFA_REQUIRED`, `MANUAL_REVIEW`, `ACCOUNT_FREEZE`
