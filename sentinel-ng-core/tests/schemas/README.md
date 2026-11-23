# Regulator schemas used by the tests

| File | What it is | Where it came from |
|---|---|---|
| `fincen/EFL_SARXBatchSchema.xsd` | FinCEN SAR XML batch schema 2.0, version 1.2 (12/17/2021), the version named in its header | FinCEN publishes it at `https://www.fincen.gov/sites/default/files/schema/base/EFL_SARXBatchSchema.xsd`; this copy comes from the moov-io/fincen repository (`data/xsd/`), byte for byte |
| `goaml/goAMLSchema-published-v2.0.xsd` | A national FIU's goAML report schema (its SWIFT pattern requires `LK`) | KasunHewagamaDFCC/GOAML_Validator on GitHub, `src/goAMLSchema-Version_2.0.xsd` |

`tests/test_global.py::TestFilingSchemas` validates generated filings against both.

What schema validation does and does not prove:

- **FinCEN:** the batch is structurally valid. BSA E-Filing also applies business rules (its A/C/F error codes) that the XSD can't express. Submit test batches to the BSA E-Filing test environment before filing for real.
- **goAML:** each FIU customises goAML. The lookup tables (transaction modes, funds codes, countries, indicators) and some patterns are its own. The test sets this FIU's codes through `GOAML_TRANSMODE_MAP`, `GOAML_FUNDS_CODES`, `GOAML_INDICATOR_MAP` and `GOAML_DEFAULT_INDICATOR`, which shows the structure is right and the lookups are configurable.
  - Before going live, validate against your own FIU's XSD: drop it in `tests/schemas/goaml/` and point the test at it.
  - SentinelNG writes both accounts as `t_from`/`t_to`. The `*_my_client` blocks need KYC fields from core banking (account type and status, signatory), so the analyst completes them in goAML Web after uploading the XML.
