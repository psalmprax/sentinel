"""Compatibility shim: the core-banking client now lives in ``integrations``."""
import logging

from .integrations import core_banking

logger = logging.getLogger("sentinel.core_banking")


class CoreBankingAdapter:
    @property
    def connected(self) -> bool:
        return core_banking.live

    async def reverse_transaction(self, transaction_id: str, reason: str) -> dict:
        """Reverse a settled transaction in the bank's ledger (simulated when CORE_BANKING_URL is unset)."""
        return await core_banking.reverse(transaction_id, reason)


core_adapter = CoreBankingAdapter()
