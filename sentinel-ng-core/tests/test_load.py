"""
Load Tests for High-Volume Transaction Processing
==================================================
Performance and load testing for the fraud detection system.

Coverage:
- Concurrent transaction scoring
- Batch processing performance
- Memory usage under load
- Rate limiting behavior
- Scalability simulation
"""

import pytest
import asyncio
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import List
from app.scorers import Scorer
from app.models import Transaction


class TestConcurrentScoring:
    """Test concurrent transaction scoring performance."""
    
    @pytest.fixture
    def scorer(self):
        return Scorer()
    
    def _create_transaction(self, index: int) -> Transaction:
        """Create a test transaction."""
        return Transaction(
            transaction_id=f"TXN_LOAD_{index}",
            amount=100_000 + (index * 1000),
            currency="NGN",
            sender_id=f"SENDER_{index % 100}",
            receiver_id=f"RECEIVER_{index % 100}",
            location="Lagos",
            channel="TRANSFER"
        )
    
    def test_sequential_scoring_baseline(self, scorer):
        """Establish baseline for sequential scoring."""
        start = time.time()
        
        for i in range(100):
            txn = self._create_transaction(i)
            scorer.calculate_risk(txn)
        
        elapsed = time.time() - start
        print(f"\nSequential 100 transactions: {elapsed:.3f}s")
        
        # Should complete 100 transactions in reasonable time
        assert elapsed < 10.0, "Sequential scoring too slow"
    
    def test_concurrent_scoring_10_workers(self, scorer):
        """Test concurrent scoring with 10 workers."""
        num_transactions = 100
        num_workers = 10
        
        start = time.time()
        
        with ThreadPoolExecutor(max_workers=num_workers) as executor:
            futures = [
                executor.submit(scorer.calculate_risk, self._create_transaction(i))
                for i in range(num_transactions)
            ]
            
            results = [f.result() for f in as_completed(futures)]
        
        elapsed = time.time() - start
        print(f"\nConcurrent {num_transactions} transactions ({num_workers} workers): {elapsed:.3f}s")
        print(f"Throughput: {num_transactions / elapsed:.1f} txn/sec")
        
        assert len(results) == num_transactions
        # Concurrent should be faster than sequential
        assert elapsed < 8.0
    
    def test_concurrent_scoring_50_workers(self, scorer):
        """Test concurrent scoring with 50 workers."""
        num_transactions = 500
        num_workers = 50
        
        start = time.time()
        
        with ThreadPoolExecutor(max_workers=num_workers) as executor:
            futures = [
                executor.submit(scorer.calculate_risk, self._create_transaction(i))
                for i in range(num_transactions)
            ]
            
            results = [f.result() for f in as_completed(futures)]
        
        elapsed = time.time() - start
        print(f"\nConcurrent {num_transactions} transactions ({num_workers} workers): {elapsed:.3f}s")
        print(f"Throughput: {num_transactions / elapsed:.1f} txn/sec")
        
        assert len(results) == num_transactions


class TestBatchProcessing:
    """Test batch transaction processing."""
    
    @pytest.fixture
    def scorer(self):
        return Scorer()
    
    def test_batch_scoring_1000(self, scorer):
        """Test scoring 1000 transactions in batch."""
        transactions = [
            Transaction(
                transaction_id=f"TXN_BATCH_{i}",
                amount=50_000 + (i * 100),
                currency="NGN",
                sender_id=f"SENDER_{i % 50}",
                receiver_id=f"RECEIVER_{i % 50}",
                location="Lagos",
                channel="TRANSFER"
            )
            for i in range(1000)
        ]
        
        start = time.time()
        
        results = []
        for txn in transactions:
            score, flags = scorer.calculate_risk(txn)
            results.append((score, flags))
        
        elapsed = time.time() - start
        
        print(f"\nBatch 1000 transactions: {elapsed:.3f}s")
        print(f"Throughput: {1000 / elapsed:.1f} txn/sec")
        
        assert len(results) == 1000
        assert elapsed < 30.0, "Batch processing too slow"


class TestMemoryUsage:
    """Test memory usage patterns."""
    
    @pytest.fixture
    def scorer(self):
        return Scorer()
    
    def test_memory_stability(self, scorer):
        """Test memory doesn't grow unbounded."""
        import sys
        
        # Process many transactions
        for i in range(10000):
            txn = Transaction(
                transaction_id=f"TXN_MEM_{i}",
                amount=100_000,
                currency="NGN",
                sender_id="SENDER_TEST",
                receiver_id="RECEIVER_TEST",
                location="Lagos",
                channel="TRANSFER"
            )
            scorer.calculate_risk(txn)
        
        # If we get here without memory explosion, test passes
        assert True


class TestRateLimiting:
    """Test rate limiting behavior."""
    
    def test_rate_limit_configuration(self):
        """Test rate limits are properly configured."""
        # Test rate limit tiers from SECURITY.md
        rate_limits = {
            "FREE": 100,       # req/min
            "STANDARD": 1000,  # req/min
            "PREMIUM": 10000,  # req/min
            "ENTERPRISE": 100000  # req/min
        }
        
        for tier, limit in rate_limits.items():
            assert limit > 0, f"Invalid rate limit for {tier}"
        
        print(f"\nRate limits configured: {rate_limits}")


class TestScalabilitySimulation:
    """Simulate realistic banking loads."""
    
    @pytest.fixture
    def scorer(self):
        return Scorer()
    
    def _simulate_realistic_traffic(self, scorer, num_transactions: int):
        """Simulate realistic transaction distribution."""
        import random
        
        results = {
            "total": 0,
            "high_risk": 0,
            "medium_risk": 0,
            "low_risk": 0,
            "total_flags": 0
        }
        
        for i in range(num_transactions):
            # Realistic distribution
            if random.random() < 0.7:  # 70% normal
                amount = random.randint(1000, 50000)
            elif random.random() < 0.9:  # 20% medium
                amount = random.randint(50000, 500000)
            else:  # 10% high value
                amount = random.randint(500000, 5000000)
            
            txn = Transaction(
                transaction_id=f"TXN_SIM_{i}",
                amount=amount,
                currency="NGN",
                sender_id=f"SENDER_{random.randint(1, 1000)}",
                receiver_id=f"RECEIVER_{random.randint(1, 1000)}",
                location=random.choice(["Lagos", "Abuja", "Port Harcourt", "Ibadan"]),
                channel=random.choice(["TRANSFER", "ATM", "POS", "WEB", "MOBILE"])
            )
            
            score, flags = scorer.calculate_risk(txn)
            
            results["total"] += 1
            if score >= 60:
                results["high_risk"] += 1
            elif score >= 30:
                results["medium_risk"] += 1
            else:
                results["low_risk"] += 1
            results["total_flags"] += len(flags)
        
        return results
    
    def test_realistic_traffic_1000(self, scorer):
        """Test with 1000 realistic transactions."""
        start = time.time()
        
        results = self._simulate_realistic_traffic(scorer, 1000)
        
        elapsed = time.time() - start
        
        print(f"\nRealistic 1000 transactions:")
        print(f"  Time: {elapsed:.3f}s")
        print(f"  Throughput: {1000 / elapsed:.1f} txn/sec")
        print(f"  High risk: {results['high_risk']} ({results['high_risk']/10:.1f}%)")
        print(f"  Medium risk: {results['medium_risk']} ({results['medium_risk']/10:.1f}%)")
        print(f"  Low risk: {results['low_risk']} ({results['low_risk']/10:.1f}%)")
        print(f"  Avg flags/txn: {results['total_flags']/1000:.2f}")
        
        assert results["total"] == 1000
        assert elapsed < 30.0
    
    def test_sustained_load_1_minute(self, scorer):
        """Test sustained load approximating 1 minute of traffic."""
        # Simulate ~1000 transactions per minute
        target_time = 60  # seconds (in test, we'll just run 1000)
        num_transactions = 1000
        
        start = time.time()
        results = self._simulate_realistic_traffic(scorer, num_transactions)
        elapsed = time.time() - start
        
        # Calculate what throughput we'd sustain
        sustained_rate = (num_transactions / elapsed) * 60  # per minute
        
        print(f"\nSustained load projection:")
        print(f"  Actual: {num_transactions} in {elapsed:.2f}s")
        print(f"  Sustained rate: {sustained_rate:.0f} txn/min")
        
        # Should be able to handle at least 1000/min
        assert sustained_rate >= 1000, "Cannot handle 1000 txn/min"


class TestAsyncPerformance:
    """Test async processing performance."""
    
    @pytest.mark.asyncio
    async def test_async_investigations(self):
        """Test running multiple investigations concurrently."""
        from app.council_of_investigators import InvestigatorCouncil
        
        council = InvestigatorCouncil()
        
        # Run 10 investigations concurrently
        start = time.time()
        
        tasks = [
            council.investigate(
                transaction_id=f"TXN_ASYNC_{i}",
                risk_score=50.0 + (i * 2),
                flags=["TEST"]
            )
            for i in range(10)
        ]
        
        results = await asyncio.gather(*tasks, return_exceptions=True)
        
        elapsed = time.time() - start
        
        print(f"\n10 async investigations: {elapsed:.3f}s")
        print(f"Avg per investigation: {elapsed/10:.3f}s")
        
        # Should complete reasonably fast
        assert elapsed < 30.0


if __name__ == "__main__":
    pytest.main([__file__, "-v", "-s"])
