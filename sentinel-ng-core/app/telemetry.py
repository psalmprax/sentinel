"""
OpenTelemetry Distributed Tracing for SentinelNG
================================================
This module provides distributed tracing capabilities for the SentinelNG fraud detection platform.

Usage:
    from app.telemetry import init_telemetry, get_tracer
    
    tracer = get_tracer("sentinel-ng")
    with tracer.start_as_current_span("transaction_processing") as span:
        # Your code here
        span.set_attribute("transaction.id", txn_id)
"""

import os
import logging

from .config import APP_VERSION
from typing import Optional
from opentelemetry import trace
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor, ConsoleSpanExporter
from opentelemetry.sdk.resources import Resource, SERVICE_NAME
from opentelemetry.trace import Status, StatusCode

# Optional exporters/instrumentors: the core SDK is always available (pulled in by
# the agent stack), but the OTLP exporter and instrumentation packages are optional.
try:
    from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import OTLPSpanExporter
except ImportError:  # pragma: no cover - optional dependency
    OTLPSpanExporter = None
try:
    from opentelemetry.instrumentation.logging import LoggingInstrumentor
except ImportError:  # pragma: no cover - optional dependency
    LoggingInstrumentor = None

logger = logging.getLogger("sentinel.telemetry")


class TelemetryConfig:
    """Configuration for OpenTelemetry."""
    
    def __init__(self):
        self.service_name = os.getenv("OTEL_SERVICE_NAME", "sentinel-ng")
        self.otlp_endpoint = os.getenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://localhost:4317")
        self.log_level = os.getenv("OTEL_LOG_LEVEL", "INFO")
        self.enabled = os.getenv("OTEL_ENABLED", "true").lower() == "true"


class SentinelTelemetry:
    """Main telemetry class for SentinelNG."""
    
    _instance: Optional['SentinelTelemetry'] = None
    _initialized = False
    
    def __new__(cls):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance
    
    def __init__(self):
        if not SentinelTelemetry._initialized:
            self.config = TelemetryConfig()
            self.provider = None
            self.tracer = None
            SentinelTelemetry._initialized = True
    
    def init(self) -> None:
        """Initialize OpenTelemetry tracing."""
        if not self.config.enabled:
            logger.info("Telemetry disabled via OTEL_ENABLED=false")
            return
            
        try:
            # Create resource with service name
            resource = Resource.create({
                SERVICE_NAME: self.config.service_name,
                "service.version": os.getenv("APP_VERSION") or APP_VERSION,
                "deployment.environment": os.getenv("ENV", "production")
            })
            
            # Create tracer provider
            self.provider = TracerProvider(resource=resource)
            
            # Add OTLP exporter if configured
            if self.config.otlp_endpoint and OTLPSpanExporter is not None:
                try:
                    otlp_exporter = OTLPSpanExporter(
                        endpoint=self.config.otlp_endpoint,
                        insecure=True
                    )
                    self.provider.add_span_processor(
                        BatchSpanProcessor(otlp_exporter)
                    )
                    logger.info(f"OTLP exporter configured: {self.config.otlp_endpoint}")
                except Exception as e:
                    logger.warning(f"Failed to configure OTLP exporter: {e}")
            
            # Add console exporter for development
            if os.getenv("ENV") == "development":
                self.provider.add_span_processor(
                    BatchSpanProcessor(ConsoleSpanExporter())
                )
            
            # Set global tracer provider
            trace.set_tracer_provider(self.provider)
            
            # Get tracer
            self.tracer = trace.get_tracer(__name__)
            
            # Instrument logging (optional package)
            if LoggingInstrumentor is not None:
                LoggingInstrumentor().instrument(set_logging_format=True)
            
            logger.info(f"Telemetry initialized for service: {self.config.service_name}")
            
        except Exception as e:
            logger.error(f"Failed to initialize telemetry: {e}")
            self.provider = None
    
    def get_tracer(self, name: str = "sentinel-ng"):
        """Get a tracer instance."""
        if self.tracer is None:
            self.init()
        return trace.get_tracer(name)
    
    def create_span(
        self,
        name: str,
        attributes: dict = None,
        status: StatusCode = StatusCode.OK
    ):
        """Create a span with attributes."""
        if self.tracer is None:
            self.init()
            
        span = self.tracer.start_span(name)
        
        if attributes:
            for key, value in attributes.items():
                span.set_attribute(key, value)
        
        span.set_status(Status(status))
        
        return span


# Global instance
telemetry = SentinelTelemetry()


def init_telemetry() -> None:
    """Initialize telemetry - call this at application startup."""
    telemetry.init()


def get_tracer(name: str = "sentinel-ng") -> trace.Tracer:
    """Get a tracer for manual instrumentation."""
    return telemetry.get_tracer(name)


def trace_async(func):
    """Decorator to trace async functions."""
    import functools
    import asyncio
    
    @functools.wraps(func)
    async def wrapper(*args, **kwargs):
        tracer = get_tracer()
        with tracer.start_as_current_span(func.__name__) as span:
            span.set_attribute("function.name", func.__name__)
            try:
                result = await func(*args, **kwargs)
                span.set_status(Status(StatusCode.OK))
                return result
            except Exception as e:
                span.set_status(Status(StatusCode.ERROR), str(e))
                span.record_exception(e)
                raise
    
    return wrapper


def trace_sync(func):
    """Decorator to trace sync functions."""
    import functools
    
    @functools.wraps(func)
    def wrapper(*args, **kwargs):
        tracer = get_tracer()
        with tracer.start_as_current_span(func.__name__) as span:
            span.set_attribute("function.name", func.__name__)
            try:
                result = func(*args, **kwargs)
                span.set_status(Status(StatusCode.OK))
                return result
            except Exception as e:
                span.set_status(Status(StatusCode.ERROR), str(e))
                span.record_exception(e)
                raise
    
    return wrapper


# Span attributes constants for SentinelNG
class SpanAttributes:
    """Standard attributes for SentinelNG spans."""
    
    # Transaction attributes
    TRANSACTION_ID = "sentinel.transaction.id"
    TRANSACTION_AMOUNT = "sentinel.transaction.amount"
    TRANSACTION_CHANNEL = "sentinel.transaction.channel"
    TRANSACTION_CURRENCY = "sentinel.transaction.currency"
    
    # Risk attributes
    RISK_SCORE = "sentinel.risk.score"
    RISK_LEVEL = "sentinel.risk.level"
    RISK_FLAGS = "sentinel.risk.flags"
    
    # Agent attributes
    AGENT_TYPE = "sentinel.agent.type"
    AGENT_TOOL = "sentinel.agent.tool"
    AGENT_DECISION = "sentinel.agent.decision"
    
    # Federation attributes
    FEDERATION_BANK = "sentinel.federation.bank"
    FEDERATION_QUERY_TYPE = "sentinel.federation.query_type"
    
    # Performance attributes
    DURATION_MS = "sentinel.duration.ms"
    CACHE_HIT = "sentinel.cache.hit"
    
    # Error attributes
    ERROR_TYPE = "sentinel.error.type"
    ERROR_MESSAGE = "sentinel.error.message"
