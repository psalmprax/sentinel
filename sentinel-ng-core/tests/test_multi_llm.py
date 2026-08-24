import os
import pytest
from unittest.mock import MagicMock, patch
from app.council_of_investigators import get_llm, clear_llm_cache

def test_llm_factory_google():
    clear_llm_cache()
    with patch.dict(os.environ, {"SENTINEL_LLM_PROVIDER": "google", "GEMINI_API_KEY": "valid_key_more_than_20_chars"}):
        llm = get_llm()
        assert llm is not None

def test_llm_factory_openai():
    clear_llm_cache()
    with patch.dict(os.environ, {"SENTINEL_LLM_PROVIDER": "openai", "OPENAI_API_KEY": "test_key"}):
        with patch("langchain_openai.ChatOpenAI") as mock_openai:
            llm = get_llm()
            assert llm is not None
            mock_openai.assert_called()

def test_llm_factory_anthropic():
    clear_llm_cache()
    with patch.dict(os.environ, {"SENTINEL_LLM_PROVIDER": "anthropic", "ANTHROPIC_API_KEY": "test_key"}):
        with patch("langchain_anthropic.ChatAnthropic") as mock_anthropic:
            llm = get_llm()
            assert llm is not None
            mock_anthropic.assert_called()

def test_llm_factory_rejects_invalid_provider_outside_test_mode():
    clear_llm_cache()
    with patch.dict(os.environ, {"ENV": "production", "SENTINEL_LLM_PROVIDER": "invalid"}):
        with pytest.raises((ValueError, RuntimeError), match="provider"):
            get_llm()


def test_llm_factory_explicit_test_provider():
    clear_llm_cache()
    with patch.dict(os.environ, {"ENV": "test", "SENTINEL_LLM_PROVIDER": "test"}):
        llm = get_llm()
        assert "Mock" in str(type(llm))
        assert "Mock" in llm.invoke("hello").content
