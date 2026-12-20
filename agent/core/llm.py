import os
import requests


def _get_ollama_num_predict() -> int:
    raw = os.getenv("OLLAMA_NUM_PREDICT", "4096").strip()
    try:
        return max(256, int(float(raw or "4096")))
    except Exception:
        return 4096


def _get_ollama_num_ctx() -> int:
    """Đọc kích thước context window cho Ollama từ biến môi trường OLLAMA_NUM_CTX (mặc định 16384)."""
    raw = os.getenv("OLLAMA_NUM_CTX", "16384").strip()
    try:
        return max(2048, int(float(raw or "16384")))
    except Exception:
        return 16384


OLLAMA_API_URL = os.getenv("OLLAMA_API_URL", "http://192.168.63.1:11434/api/chat")
LLM_MODEL = os.getenv("LLM_MODEL", "qwen3.5:4b")
OLLAMA_TIMEOUT = int(os.getenv("OLLAMA_TIMEOUT", "120"))
OLLAMA_NUM_PREDICT = _get_ollama_num_predict()
OLLAMA_NUM_CTX = _get_ollama_num_ctx()


def call_ollama(messages: list, tools: list = None):
    payload = {
        "model": LLM_MODEL,
        "messages": messages,
        "stream": False,
        "options": {
            "temperature": 0.1,
            "num_predict": _get_ollama_num_predict(),
            "num_ctx": _get_ollama_num_ctx(),
        },
    }
    if tools:
        payload["tools"] = tools
    response = requests.post(OLLAMA_API_URL, json=payload, timeout=OLLAMA_TIMEOUT)
    response.raise_for_status()
    return response.json()

