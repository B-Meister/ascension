"""Unified Inference Provider Architecture.

This module defines an abstraction layer (`InferenceProvider`) and multiple concrete
implementations to standardize interactions across diverse local AI execution backends.
It supports standard engines like Ollama, as well as highly optimized enterprise-grade
engines such as vLLM, SGLang, native llama.cpp, and specifically the Atlas engine
(optimized for NVIDIA GB10 Blackwell hardware). This unified factory pattern allows
the application to seamlessly hot-swap inference backends based on deployment
environments or performance requirements without altering downstream logic.
"""

from functools import wraps
import time
from abc import ABC, abstractmethod
import typing
from typing import Optional
from modules.config import Config
from modules.logger import get_logger

# Optional dependencies for new engines
try:
    import openai
except ImportError:
    openai = None  # type: ignore

try:
    from llama_cpp import Llama
except ImportError:
    Llama = None

import ollama

logger = get_logger("ascension.inference")


def _translate_format_to_response_format(format_value):
    """Translates the Ollama-style `format` kwarg (passed by
    `AIEngine.generate_structured_data`/`generate_structured_data_stream`) into the
    `response_format` parameter understood by OpenAI-compatible servers (llama-server,
    vLLM, SGLang, Atlas).

    `format_value` is either a JSON schema dict (native structured-output attempt) or
    the literal string "json" (fallback, unconstrained JSON mode). Returns None when
    there is nothing to translate, in which case the caller should omit
    `response_format` entirely rather than send a null/invalid value.
    """
    if not format_value:
        return None
    if isinstance(format_value, dict):
        schema_name = format_value.get("title") or "response"
        return {
            "type": "json_schema",
            "json_schema": {"name": schema_name, "schema": format_value},
        }
    if format_value == "json":
        return {"type": "json_object"}
    return None


def retry_inference(max_retries: int = 3, delay: float = 2.0):
    """Decorator to inject resilience into LLM generation calls.

    Wraps the underlying inference generation methods with an automatic retry
    mechanism to handle transient connection issues or brief server overloads.

    Args:
        max_retries (int): The maximum number of attempts before propagating the error.
        delay (float): The delay in seconds between retries.
    """

    def decorator(func):
        @wraps(func)
        def wrapper(self, *args, **kwargs):
            stream = kwargs.get("stream", False)
            retries = 0
            while retries < max_retries:
                try:
                    result = func(self, *args, **kwargs)
                    if stream:
                        # For streaming, we test the first chunk to catch immediate
                        # connection errors
                        try:
                            # Actually, we can't easily peek without breaking the generator.
                            # Just return the generator and assume stream errors are
                            # handled downstream.
                            return result
                        except Exception:
                            pass  # nosec B110
                    return result
                except Exception as e:
                    retries += 1
                    if retries >= max_retries:
                        logger.error(
                            f"Inference failed after {max_retries} retries: {e}"
                        )
                        raise e
                    logger.warning(
                        f"Inference error, retrying ({retries}/{max_retries}) in {delay}s: {e}"
                    )
                    time.sleep(delay)

        return wrapper

    return decorator


class InferenceProvider(ABC):
    """Abstract base class for LLM inference providers."""

    @abstractmethod
    def generate(
        self,
        prompt: str,
        system_prompt: str,
        stream: bool = False,
        model: Optional[str] = None,
        **kwargs,
    ):
        """Generates a response from the model.

        Args:
            prompt: The user prompt to send.
            system_prompt: The system prompt for context.
            stream: Whether to stream the response.
            model: Optional model override. If provided, use this model
                   instead of the provider's default model.
            **kwargs: Additional provider-specific options.
        """

    @abstractmethod
    def is_available(self) -> bool:
        """Checks if the inference engine is available and responsive."""

    def get_loaded_models(self) -> typing.List[str]:
        """Returns the list of model names currently loaded in memory/VRAM."""
        return []


class OllamaProvider(InferenceProvider):
    """Default inference provider using local Ollama instance."""

    def __init__(self, model_name: str, options: dict):
        self.model_name = model_name
        self.options = options

    @retry_inference()
    def generate(
        self,
        prompt: str,
        system_prompt: str,
        stream: bool = False,
        model: Optional[str] = None,
        **kwargs,
    ):
        opts = kwargs.get("options", self.options)
        active_model = model or self.model_name
        if model and model != self.model_name:
            logger.info(
                f"Ollama using override model '{active_model}' instead of default '{self.model_name}'"
            )

        user_message = {"role": "user", "content": prompt}
        images = kwargs.get("images")
        if images:
            user_message["images"] = images

        chat_kwargs = {
            "model": active_model,
            "messages": [
                {"role": "system", "content": system_prompt},
                user_message,
            ],
            "stream": stream,
            "options": opts,
            "keep_alive": Config.OLLAMA_KEEP_ALIVE,
        }
        # Forward any additional kwargs (like 'format' for structured JSON output)
        for k, v in kwargs.items():
            if k not in chat_kwargs and k not in ("options", "num_predict", "images"):
                chat_kwargs[k] = v

        return ollama.chat(**chat_kwargs)

    def is_available(self) -> bool:
        try:
            ollama.list()
            return True
        except Exception as e:
            logger.debug(f"Ollama connection check failed: {e}")
            return False

    def get_loaded_models(self) -> typing.List[str]:
        """Returns the list of model names currently loaded in memory/VRAM in Ollama."""
        try:
            resp = ollama.ps()
            models = getattr(resp, "models", None)
            if models is None and isinstance(resp, dict):
                models = resp.get("models", [])
            loaded = []
            for m in (models or []):
                name = getattr(m, "model", None) or getattr(m, "name", None)
                if not name and isinstance(m, dict):
                    name = m.get("model") or m.get("name")
                if name:
                    loaded.append(name)
            return loaded
        except Exception as e:
            logger.debug(f"Ollama get_loaded_models check failed: {e}")
            return []


class VLLMProvider(InferenceProvider):
    """Inference provider connecting to an OpenAI-compatible vLLM server."""

    def __init__(self, model_name: str, endpoint: str, options: dict):
        self.model_name = model_name
        self.endpoint = endpoint
        self.options = options
        if openai is not None:
            self.client = openai.OpenAI(
                base_url=self.endpoint, api_key="vllm", timeout=Config.AI_HTTP_CLIENT_TIMEOUT
            )
        else:
            self.client = None

    @retry_inference()
    def generate(
        self,
        prompt: str,
        system_prompt: str,
        stream: bool = False,
        model: Optional[str] = None,
        **kwargs,
    ):
        opts = kwargs.get("options", self.options)
        active_model = model or self.model_name
        if model and model != self.model_name:
            logger.info(
                f"vLLM using override model '{active_model}' instead of default '{self.model_name}'"
            )
        if not self.client:
            raise Exception(
                "openai library not installed. Install with: pip install openai"
            )

        user_content: typing.Union[str, typing.List[typing.Dict[str, typing.Any]]] = prompt
        images = kwargs.get("images")
        if images:
            user_content = [{"type": "text", "text": prompt}]
            for b64 in images:
                user_content.append({
                    "type": "image_url",
                    "image_url": {"url": f"data:image/jpeg;base64,{b64}"}
                })

        messages: typing.List[typing.Any] = [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_content},
        ]
        create_kwargs = {
            "model": active_model,
            "messages": messages,
            "stream": stream,
            "temperature": opts.get("temperature", 0.3),
            "top_p": opts.get("top_p", 0.9),
        }
        # Cap max_tokens at a generous-but-finite default when not explicitly set.
        # Fully unbounded (relying on the server's own context limit) sounds nice
        # for avoiding mid-JSON truncation, but in practice risks a single call
        # running for the model's *entire* remaining context on slow hardware --
        # tens of minutes with nothing stopping it -- if the response_format/
        # json_schema constraint below isn't honored for some reason (older
        # server builds) or the prompt has no natural stopping point. 4096 has
        # proven sufficient even for the largest structured schemas in this app
        # once response_format is actually applied (see _translate_format_to_response_format).
        create_kwargs["max_tokens"] = opts.get("num_predict", 4096)
        response_format = _translate_format_to_response_format(kwargs.get("format"))
        if response_format:
            create_kwargs["response_format"] = response_format
        response = self.client.chat.completions.create(**create_kwargs)

        if stream:

            def vllm_stream_generator():
                for chunk in response:
                    if chunk.choices and chunk.choices[0].delta.content:
                        yield {"message": {"content": chunk.choices[0].delta.content}}

            return vllm_stream_generator()
        else:
            from typing import cast, Any

            r_any = cast(Any, response)
            content = (
                r_any.choices[0].message.content
                if getattr(r_any, "choices", None)
                else ""
            )
            return {"message": {"content": content}}

    def is_available(self) -> bool:
        if not self.client:
            return False
        try:
            self.client.models.list()
            return True
        except Exception as e:
            logger.debug(f"vLLM connection check failed: {e}")
            return False


class AtlasProvider(InferenceProvider):
    """Inference provider for the Atlas engine — purpose-built for GB10 Blackwell.

    Atlas is a Rust + CUDA inference engine optimized for NVIDIA GB10 Grace Blackwell
    Superchip (SM 12.1). It delivers ~110-130 tok/s for 35B models using native NVFP4
    and FP8 precision, compared to ~35-40 tok/s from Ollama on the same hardware.

    Atlas exposes an OpenAI-compatible API, so this provider extends the same pattern
    as VLLMProvider. Any OpenAI-compatible server (SGLang, TensorRT-LLM, etc.) can
    also be used with this provider by changing the endpoint URL.

    Key advantages:
    - Hand-tuned CUDA kernels for SM 12.1 (Blackwell architecture)
    - Native NVFP4/FP8 precision (standard GGUF can't leverage these)
    - Built-in MTP speculative decoding
    - Cold start under 2 minutes, ~2.5 GB footprint
    - 3x+ faster than Ollama on GB10 hardware
    """

    def __init__(self, model_name: str, endpoint: str, options: dict):
        self.model_name = model_name
        self.endpoint = endpoint
        self.options = options
        if openai is not None:
            self.client = openai.OpenAI(
                base_url=self.endpoint,
                api_key=Config.ATLAS_API_KEY or "atlas-local",
                timeout=Config.AI_HTTP_CLIENT_TIMEOUT,
            )
        else:
            self.client = None

    @retry_inference()
    def generate(
        self,
        prompt: str,
        system_prompt: str,
        stream: bool = False,
        model: Optional[str] = None,
        **kwargs,
    ):
        opts = kwargs.get("options", self.options)
        active_model = model or self.model_name
        if model and model != self.model_name:
            logger.info(
                f"Atlas using override model '{active_model}' instead of default '{self.model_name}'"
            )
        if not self.client:
            raise Exception(
                "openai library not installed. Install with: pip install openai"
            )

        user_content: typing.Union[str, typing.List[typing.Dict[str, typing.Any]]] = prompt
        images = kwargs.get("images")
        if images:
            user_content = [{"type": "text", "text": prompt}]
            for b64 in images:
                user_content.append({
                    "type": "image_url",
                    "image_url": {"url": f"data:image/jpeg;base64,{b64}"}
                })

        # Build request with Atlas-specific parameters
        create_kwargs = {
            "model": active_model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_content},
            ],
            "stream": stream,
            "temperature": opts.get("temperature", 0.3),
            "top_p": opts.get("top_p", 0.9),
        }
        # Only pass max_tokens if explicitly set (Atlas handles defaults well)
        num_predict = opts.get("num_predict", -1)
        if num_predict > 0:
            create_kwargs["max_tokens"] = num_predict

        # Atlas supports repeat_penalty via extra_body
        repeat_penalty = opts.get("repeat_penalty")
        if repeat_penalty and repeat_penalty != 1.0:
            create_kwargs["extra_body"] = {"repetition_penalty": repeat_penalty}

        response_format = _translate_format_to_response_format(kwargs.get("format"))
        if response_format:
            create_kwargs["response_format"] = response_format

        response = self.client.chat.completions.create(**create_kwargs)

        if stream:

            def atlas_stream_generator():
                for chunk in response:
                    if chunk.choices and chunk.choices[0].delta.content:
                        yield {"message": {"content": chunk.choices[0].delta.content}}

            return atlas_stream_generator()
        else:
            from typing import cast, Any

            r_any = cast(Any, response)
            content = (
                r_any.choices[0].message.content
                if getattr(r_any, "choices", None)
                else ""
            )
            return {"message": {"content": content}}

    def is_available(self) -> bool:
        if not self.client:
            return False
        try:
            self.client.models.list()
            return True
        except Exception as e:
            logger.debug(f"Atlas connection check failed: {e}")
            return False


class LlamaCPPProvider(InferenceProvider):
    """Inference provider using native llama.cpp in python.

    Enhanced with Flash Attention and KV cache quantization support
    for better performance on modern hardware.
    """

    def __init__(self, model_path: str, options: dict):
        self.model_path = model_path
        self.options = options
        self.llm = None

    def _init_llm(self, opts: dict):
        if not self.llm and Llama is not None:
            try:
                init_kwargs = {
                    "model_path": self.model_path,
                    "n_ctx": opts.get("num_ctx", 4096),
                    "n_gpu_layers": -1,  # Use all available GPU layers
                    "verbose": False,
                }
                # Enable Flash Attention if configured (significant speedup)
                if Config.LLAMACPP_FLASH_ATTENTION:
                    init_kwargs["flash_attn"] = True
                # KV cache quantization (reduces VRAM for long contexts)
                kv_type = getattr(Config, "LLAMACPP_KV_CACHE_TYPE", None)
                if kv_type and kv_type != "f16":
                    # llama-cpp-python supports type_k and type_v for KV cache
                    # Map string names to llama.cpp type constants
                    kv_type_map = {"q8_0": 8, "q4_0": 2, "f16": 1}
                    kv_int = kv_type_map.get(kv_type, 1)
                    init_kwargs["type_k"] = kv_int
                    init_kwargs["type_v"] = kv_int

                self.llm = Llama(**init_kwargs)
                logger.info(
                    f"LlamaCPP model loaded: {self.model_path} "
                    f"(flash_attn={init_kwargs.get('flash_attn', False)}, "
                    f"kv_cache={kv_type or 'f16'})"
                )
            except Exception as e:
                logger.error(f"Failed to load LlamaCPP model: {e}")

    @retry_inference()
    def generate(
        self,
        prompt: str,
        system_prompt: str,
        stream: bool = False,
        model: Optional[str] = None,
        **kwargs,
    ):
        opts = kwargs.get("options", self.options)
        if model and model != self.model_path:
            logger.warning(
                f"LlamaCPP cannot switch models at runtime. "
                f"Requested '{model}' but using already-loaded model '{self.model_path}'. "
                f"Ignoring model override."
            )
        if Llama is None:
            raise Exception(
                "llama-cpp-python not installed. Install with: pip install llama-cpp-python"
            )

        self._init_llm(opts)
        if not self.llm:
            raise Exception(f"Failed to initialize Llama model from {self.model_path}")

        messages = [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": prompt},
        ]

        create_kwargs = {
            "messages": messages,
            "stream": stream,
            "temperature": opts.get("temperature", 0.3),
            "top_p": opts.get("top_p", 0.9),
        }
        # Cap max_tokens at a generous-but-finite default when not explicitly set.
        # Fully unbounded (relying on the server's own context limit) sounds nice
        # for avoiding mid-JSON truncation, but in practice risks a single call
        # running for the model's *entire* remaining context on slow hardware --
        # tens of minutes with nothing stopping it -- if the response_format/
        # json_schema constraint below isn't honored for some reason (older
        # server builds) or the prompt has no natural stopping point. 4096 has
        # proven sufficient even for the largest structured schemas in this app
        # once response_format is actually applied (see _translate_format_to_response_format).
        create_kwargs["max_tokens"] = opts.get("num_predict", 4096)
        response_format = _translate_format_to_response_format(kwargs.get("format"))
        if response_format:
            create_kwargs["response_format"] = response_format
        response = self.llm.create_chat_completion(**create_kwargs)

        if stream:

            def llama_stream_generator():
                for chunk in response:
                    if "choices" in chunk and chunk["choices"]:
                        delta = chunk["choices"][0].get("delta", {})
                        if "content" in delta:
                            yield {"message": {"content": delta["content"]}}

            return llama_stream_generator()
        else:
            content = (
                response["choices"][0]["message"]["content"]
                if response.get("choices")
                else ""
            )
            return {"message": {"content": content}}

    def is_available(self) -> bool:
        import os
        return Llama is not None and os.path.exists(self.model_path)


class SGLangProvider(InferenceProvider):
    """Inference provider connecting to an SGLang server."""

    def __init__(self, model_name: str, endpoint: str, options: dict):
        self.model_name = model_name
        self.endpoint = endpoint
        self.options = options
        if openai is not None:
            self.client = openai.OpenAI(
                base_url=self.endpoint, api_key="sglang", timeout=Config.AI_HTTP_CLIENT_TIMEOUT
            )
        else:
            self.client = None

    @retry_inference()
    def generate(
        self,
        prompt: str,
        system_prompt: str,
        stream: bool = False,
        model: Optional[str] = None,
        **kwargs,
    ):
        opts = kwargs.get("options", self.options)
        active_model = model or self.model_name
        if model and model != self.model_name:
            logger.info(
                f"SGLang using override model '{active_model}' instead of default '{self.model_name}'"
            )
        if not self.client:
            raise Exception(
                "openai library not installed. Install with: pip install openai"
            )

        user_content: typing.Union[str, typing.List[typing.Dict[str, typing.Any]]] = prompt
        images = kwargs.get("images")
        if images:
            user_content = [{"type": "text", "text": prompt}]
            for b64 in images:
                user_content.append({
                    "type": "image_url",
                    "image_url": {"url": f"data:image/jpeg;base64,{b64}"}
                })

        messages: typing.List[typing.Any] = [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_content},
        ]
        create_kwargs = {
            "model": active_model,
            "messages": messages,
            "stream": stream,
            "temperature": opts.get("temperature", 0.3),
            "top_p": opts.get("top_p", 0.9),
        }
        # Cap max_tokens at a generous-but-finite default when not explicitly set.
        # Fully unbounded (relying on the server's own context limit) sounds nice
        # for avoiding mid-JSON truncation, but in practice risks a single call
        # running for the model's *entire* remaining context on slow hardware --
        # tens of minutes with nothing stopping it -- if the response_format/
        # json_schema constraint below isn't honored for some reason (older
        # server builds) or the prompt has no natural stopping point. 4096 has
        # proven sufficient even for the largest structured schemas in this app
        # once response_format is actually applied (see _translate_format_to_response_format).
        create_kwargs["max_tokens"] = opts.get("num_predict", 4096)
        response_format = _translate_format_to_response_format(kwargs.get("format"))
        if response_format:
            create_kwargs["response_format"] = response_format
        response = self.client.chat.completions.create(**create_kwargs)

        if stream:

            def sglang_stream_generator():
                for chunk in response:
                    if chunk.choices and chunk.choices[0].delta.content:
                        yield {"message": {"content": chunk.choices[0].delta.content}}

            return sglang_stream_generator()
        else:
            from typing import cast, Any

            r_any = cast(Any, response)
            content = (
                r_any.choices[0].message.content
                if getattr(r_any, "choices", None)
                else ""
            )
            return {"message": {"content": content}}

    def is_available(self) -> bool:
        if not self.client:
            return False
        try:
            self.client.models.list()
            return True
        except Exception as e:
            logger.debug(f"SGLang connection check failed: {e}")
            return False


class LlamaCppServerProvider(InferenceProvider):
    """Inference provider connecting to a `llama-server` OpenAI-compatible endpoint.

    Unlike `LlamaCPPProvider` (which loads a GGUF in-process via the
    `llama-cpp-python` bindings, themselves wrapping *upstream* llama.cpp),
    this provider talks HTTP to an already-running `llama-server` process.
    That distinction matters for model files built with custom, vendor-specific
    ggml tensor types or architectures (e.g. Ternary Bonsai 27B's `qwen35`
    architecture and custom 2-bit ternary tensor types), which only load
    correctly under the vendor's own llama.cpp fork/build — not under the
    stock `llama-cpp-python` wheel. Running that fork's `llama-server` and
    pointing this provider at its HTTP endpoint sidesteps that limitation
    entirely, at the cost of requiring the server to be started separately
    (see `README.md` / `CLAUDE.md` for the exact build + run commands).

    Like `LlamaCPPProvider`, a `llama-server` process serves exactly one
    loaded model, so a `model=` override that doesn't match the configured
    model name is logged and ignored rather than attempted.
    """

    def __init__(self, model_name: str, endpoint: str, options: dict):
        self.model_name = model_name
        self.endpoint = endpoint
        self.options = options
        if openai is not None:
            self.client = openai.OpenAI(
                base_url=self.endpoint,
                api_key="llamacpp-server",
                timeout=Config.AI_HTTP_CLIENT_TIMEOUT,
            )
        else:
            self.client = None

    @retry_inference()
    def generate(
        self,
        prompt: str,
        system_prompt: str,
        stream: bool = False,
        model: Optional[str] = None,
        **kwargs,
    ):
        opts = kwargs.get("options", self.options)
        if model and model != self.model_name:
            logger.warning(
                f"llama-server cannot switch models at runtime. "
                f"Requested '{model}' but using the already-loaded model "
                f"'{self.model_name}'. Ignoring model override."
            )
        if not self.client:
            raise Exception(
                "openai library not installed. Install with: pip install openai"
            )

        create_kwargs = {
            "model": self.model_name,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": prompt},
            ],
            "stream": stream,
            "temperature": opts.get("temperature", 0.3),
            "top_p": opts.get("top_p", 0.9),
        }
        # Cap max_tokens at a generous-but-finite default when not explicitly set.
        # Fully unbounded (relying on the server's own context limit) sounds nice
        # for avoiding mid-JSON truncation, but in practice risks a single call
        # running for the model's *entire* remaining context on slow hardware --
        # tens of minutes with nothing stopping it -- if the response_format/
        # json_schema constraint below isn't honored for some reason (older
        # server builds) or the prompt has no natural stopping point. 4096 has
        # proven sufficient even for the largest structured schemas in this app
        # once response_format is actually applied (see _translate_format_to_response_format).
        create_kwargs["max_tokens"] = opts.get("num_predict", 4096)
        response_format = _translate_format_to_response_format(kwargs.get("format"))
        if response_format:
            create_kwargs["response_format"] = response_format

        response = self.client.chat.completions.create(
            **create_kwargs,
        )

        if stream:

            def llamacpp_server_stream_generator():
                for chunk in response:
                    if chunk.choices and chunk.choices[0].delta.content:
                        yield {"message": {"content": chunk.choices[0].delta.content}}

            return llamacpp_server_stream_generator()
        else:
            from typing import cast, Any

            r_any = cast(Any, response)
            content = (
                r_any.choices[0].message.content
                if getattr(r_any, "choices", None)
                else ""
            )
            return {"message": {"content": content}}

    def is_available(self) -> bool:
        if not self.client:
            return False
        try:
            self.client.models.list()
            return True
        except Exception as e:
            logger.debug(f"llama-server connection check failed: {e}")
            return False


class InferenceProviderFactory:
    """Factory to instantiate the appropriate inference provider based on config.

    Supported engines:
    - 'ollama':          Local Ollama instance (easiest setup; cannot load
                          vendor-specific/custom-kernel GGUF files such as
                          Ternary Bonsai 27B — see 'llamacpp_server' instead)
    - 'atlas':           Atlas engine for GB10 Blackwell (3x faster, NVFP4/FP8 native)
    - 'vllm':            vLLM server (best for batch/concurrent processing)
    - 'sglang':          SGLang server (best for RAG/agentic workloads via RadixAttention)
    - 'llamacpp':        Direct llama.cpp integration via llama-cpp-python (in-process,
                          stock upstream llama.cpp kernels only)
    - 'llamacpp_server': HTTP client for an already-running `llama-server` process
                          (default; required for vendor-fork-only GGUF builds like
                          Ternary Bonsai 27B — see `LLAMACPP_SERVER_ENDPOINT`)

    Atlas, vLLM, SGLang, and llamacpp_server all use OpenAI-compatible APIs, so any
    server exposing that API can be used by pointing the appropriate endpoint config at it.
    """

    @staticmethod
    def _instantiate_provider(
        engine: str, model_name: str, options: dict
    ) -> InferenceProvider:
        engine = engine.lower()
        if engine == "atlas":
            return AtlasProvider(model_name, Config.ATLAS_ENDPOINT, options)
        elif engine == "vllm":
            return VLLMProvider(model_name, Config.VLLM_ENDPOINT, options)
        elif engine == "sglang":
            return SGLangProvider(model_name, Config.SGLANG_ENDPOINT, options)
        elif engine == "llamacpp":
            return LlamaCPPProvider(Config.LLAMACPP_MODEL_PATH, options)
        elif engine == "llamacpp_server":
            return LlamaCppServerProvider(
                model_name, Config.LLAMACPP_SERVER_ENDPOINT, options
            )
        else:
            return OllamaProvider(model_name, options)

    @staticmethod
    def create_provider(
        engine: str, model_name: str, options: dict
    ) -> InferenceProvider:
        """Factory method to instantiate the appropriate inference provider.

        Evaluates the requested `engine` string and instantiates the corresponding
        concrete provider class. It incorporates an automated fallback mechanism:
        if the primary requested engine is unavailable (e.g., the server is offline),
        it gracefully downgrades to a configured fallback engine (typically Ollama)
        to ensure operational continuity.

        Args:
            engine (str): The desired inference engine identifier (e.g., 'atlas', 'vllm').
            model_name (str): The primary model name to load or target.
            options (dict): Generation options (temperature, context size, etc.).

        Returns:
            InferenceProvider: A fully instantiated and verified provider object.
        """
        provider = InferenceProviderFactory._instantiate_provider(
            engine, model_name, options
        )
        # Check availability and fallback if necessary
        if not provider.is_available():
            fallback_engine = getattr(Config, "INFERENCE_ENGINE_FALLBACK", "")
            if fallback_engine and fallback_engine.lower() != engine.lower():
                logger.warning(
                    f"Primary inference engine '{engine}' is unavailable. Falling back to '{fallback_engine}'."
                )
                fallback_provider = InferenceProviderFactory._instantiate_provider(
                    fallback_engine, model_name, options
                )
                if fallback_provider.is_available():
                    return fallback_provider
                else:
                    logger.error(
                        f"Fallback inference engine '{fallback_engine}' is also unavailable."
                    )

        return provider
