# Cached LLM outputs

`reproduce.py --llm cached` (the default) reads rule extractions from here, so no LLM is needed.
`reproduce.py --llm ollama` recomputes them with a local Ollama server.

| Folder | Content | Used by |
|---|---|---|
| `qwen2.5-7b/` | Raw outputs (`extraction_log_*`) or validated candidates (`candidate_rules_*`) of the test documents and held-out paraphrases | `extraction`, `monitor`, Table V (Qwen rows) |
| `llm_runs/<dataset>_<model>_t0.0_s7/` | Candidates of `llama3.1:8b` and `gemma2:9b` | `llms` (Table V) |
| `temporal/` | Candidates of the temporal policy (`iot23t`, `iot23t_para`) | `temporal` (Table XIII) |
| `iot23_34-1/`, `iot23_36-1/` | Candidates of the single-scenario policies | `scenarios` |

Raw outputs are replayed through the same deterministic validator (`src/replay_binding.py`), so the
validated rule sets are recomputed, not copied. Decoding: temperature 0, seed 7, Ollama 0.40.19;
model digests: qwen2.5:7b 845dbda0ea48 (Q4_K_M), llama3.1:8b 46e0c10c039e, gemma2:9b ff02c3702f32.
The MUD extractions are in `../mud/llm/`.
