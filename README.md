# Evidence-Bounded Intrusion Detection under LLM-Extracted Specifications

Code and data for the paper *Evidence-Bounded Intrusion Detection under LLM-Extracted Specifications
for Evolving IoT Networks*.

The monitor decides whether a network trace is authorized under every specification that agrees with
trusted evidence and lies within an error budget of the rules an LLM extracted from a policy. It
returns *authorized*, *intrusion*, *unidentifiable* or *inconsistent evidence*, checks every SAT model
and RUP refutation with an independent checker, and asks an administrator for the cheapest set of
rule validations that separates opposing specifications.

## Quick start

```bash
pip install -r requirements.txt
python reproduce.py --parts policy,extraction,mud     # no download needed, under a minute
python make_tables.py                                 # tables/tables.md and tables/table_<n>.tex
```

This regenerates theta*, the policy documents, the extraction distances and budgets (Table IV), the
rule universes, and the complete MUD experiment (Table XIV) from the files in `data/`.

## Full run

Download the four datasets listed in [DATA.md](DATA.md), then:

```bash
python reproduce.py --unsw PATH/UNSW-NB15 --botiot PATH/BotIoT \
                    --cicids PATH/Thuesday-20-02-2018_TrafficForML_CICFlowMeter.csv \
                    --iot23 PATH/iot_23_datasets_small.tar.gz
python make_tables.py
```

Each part is skipped when its outputs exist, so a run can be stopped and restarted; `--parts` selects
parts and `--force` reruns them. Intermediate files go to `work/`, result files to `results/`, tables
to `tables/`, and each step's log to `work/logs/`.

| Part | Output | Paper |
|---|---|---|
| `policy` | theta*, policy documents | Table III (rules) |
| `extraction` | distances, calibrated budgets, U_t coverage | Table IV |
| `traces` | trace windows, signed evidence, injected changes and twins | Table III |
| `monitor` | verdicts at the calibrated and diagnostic budgets | Table VI, CICIDS2018 runs in RQ2 |
| `faults` | fault injection, ten seeds, bootstrap intervals | Table IX |
| `baselines`, `hybrid` | re-implemented detectors, detector chosen on validation sessions | Tables X, XI |
| `ablation` | mined allowlist with the same evidence | Table XII |
| `perf` | latency, checking share, memory | Table VIII |
| `acquisition` | ILP, greedy, random, sequential and ask-all selection | Table VII |
| `llms` | Qwen, Llama and Gemma extractions | Table V |
| `temporal` | maintenance-window guard and evidence order | Table XIII |
| `scenarios` | IoT-23 scenarios 34-1 and 36-1 run alone | Section IV-I |
| `mud` | MUD profiles as theta* (strict and repairing validator) | Table XIV |

LLM extractions are read from `data/llm` by default. To recompute them, run a local
[Ollama](https://ollama.com) server with `qwen2.5:7b`, `llama3.1:8b` and `gemma2:9b` and add
`--llm ollama`. Decoding uses temperature 0 and seed 7.

Counts, distances and verdicts are deterministic. Timing figures (monitor time in Table VII, latency,
wall time and checking share in Table VIII) vary slightly from run to run with machine load.

Run times on a laptop CPU (AMD Ryzen 5, 15 GB RAM): the monitor itself takes seconds per dataset;
building traces from the raw CSVs and training the baselines take most of the time (Bot-IoT has
73M flows).

## Repository layout

```
reproduce.py      runs the pipeline part by part
make_tables.py    builds the tables from results/
src/              all pipeline steps (each script documents its inputs and outputs)
  step6_monitor.py      symbolic monitor, DPLL solver with RUP proofs, independent checker,
                        hitting-set evidence acquisition
  step4_extract_ollama.py   clause-by-clause LLM extraction and deterministic validator
  build_universe.py     bounded rule universe U_t (with optional source-role mutation)
  mud_lib.py, mud_run.py    MUD (RFC 8520) rules, matcher and experiment
data/             derived inputs, cached LLM outputs and MUD data (see DATA.md)
```

## License

Code: MIT (see LICENSE). Datasets and files derived from them keep their publishers' terms (DATA.md).
