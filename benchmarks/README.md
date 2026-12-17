# Benchmarks

Two scripts, standard library only. Results and how to read them are in the
[accuracy notes](../docs/ACCURACY_NOTES.md).

## Accuracy: `score_cbom_benchmark.py`

Compares pqsift with a public corpus of known answers.

```bash
pip install -e .
git clone https://github.com/Quantum-Core-Institute-Inc/CBOM-Benchmark ../CBOM-Benchmark
git -C ../CBOM-Benchmark checkout c69a7a07316e0df86bfb987036eb20bc53f8450d
python benchmarks/score_cbom_benchmark.py ../CBOM-Benchmark
```

| Option | Meaning |
|---|---|
| `--misses` | list missed calibration cases; scored misses are never listed |
| `--min-recall N` | exit 1 if scored recall is below N percent |
| `--max-false-alarms N` | exit 1 if clean files produce more than N findings |

Only the corpus data is read. None of its code is run. A case counts as detected when the right
algorithm family is reported in the right file, or in a file the answer key lists as equally right
(`alt_files`). This is our rule, not the publisher's.

## Real projects: `run.py`

Files, findings, priorities, score and time, as a Markdown table.

```bash
python benchmarks/run.py                                     # bundled fixtures, offline
python benchmarks/run.py /path/to/repo                       # your own code
python benchmarks/run.py --clone age paramiko node-jsonwebtoken   # needs git and network
```
