# AI Agent-Generated Detection Rules for the 5G Core

Artifacts of the paper

> **An AI Agent-Based Framework for Automatically Generating Detection Rules against
> Information Gathering by a Compromised Network Function in the 5G Core**
> ACM/SIGAPP Symposium on Applied Computing (SAC 2027)

This repository holds the complete prompts given to the agent, the rules it generated
together with their Evidence, the baseline security rules, and the scoring code.

## Contents

| Folder | What it holds |
|---|---|
| `prompts/` | The prompt of every interface and every iteration, exactly as sent, and `schema.md`, the field description given with the data |
| `rules/generated/` | The ten generated rules reported in the paper, one per interface |
| `rules/baseline/` | The baseline security rules (the code calls them the baseline layer): `deployment.py` (operator's environment settings, given at deployment and not produced by the agent) and `spec/` (the rules that the agent generated from the environment settings and the 3GPP standard documents, without the collected data and without thresholds) |
| `generation/` | The rule after each of the three iterations, its score on the training data, and the generation cost (`tokens.json`) |
| `runs/second_run/` | The prompts and rules of an independent second generation run |
| `evidence_en/` | English summaries of the Evidence of the ten generated rules |
| `scoring/` | Scoring code and its results |
| `data/` | Description of the data layout (the data itself is not included) |

The ten interfaces are N7, N8, N10, N11, N12, N15, N35, N36, Nbsf and Nnrf.

## How the rules were generated

For each interface the agent received the prompt `prompts/<IFACE>/prompt_t1.txt`, the
training data and `prompts/schema.md`, and wrote one file, `rule.py`. The rule was then
scored on the training data, and the result was appended to the same prompt for the next
iteration (`prompt_t2.txt`, `prompt_t3.txt`). Scoring and revision were repeated three
times. The rule after the third iteration is the one in `rules/generated/`; it is
identical to `generation/<IFACE>/rule_iter3.py`.

A rule file defines

- `IFACE` — the interface it applies to;
- `build(train_normal)` — measures thresholds on normal requests and returns the state;
- `detect(event, ctx)` — returns `True` to raise an alarm on one request;
- `EVIDENCE` — the agent's own record of which features and thresholds it chose and the
  counts it measured on the training data.

Generating the rules for the ten interfaces took 574 turns and 827,901 output tokens
(`generation/tokens.json`).

## Notes for readers

- **Language.** The comments and the `EVIDENCE` strings of the generated rules are mostly
  in Korean, as the agent wrote them (the Evidence of N12, N35 and Nnrf is in English).
  The files are published unmodified. English summaries of the Evidence are in
  `evidence_en/`; the original in the rule file is authoritative.
- **Iteration prompts contain a few requests.** `prompt_t2.txt` and `prompt_t3.txt` list
  the normal training requests on which the previous rule raised a false alarm. The
  subscriber identifiers in them belong to a closed testbed and to no real subscriber.
- **Wording of the deployment paragraph.** The prompts describe the deployment as one in
  which "an adversary who reaches the proxy can claim to be any network function". This
  states what the network does not verify. The paper's threat model, a compromised
  legitimate network function, is the case of such an adversary that the collected
  attack data covers: the attacker sends well-formed requests under the name of a
  legitimate function.
- **Second run.** `runs/second_run/` is an independent run with the same training data
  and procedure. Its first prompt is identical to that of the main run on all ten
  interfaces; later prompts differ because they carry the score of that run's own
  previous rule.

## Scoring

```
cd scoring
python3 table2.py            # detection performance and judgment time of every method
python3 run_consistency.py   # the two generation runs compared
```

Requirements: Python 3.12, `numpy`, `scikit-learn`.

The scripts read the data from `data/` (or from the directory named by the `DATA_DIR`
environment variable). **The data is not included in this repository**, so the scripts
cannot be run as published; `data/README.md` describes the expected layout. The results
obtained by the authors are in `scoring/results/`:

- `table2.json` — attempts, attack requests and false alarms of every method, and the
  mean and standard deviation of the judgment time per request. The times are those of
  the run reported in the paper; a rerun gives the same counts and slightly different times.
- `run_consistency.json` — the two generation runs and the agreement of their judgments.

`scoring/llm_direct/` holds the stored judgments of the "LLM judging directly"
comparison (the indices of the requests it judged to be attacks and the wall-clock time
of the call).

## License

Code and rules are released under the MIT License (see `LICENSE`).
