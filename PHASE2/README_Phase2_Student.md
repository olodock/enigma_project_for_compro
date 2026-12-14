# Phase 2: Breaking Enigma — Student Package

This is a classroom **Bombe-inspired simulator**, not a faithful software replica of the wartime Turing–Welchman Bombe.

## Prerequisite

Bring your **completed** Phase 1 `enigma_starter_simplified.py` into the same folder. It must have passed the Phase 1 public tests. All Enigma rings remain fixed at A.

## Package contents

- `Enigma_Phase2_Student_Handout.docx` — exercises, examples, class design, grading rubric
- `bombe_starter_simplified.py` — starter with TODOs 1–7, docstrings and examples
- `test_bombe_public_simplified.py` — eight development tests using **independent practice fixtures**, not the graded intercepts
- `phase2_intercepts_simplified.txt` — two synthetic classroom intercepts and their permitted assumptions

## Run

```bash
python -m doctest -v bombe_starter_simplified.py
python -m unittest -v test_bombe_public_simplified.py
python bombe_starter_simplified.py
```

Tests fail initially on TODOs. This is expected. Do not change the assertions to make the tests pass.

## Order of work

1. Filter crib alignments using Enigma's no-self-encryption property.
2. Build a crib menu graph with position-labeled edges.
3. Exhaustively recover initial rotor positions with plugboard disabled.
4. For a guided candidate list, propagate reciprocal plugboard constraints.
5. Check full hypothesized configurations and explain false/partial stops.
6. Add at least three original tests and submit your report.

A surviving partial Bombe stop is **not necessarily a complete key**. This project is educational cryptanalysis of a historical cipher, not secure modern encryption.
