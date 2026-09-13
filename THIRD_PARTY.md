# Third-Party Notices

This project is a research prototype. It does **not** vendor third-party source
code; the baseline engine, verifier, and evaluator are implemented from
scratch. The projects below inspired the architecture and are referenced by the
codebase (adapter / schema compatibility / similar patterns). Attributions and
license notices follow.

---

## IRIS — LLM-Assisted Static Analysis

- Project & upstream source: <https://github.com/iris-sast/iris>
- License: MIT (see below). Upstream `LICENSE.md`.
- Paper: Ziyang Li, Saikat Dutta, Mayur Naik, "LLM-Assisted Static Analysis for
  Detecting Security Vulnerabilities," ICLR 2025.
- Relationship to this project:
  - `backend/app/agents/security_reasoner.py` follows the IRIS idea of an LLM
    reasoner that triages candidate taint paths and filters false positives.
  - `backend/app/static_analysis/iris_adapter.py` optionally shells out to
    IRIS/CodeQL when `IRIS_BACKEND_ENABLED=true` (off by default). Nothing from
    IRIS is vendored; the adapter only parses IRIS-style JSON output if IRIS was
    installed and run externally.

### MIT License

```
Copyright (c) 2024-2025 Ziyang Li, Saikat Dutta, Mayur Naik

Permission is hereby granted, free of charge, to any person obtaining a copy of
this software and associated documentation files (the "Software"), to deal in the
Software without restriction, including without limitation the rights to use,
copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the
Software, and to permit persons to whom the Software is furnished to do so,
subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

---

## SEC-bench — Agent Security Benchmark

- Project & upstream source: <https://github.com/SEC-bench/SEC-bench>
- License: MIT (2025 Hwiwon Lee), see below.
- Paper: Hwiwon Lee, Ziqi Zhang, Hanxiao Lu, Lingming Zhang, "SEC-bench:
  Automated Benchmarking of LLM Agents on Real-World Software Security Tasks",
  NeurIPS 2025.
- Relationship to this project:
  - `backend/app/evaluation/secbench_adapter.py` defines the *schema contract*
    for reading `.jsonl` benchmark entries produced by SEC-bench. It loads a
    benchmark only if present locally; this repository ships no SEC-bench data.
  - The local synthetic benchmark in `benchmarks/` is authored for this project
    (MIT, see LICENSE) and is only inspired by SEC-bench's artifact format
    (repo + ground-truth file/diff).

### MIT License

```
Copyright (c) 2025 Hwiwon Lee

Permission is hereby granted, free of charge, to any person obtaining a copy of
this software and associated documentation files (the "Software"), to deal in the
Software without restriction, including without limitation the rights to use,
copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the
Software, and to permit persons to whom the Software is furnished to do so,
subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

---

## Other software pulled in at runtime

CodeQL and its standard libraries (GitHub, MIT; see
<https://github.com/github/codeql/blob/main/LICENSE>) are only used when the
optional IRIS adapter is enabled and CodeQL is installed externally.