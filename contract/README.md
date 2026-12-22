# What other repositories may rely on

The backend starts the runs of this repository and reads their results through
files. `runs.json` says how, one entry per route:

- `request`: folder (the environment variable that names it), file name, and a
  JSON Schema of the file's content. `{}` means the file is empty: no options.
  The worker refuses a request with an option or value it doesn't know.
- `states`: what the file's ending says about the run.
- `result`: folder, file name and schema. A reader ignores fields it doesn't know.
- `artifacts`: further files in the result's folder. Each may be missing.

`status` names the files that count a worker's queue.

`version` is the version of everything in this folder. A new optional field or
option raises the second number, and the worker is deployed before the backend
offers it. Removing, renaming or retyping one raises the first, and the backend
has to know it before the worker is deployed. Every result carries the version
as `contract_version`; without it, a result is 1.0.

`ghidra/worker/tests/test_contract.py` checks what the worker really writes.
The backend pins a copy of these files and checks the fields it reads.
