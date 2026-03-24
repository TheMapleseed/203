# Continuous integration (GitHub)

This repo runs **[`.github/workflows/ci.yml`](../.github/workflows/ci.yml)** on every **push** and **pull request** to `main`.

## What runs

|             Step                |             Purpose                |
|---------------------------------|------------------------------------|
|            `make`               | Native **`fips203_tunnel`** binary |
|      `make check-msgpack`      | C **MSGPACK-C** pack/unpack string round-trip |
| C compile + `test/tframe_smoke` |      Frame crypto smoke test       |
| `npm ci` + `npm run build` + `npm test` | Node **N-API** addon      |
| `pip install -e .` + `unittest` |       **CPython** extension (editable) |
| `python -m build` + install wheel + `unittest` | **PEP 517** wheel from sdist |

Matrix: **ubuntu-latest** and **macos-latest**.

The workflow ends with a single job **`all checks passed`** so you can require **one** status check in branch protection (instead of each matrix leg separately).

## Enable Actions (if needed)

1. Open the repo on GitHub → **Settings** → **Actions** → **General**.
2. Under **Actions permissions**, choose **Allow all actions and reusable workflows** (or your org’s policy).
3. Push to `main` or open a PR — **Actions** tab should show workflow runs.

## Branch protection (require green CI before merge)

1. **Settings** → **Branches** → **Add branch protection rule** (or edit the rule for `main`).
2. Enable **Require a pull request before merging** (optional but recommended).
3. Enable **Require status checks to pass before merging**.
4. Click **Add status checks** and search for:
   - **`all checks passed`** — recommended (gates on full matrix), **or**
   - **`build (ubuntu-latest)`** / **`build (macos-latest)`** — if you prefer to require each OS explicitly.
5. Save the rule.

After the first successful run on `main`, the checks appear in the search list. If you don’t see **`all checks passed`**, push a commit that triggers CI once, then refresh the branch protection UI.

## README badge

The project README (`README.rst`) includes a CI badge (reStructuredText `.. image::` directive). If the repo is forked or renamed, update **`TheMapleseed/203`** in that URL.

## Local parity

Same commands as in the README **Testing** section; they should match CI behavior on your machine (OS/toolchain differences aside).
