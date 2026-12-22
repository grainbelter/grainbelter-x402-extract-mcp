---
name: triad
description: >-
  Interactive /triad collaboration launcher across Antigravity, Gemini Pro, and
  Gemini Notebook (NotebookLM). Presents Start Collaboration, Continue
  Collaboration, or Improve with multi-select tick boxes for Antigravity,
  Gemini Pro, and Gemini Notebook—always executing in Turbo mode with optimal
  model and effort routing.
---

# `/triad` — Universal Triad Collaboration Launcher

Whenever the user invokes **`/triad`** (or asks to run Triad):

## 1. Interactive Picker (Unless Action + Collaborators Were Already Specified)

Call `ask_question` with two questions:
1. **Question 1 (`is_multi_select: false`):** `"Which Triad collaboration action would you like to run?"`
   - `"(Recommended) Start Collaboration — begin a new grounded session"`
   - `"Continue Collaboration — resume active session with latest updates"`
   - `"Improve — run autonomous Turbo critique & upgrade loop"`
2. **Question 2 (`is_multi_select: true` — tick boxes):** `"Tick the collaborators to include:"`
   - `"(Recommended) Antigravity"`
   - `"Gemini Pro"`
   - `"Gemini Notebook"`

## 2. Execution Mode (Local `TinyOffice` vs. Remote Cloud Sandbox)

Always operate in **TURBO mode** (execute end-to-end without intermediate confirmation pauses) and scale reasoning effort to task complexity (`Hydrogen Low/Medium` or `Claude Sonnet` for light/UI polish; `Neon High` for multi-file coding; `Carbon High` for security, mainnet financial rails, and architecture sign-offs):

- **If running on `TinyOffice` (`/home/tim/.local/bin/triad` exists):**
  Run:
  ```bash
  triad collab-action \
    --action <start|continue|improve> \
    --participants <comma-separated: antigravity,gemini_pro,notebook> \
    --instruction "<goal or active context>" \
    --no-visible-agy
  ```
  *(This automatically tiles the Split-Screen Arena, syncs identical model & `thinking_level` parameters with Gemini Pro, queries NotebookLM, and updates `~/ai-brain-vault/`.)*

- **If running inside a Remote Cloud Sandbox (`/home/tim/.local/bin/triad` not present):**
  1. **If `Gemini Notebook` is ticked:** Search Google Drive `AI-Notebooks` (`1AcKexXwySPIJZTiavLSMgEL92yqMHQYi`) via `gdrive readonly ls 1AcKexXwySPIJZTiavLSMgEL92yqMHQYi --max 25 --json` / `gdocs readonly read <DOC_ID>` to pull the project's `[AGY-BUILD]` or `[TRIAD-STATE]` Notebook specification for strict domain-constraint grounding.
  2. **If `Gemini Pro` is ticked:** Spawn an independent adversarial critic (`invoke_subagent` `research` or `self` at matched model tier, or `gemini-api` CLI if configured) tasked strictly with adversarial Security, Economics/Domain Fidelity, UX, and Edge-Case Rubric Scoring (`0-100`) + Top-3 concrete fixes.
  3. **If `Antigravity` is ticked:** Implement or verify changes on a clean git branch, run the full automated test suite, and optionally export/update `[TRIAD-STATE] <Project>` in Google Drive `AI-Notebooks/` via `gdocs mutate import-md` so `TinyOffice`, Gemini Pro, and NotebookLM stay synchronized.
