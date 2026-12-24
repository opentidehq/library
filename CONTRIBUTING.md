# Contributing to opentide Library

Thank you for contributing `TLP:CLEAR` detection objects to the public catalogue.

## Before you open a PR

1. Install the released engine (and pytest for catalogue tests):

   ```bash
   python -m venv .venv && source .venv/bin/activate
   pip install -r requirements-dev.txt
   export OPENTIDE_REPO_ROOT=$PWD
   ```

   `pip install opentide` installs the CLI, SDK and MCP server. Use `pip install -e ../opentide` only when testing unreleased engine changes.

   The catalogue tests also read opentide's vocabulary files, which the wheel compiles in. Clone the pinned release beside this repository: `git clone --depth 1 --branch v1.5.0 https://github.com/opentidehq/opentide ../opentide`.

2. Add or edit YAML under `objects/threats/`, `objects/objectives/`, or `objects/rules/` using schema identifiers `threat::1.1` (`threat::1.0` stays valid, without `sequence::precedes`), `objective::1.0`, and `rule::1.0`.

   **Filenames:** use dash-case slugs aligned with the object `name` (lowercase, hyphens — same rules as `opentide` doc paths via `slugify()`). Keep `name` human-readable; only the filename is slugified. Append a short UUID suffix if two objects slugify to the same stem.

3. Validate and refresh docs:

   ```bash
   pytest --cov=migrate_trunk_models --cov-fail-under=98
   opentide generate schemas
   opentide generate templates
   opentide validate --strict
   opentide generate docs --output docs --flavor github
   ```

   `scripts/opentide_run.py` is a thin passthrough around the same CLI.

   `opentide` 0.14.0 types `threat.impact` / `threat.leverage` as `list[VocabName]` natively, so `opentide validate --strict` accepts the YAML lists required by `threat-1.0` out of the box. The former `scripts/patch_opentide_threat_lists.py` workaround ([opentide#189](https://github.com/opentidehq/opentide/issues/189)) has been removed. Do not collapse those fields back to semicolon-packed strings.

4. Commit object YAML and updated `docs/` together.

## Content policy

- Only **public** information (`TLP:CLEAR`).
- Preserve existing UUIDs when editing objects; do not regenerate identifiers.
- Rules must reference a valid objective UUID in `detection_model` (not signal UUIDs).
- Follow top-down modelling: threats → objectives → rules.

## Licensing

By contributing, you agree that your objects are licensed under [CC-BY-SA 4.0](LICENSE).

## Migration reference

This catalogue was migrated from ShareTide. For field transforms, layout mapping, and lessons learned, see [sharetide-to-library.md](https://github.com/opentidehq/opentide/blob/development/docs/usage/migration/sharetide-to-library.md) in the opentide documentation.
