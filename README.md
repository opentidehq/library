[![opentide library: Threats and detections, open to everyone.](https://raw.githubusercontent.com/opentidehq/.github/main/assets/readme/library.svg)](https://opentidehq.github.io/library/)

# opentide library

Threats, detection objectives and rules, written as [opentide](https://github.com/opentidehq/opentide) objects, for any team to read, reuse and improve. Every object is `TLP:CLEAR`.

[Browse the library](https://opentidehq.github.io/library/) · [Read it as Markdown](docs/) · [Contribute](CONTRIBUTING.md)

[![The library in the explorer: the Shai-Hulud supply chain compromise, the seven rules that look for it, its kill chain step, surfaces and ATT&CK techniques](https://raw.githubusercontent.com/opentidehq/explorer/main/docs/images/library.png)](https://opentidehq.github.io/library/)

## What is in it

| Object | Folder | What it says |
| --- | --- | --- |
| **Threat** | [`objects/threats/`](objects/threats/) | What an attacker does, on which surface, with which ATT&CK techniques, and what comes before and after |
| **Objective** | [`objects/objectives/`](objects/objectives/) | What to detect about a threat, as signals |
| **Rule** | [`objects/rules/`](objects/rules/) | The query that implements it, for each platform |

A rule names its objective and an objective names its threats, so you can follow any of them both ways. The fields are defined in the [specifications](https://opentide.org/docs/specifications/).

## Use it in your repository

1. Copy the YAML files you want into the same folders of your own [opentide repository](https://opentide.org/docs/usage/quickstart/). Go from the top down: threats, then objectives, then rules, so that each reference finds its object.
2. If a threat's `chaining` names a threat you did not copy, comment that entry out until you have it.
3. Run `opentide validate --strict`, and open a pull request.

Keep the UUIDs: they are what ties the objects together.

## Work on the library

```bash
pip install opentide
opentide generate                        # schemas and templates, for your editor
opentide validate --strict               # what CI runs
opentide generate docs --output docs     # the pages under docs/, committed with the objects
```

[CONTRIBUTING.md](CONTRIBUTING.md) has the naming rules, the content policy and the tests. File names are the object's `name` in lowercase with dashes.

<details>
<summary>How the explorer page is built</summary>

[`explorer-pages.yml`](.github/workflows/explorer-pages.yml) builds the [explorer](https://github.com/opentidehq/explorer) from these objects on every push to `main` and publishes it to GitHub Pages under `/library`. To see your changes in it, with the repositories cloned side by side:

```bash
cd ../explorer
pnpm install
pnpm codegen:specs                          # the vocabulary, from ../specifications
node scripts/generate-mock-bundle.mjs       # the objects, from ../library
pnpm dev                                    # http://localhost:3000
```

</details>

## The opentide project

| Repository | What it is |
| --- | --- |
| [opentide](https://github.com/opentidehq/opentide) | The CLI, the MCP server, the language server and the SDKs |
| [specifications](https://github.com/opentidehq/specifications) | What a threat, an objective, a rule and each platform's block mean |
| [explorer](https://github.com/opentidehq/explorer) | An app to read a detection library and see its gaps |
| [vscode-extension](https://github.com/opentidehq/vscode-extension) | The workbench for VS Code, Cursor and other editors |
| [skills](https://github.com/opentidehq/skills) | What a coding agent should know before it writes a detection |
| [website](https://github.com/opentidehq/website) | [opentide.org](https://opentide.org): the docs, the blog and the changelog |

## Licence

[EUPL-1.2](LICENSE). Third-party material keeps its own terms: see [NOTICE](NOTICE).
