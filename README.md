# VibeBooster

**Less background noise. More resources for coding.**

VibeBooster é um utilitário desktop open source para Windows que reduz a competição por RAM, CPU e disco durante sessões de desenvolvimento com agentes de IA. Ele protege IDEs, terminais, processos relacionados e serviços essenciais enquanto aplica otimizações explicitamente autorizadas.

> Status: G2 em andamento. Existem scanner somente leitura, Protection Engine, `boost --dry-run` (só mostra o plano) e, **só em build de desenvolvedor** (`--features experimental-actions`), `boost --experimental` (baixa a prioridade de processos escolhidos, com confirmação por item) + `restore`. O build padrão e as pré-releases **não contêm nenhuma API de escrita** (o CI confere). A ação ainda não teve revisão independente. Nenhum ganho foi medido.

## Objetivos

- Local-first, offline, sem conta, IA, servidor, telemetria ou driver próprio.
- Core Rust, APIs nativas do Windows, CLI e GUI opcional (egui personalizado).
- Motor determinístico: diagnóstico, plano verificável, autorização, execução e restauração.
- Preservar Orca, Claude Code, Codex, OpenCode, Git, runtimes, servidores locais, Playwright e WSL/Docker ativos.
- Nunca confundir cache reutilizável com falta de RAM. Não prometer ganhos sem benchmark.

## Documentos

| Documento | Função |
|---|---|
| [PRD.md](PRD.md) | Produto, requisitos e critérios de aceite |
| [DESIGN.md](DESIGN.md) | Design system, UX e interface |
| [ARCHITECTURE.md](ARCHITECTURE.md) | Core, CLI, UI, segurança e desempenho |
| [AGENTS.md](AGENTS.md) | Instruções obrigatórias a agentes de código |
| [GOVERNANCE.md](GOVERNANCE.md) | Decisões, papéis, revisão, releases |
| [COMPLIANCE.md](COMPLIANCE.md) | Licenças, proveniência, privacidade, supply chain |
| [SECURITY.md](SECURITY.md) | Modelo de ameaça e divulgação de vulnerabilidades |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Fluxo de contribuição |
| [docs/ROADMAP.md](docs/ROADMAP.md) | Entregas e gates |
| [docs/SCANNER.md](docs/SCANNER.md) | Scanner G1: APIs, unknown, limites, benchmark |
| [docs/WATCHDOG.md](docs/WATCHDOG.md) | Memory Watchdog: pressão de memória e candidatos a órfão (somente leitura) |
| [docs/BENCHMARK.md](docs/BENCHMARK.md) | Benchmark de ganho da ação de prioridade (F12) |
| [docs/PROTECTION.md](docs/PROTECTION.md) | Protection Engine: regras fail-closed, árvore, PID reuse |
| [docs/PLANNER.md](docs/PLANNER.md) | Regras TOML e `boost --dry-run` |
| [docs/JOURNAL.md](docs/JOURNAL.md) | Journal write-ahead, recuperação, rollback e actuator Win32 |
| [docs/RELEASE.md](docs/RELEASE.md) | Como gerar uma release (rascunho no GitHub, publicação manual) |
| [CHANGELOG.md](CHANGELOG.md) | Mudanças por versão |
| [docs/GUI.md](docs/GUI.md) | Janela (egui) e tray, somente leitura; custo de memória medido |
| [docs/security/THREAT-MODEL-VIB-8.md](docs/security/THREAT-MODEL-VIB-8.md) | Threat model da primeira ação real (prioridade) |
| [docs/LINEAR.md](docs/LINEAR.md) | Time, projeto e backlog sugeridos |
| [docs/SETUP.md](docs/SETUP.md) | Publicação inicial e configuração do Linear |
| [PROMPT-INICIAL.md](PROMPT-INICIAL.md) | Prompt de kickoff para agente |

## Desenvolvimento

Windows 11 x64 prioritário, Rust 1.100.1 (fixado em `rust-toolchain.toml`) com target MSVC; Windows 10 22H2 apenas compatibilidade de melhor esforço. Estado atual: `scan`, `boost --dry-run` e `status` são somente leitura; a única ação é `boost --experimental` (prioridade normal para abaixo do normal, só após confirmação por item, desfeita com `restore`), presente com `--features experimental-actions` e incluída na CLI das releases desde a v0.1.0-alpha.2 (a GUI continua somente leitura). Detalhes em [docs/SCANNER.md](docs/SCANNER.md), [docs/PROTECTION.md](docs/PROTECTION.md) e [docs/PLANNER.md](docs/PLANNER.md).

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release
cargo deny check            # requer: cargo install cargo-deny --version 0.22.2 --locked
.\target\release\vibebooster.exe scan                # legível
.\target\release\vibebooster.exe scan --json         # estruturado
.\target\release\vibebooster.exe boost --dry-run     # plano, não executa
.\target\release\vibebooster.exe status              # sessão: idle / active / recovery
.\target\release\vibebooster.exe diagnose            # autodiagnóstico sem nomes nem caminhos
.\target\release\vibebooster-gui.exe                 # janela + tray (somente leitura)
# Build de desenvolvedor com a ação experimental (nunca em release):
cargo build --release --features experimental-actions
.\target\release\vibebooster.exe boost --experimental  # pergunta item a item
.\target\release\vibebooster.exe restore             # desfaz o último boost
```

## Licença

MIT (ver [LICENSE](LICENSE)). As dependências preservam suas próprias licenças e avisos. Nenhum código de terceiros foi incorporado a este pacote de documentação.
