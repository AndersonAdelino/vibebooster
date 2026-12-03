# VibeBooster

**Less background noise. More resources for coding.**

VibeBooster é um utilitário desktop open source para Windows que reduz a competição por RAM, CPU e disco durante sessões de desenvolvimento com agentes de IA. Ele protege IDEs, terminais, processos relacionados e serviços essenciais enquanto aplica otimizações explicitamente autorizadas.

> Status: pré-implementação. Este repositório começa pela especificação e pelas regras de segurança; ainda não há executável nem ganhos medidos.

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
| [docs/LINEAR.md](docs/LINEAR.md) | Time, projeto e backlog sugeridos |
| [docs/SETUP.md](docs/SETUP.md) | Publicação inicial e configuração do Linear |
| [PROMPT-INICIAL.md](PROMPT-INICIAL.md) | Prompt de kickoff para agente |

## Desenvolvimento (após implementação)

Windows 11 x64 prioritário, Rust stable com target MSVC; Windows 10 22H2 apenas compatibilidade de melhor esforço e sem recomendação de uso de SO sem suporte de segurança. Requisitos e comandos deverão ser confirmados no primeiro PR. A primeira entrega é um scanner somente leitura e testes, não um booster ativo.

## Licença

MIT (ver [LICENSE](LICENSE)). As dependências preservam suas próprias licenças e avisos. Nenhum código de terceiros foi incorporado a este pacote de documentação.
